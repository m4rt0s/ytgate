package relay

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ytgate/internal/store"
)

func TestSupports(t *testing.T) {
	for host, want := range map[string]bool{
		"www.youtube.com": true, "m.youtube.com": true, "WWW.YouTube.com.": true,
		"youtubei.googleapis.com": true, "rr1---sn-abc.googlevideo.com": true,
		"www.youtube-nocookie.com": true, "youtube-nocookie.com": false,
		"youtube.com": true, "youtube.googleapis.com": true,
		"music.youtube.com": false, "accounts.youtube.com": false, "tv.youtube.com": false,
		"i.ytimg.com": false, "yt3.ggpht.com": false, "evilgooglevideo.com": false,
	} {
		if got := Supports(host, "443"); got != want {
			t.Errorf("Supports(%q) = %v, want %v", host, got, want)
		}
	}
	if Supports("www.youtube.com", "80") {
		t.Error("port 80 must not use relays")
	}
}

// fakeNet routes dials by relay address: "ok" relays reach a TLS server,
// others fail.
type fakeNet struct {
	mu    sync.Mutex
	down  map[string]bool
	tls   *httptest.Server
	srvs  map[string]*httptest.Server // per-relay server, overrides tls
	dials atomic.Int32
}

func (f *fakeNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.dials.Add(1)
	host, _, _ := net.SplitHostPort(addr)
	f.mu.Lock()
	down := f.down[host]
	srv := f.tls
	if s, ok := f.srvs[host]; ok {
		srv = s
	}
	f.mu.Unlock()
	if down {
		return nil, errors.New("unreachable")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, srv.Listener.Addr().String())
}

func (f *fakeNet) setDown(addr string, v bool) {
	f.mu.Lock()
	f.down[addr] = v
	f.mu.Unlock()
}

func newPool(t *testing.T, relays ...string) (*Pool, *fakeNet, *atomic.Int32) {
	t.Helper()
	srv := httptest.NewTLSServer(nil)
	t.Cleanup(srv.Close)
	f := &fakeNet{down: map[string]bool{}, tls: srv, srvs: map[string]*httptest.Server{}}
	st := store.Store{Dir: t.TempDir()}
	if err := st.Save(configFile, Config{Enabled: true, Relays: relays}); err != nil {
		t.Fatal(err)
	}
	var changes atomic.Int32
	p := New(st, f.dial, func() { changes.Add(1) }, time.Now)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	p.roots = pool
	p.sni = "example.com" // httptest certificates
	return p, f, &changes
}

func TestDefaultsWhenNeverSaved(t *testing.T) {
	p := New(store.Store{Dir: t.TempDir()}, nil, func() {}, time.Now)
	if c := p.Config(); !c.Enabled || len(c.Relays) != 0 || len(p.Statuses()) != 0 {
		t.Fatalf("never saved: enabled, no relays: %+v", c)
	}
}

func TestProbeRejectsWrongCertificate(t *testing.T) {
	p, _, _ := newPool(t, "a")
	p.roots = x509.NewCertPool() // httptest cert not trusted
	p.Tick(context.Background())
	if p.Active() != "" || p.Statuses()[0].Up {
		t.Fatalf("untrusted relay must not be used: %+v", p.Statuses())
	}
}

func TestActiveSelectionAndFailover(t *testing.T) {
	p, _, changes := newPool(t, "a", "b")
	p.record("a", 10*time.Millisecond, nil)
	p.record("b", 5*time.Millisecond, nil)
	if p.Active() != "a" {
		t.Fatalf("first up relay in order must be active, got %q", p.Active())
	}
	if changes.Load() != 1 {
		t.Fatalf("changes = %d", changes.Load())
	}
	// One failure is tolerated.
	p.record("a", 0, errors.New("x"))
	if p.Active() != "a" {
		t.Fatal("one failure must not switch")
	}
	p.record("a", 0, errors.New("x"))
	if p.Active() != "b" {
		t.Fatalf("two failures must switch to b, got %q", p.Active())
	}
	// a needs three good probes to come back, and b stays active (sticky).
	for i := 0; i < 3; i++ {
		p.record("a", time.Millisecond, nil)
	}
	if !p.Statuses()[0].Up || p.Active() != "b" {
		t.Fatalf("a up, b still active: %+v", p.Statuses())
	}
	p.record("b", 0, errors.New("x"))
	p.record("b", 0, errors.New("x"))
	if p.Active() != "a" {
		t.Fatalf("got %q", p.Active())
	}
	p.record("a", 0, errors.New("x"))
	p.record("a", 0, errors.New("x"))
	if p.Active() != "" {
		t.Fatalf("all down → none, got %q", p.Active())
	}
}

func TestFirstProbeFailureMarksDown(t *testing.T) {
	p, _, _ := newPool(t, "a")
	p.record("a", 0, errors.New("x"))
	if s := p.Statuses()[0]; s.Up || !s.Known {
		t.Fatalf("%+v", s)
	}
}

func TestDialUsesActiveRelayAndCountsFailures(t *testing.T) {
	p, f, _ := newPool(t, "a", "b")
	if _, err := p.Dial(context.Background(), "tcp", "www.youtube.com:443"); err == nil {
		t.Fatal("no active relay must fail")
	}
	p.record("a", time.Millisecond, nil)
	p.record("b", time.Millisecond, nil)
	c, err := p.Dial(context.Background(), "tcp", "www.youtube.com:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	f.setDown("a", true)
	for i := 0; i < 2; i++ {
		if _, err := p.Dial(context.Background(), "tcp", "www.youtube.com:443"); err == nil {
			t.Fatal("dial to down relay must fail")
		}
	}
	if p.Active() != "b" {
		t.Fatalf("dial failures must fail over, got %q", p.Active())
	}
}

func TestDisableAndSetConfig(t *testing.T) {
	p, _, changes := newPool(t, "a")
	p.record("a", time.Millisecond, nil)
	if err := p.SetConfig(Config{Enabled: false, Relays: []string{"a", "c"}}); err != nil {
		t.Fatal(err)
	}
	if p.Active() != "" || changes.Load() != 2 {
		t.Fatalf("disabled → none (changes %d)", changes.Load())
	}
	st := p.Statuses()
	if len(st) != 2 || !st[0].Up || st[1].Known {
		t.Fatalf("existing health kept, new relay unknown: %+v", st)
	}
	if err := p.SetConfig(Config{Enabled: true, Relays: []string{"bad addr"}}); err == nil {
		t.Fatal("invalid address accepted")
	}
}

func TestTickProbes(t *testing.T) {
	p, f, _ := newPool(t, "a", "b")
	f.setDown("a", true)
	p.Tick(context.Background())
	st := p.Statuses()
	if st[0].Up || !st[1].Up || st[1].Latency <= 0 || p.Active() != "b" {
		t.Fatalf("%+v active=%q", st, p.Active())
	}
}

func TestSetDiscoveredMergesWithManual(t *testing.T) {
	p, _, changes := newPool(t, "a")
	p.record("a", time.Millisecond, nil)
	p.SetDiscovered([]string{"b", "a"})
	st := p.Statuses()
	if len(st) != 2 || st[0].Addr != "a" || st[0].Source != "doh+manual" || st[1].Source != "doh" || !st[0].Up {
		t.Fatalf("%+v", st)
	}
	p.record("b", time.Millisecond, nil)
	if err := p.SetConfig(Config{Enabled: true, Relays: nil}); err != nil {
		t.Fatal(err)
	}
	st = p.Statuses()
	if len(st) != 2 || st[0].Source != "doh" || p.Active() != "a" {
		t.Fatalf("removing the manual entry keeps the discovered one: %+v", st)
	}
	p.SetDiscovered([]string{"b"})
	if p.Active() != "b" || changes.Load() != 2 {
		t.Fatalf("active %q changes %d", p.Active(), changes.Load())
	}
	if c := p.Config(); len(c.Relays) != 0 {
		t.Fatalf("discovered relays must not be persisted: %+v", c)
	}
}
