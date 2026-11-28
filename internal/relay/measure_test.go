package relay

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// relayServer serves a YouTube-like home page placing the client in gl.
func relayServer(t *testing.T, p *Pool, f *fakeNet, addr string, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = f.tls.TLS // same certificate the pool trusts
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.mu.Lock()
	f.srvs[addr] = srv
	f.mu.Unlock()
}

func homePage(gl string) http.HandlerFunc {
	body := `<html>"INNERTUBE_CONTEXT_GL":"` + gl + `"` + strings.Repeat("x", 200<<10) + `</html>`
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "www.youtube.com" || r.Header.Get("Cookie") != "SOCS=CAI" {
			http.Error(w, "bad request", 400)
			return
		}
		io.WriteString(w, body)
	}
}

func TestMeasureCountrySpeedAndCaptcha(t *testing.T) {
	p, f, _ := newPool(t, "al", "es", "cap")
	relayServer(t, p, f, "al", homePage("US"))
	relayServer(t, p, f, "es", homePage("ES"))
	relayServer(t, p, f, "cap", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://www.google.com/sorry/index?continue=x", http.StatusFound)
	})
	for _, a := range []string{"al", "es", "cap"} {
		p.record(a, time.Millisecond, nil)
	}
	p.MeasureAll(context.Background(), true)
	by := map[string]Status{}
	for _, s := range p.Statuses() {
		by[s.Addr] = s
	}
	if s := by["al"]; !s.Usable || s.Country != "US" || s.Speed <= 0 {
		t.Errorf("al: %+v", s)
	}
	if s := by["es"]; s.Usable || s.Country != "ES" {
		t.Errorf("a relay YouTube places in Spain must not be usable: %+v", s)
	}
	if s := by["cap"]; s.Usable || !s.Captcha {
		t.Errorf("captcha relay must not be usable: %+v", s)
	}
	if p.Active() != "al" {
		t.Fatalf("active %q", p.Active())
	}
}

func TestRebalanceOnlyWhenIdleAndClearlyFaster(t *testing.T) {
	p, _, changes := newPool(t, "a", "b")
	p.record("a", time.Millisecond, nil)
	p.record("b", time.Millisecond, nil)
	if p.Active() != "a" {
		t.Fatal(p.Active())
	}
	set := func(a string, speed float64) {
		p.mu.Lock()
		p.entryLocked(a).speed = speed
		p.mu.Unlock()
	}
	round := func(idle bool) bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.rebalanceLocked(idle)
	}
	set("a", 1e6)
	set("b", 1.2e6) // not 30 % faster
	if round(true) || round(true) {
		t.Fatal("switched for a small difference")
	}
	set("b", 2e6)
	if round(true) {
		t.Fatal("must be faster in two rounds in a row")
	}
	if round(false) {
		t.Fatal("must not switch while YouTube is in use")
	}
	if !round(true) || p.Active() != "b" || p.Switches() != 1 {
		t.Fatalf("active %q switches %d", p.Active(), p.Switches())
	}
	_ = changes
}

func TestUsableRelayReplacesActiveOnCaptcha(t *testing.T) {
	p, _, _ := newPool(t, "a", "b")
	p.record("a", time.Millisecond, nil)
	p.record("b", time.Millisecond, nil)
	p.recordMeasurement("a", Measurement{Captcha: true}, nil)
	if p.Active() != "b" {
		t.Fatalf("CAPTCHA must move away immediately, active %q", p.Active())
	}
	p.recordMeasurement("a", Measurement{Country: "US"}, nil)
	if p.Active() != "b" {
		t.Fatal("recovered relay must not take over by itself (sticky)")
	}
}
