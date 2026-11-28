package geo

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
)

func TestParseYouTubeGL(t *testing.T) {
	b, err := os.ReadFile("testdata/youtube_us.html")
	if err != nil {
		t.Fatal(err)
	}
	if got := ParseYouTubeGL(b); got != "US" {
		t.Fatalf("got %q, want US", got)
	}
}

func TestParseYouTubeGLMissing(t *testing.T) {
	if got := ParseYouTubeGL([]byte("<html>")); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestParseYouTubeGLFallbackAndInvalid(t *testing.T) {
	if got := ParseYouTubeGL([]byte(`x "gl":"DE" y`)); got != "DE" {
		t.Fatalf("fallback got %q", got)
	}
	if got := ParseYouTubeGL([]byte(`"INNERTUBE_CONTEXT_GL":"fr" "gl":"DE"`)); got != "DE" {
		t.Fatalf("lowercase must be rejected, got %q", got)
	}
	if got := ParseYouTubeGL([]byte(`"INNERTUBE_CONTEXT_GL":"FR" "gl":"DE"`)); got != "FR" {
		t.Fatalf("preferred got %q", got)
	}
}

func TestCheckUsesDialer(t *testing.T) {
	var sawCookie atomic.Value
	cf := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("fl=1\nh=www.cloudflare.com\nip=1.2.3.4\nts=1\nloc=NL\ntls=TLSv1.3\n"))
	}))
	defer cf.Close()
	yt := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCookie.Store(r.Header.Get("Cookie"))
		w.Write([]byte(`<html>"INNERTUBE_CONTEXT_GL":"DE"</html>`))
	}))
	defer yt.Close()

	pool := x509.NewCertPool()
	pool.AddCert(cf.Certificate())
	pool.AddCert(yt.Certificate())

	var dials atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		target := cf.Listener.Addr().String()
		if addr == "yt.invalid:443" {
			target = yt.Listener.Addr().String()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
	// The hostnames do not resolve: only the injected dialer can reach them.
	c := &checker{
		traceURL:   "https://cf.invalid/cdn-cgi/trace",
		youtubeURL: "https://yt.invalid/?hl=en",
		roots:      pool,
	}
	// httptest certs are valid for example.com.
	c.serverName = "example.com"
	got := c.check(context.Background(), dial)
	if got.IP != "1.2.3.4" || got.GeoCountry != "NL" || got.YouTubeCountry != "DE" {
		t.Fatalf("unexpected %+v", got)
	}
	if got.CheckedAt.IsZero() {
		t.Fatal("CheckedAt not set")
	}
	if dials.Load() < 2 {
		t.Fatalf("dialer used %d times, want >=2", dials.Load())
	}
	if ck, _ := sawCookie.Load().(string); ck != "SOCS=CAI" {
		t.Fatalf("cookie %q", ck)
	}
}

func TestCheckFailureLeavesFieldsEmpty(t *testing.T) {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, net.ErrClosed
	}
	got := Check(context.Background(), dial)
	if got.IP != "" || got.GeoCountry != "" || got.YouTubeCountry != "" {
		t.Fatalf("unexpected %+v", got)
	}
}

func TestParseTrace(t *testing.T) {
	ip, c := ParseTrace([]byte("fl=29f\nip=31.171.155.205\nloc=al\nwarp=off\n"))
	if ip != "31.171.155.205" || c != "AL" {
		t.Fatalf("got %q %q", ip, c)
	}
	if _, c := ParseTrace([]byte("ip=1.1.1.1\nloc=XX\n")); c != "" {
		t.Fatalf("XX should be unknown, got %q", c)
	}
	if ip, c := ParseTrace([]byte("<html>blocked</html>")); ip != "" || c != "" {
		t.Fatalf("garbage parsed as %q %q", ip, c)
	}
}
