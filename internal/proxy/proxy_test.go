package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ytgate/internal/stats"
	"ytgate/internal/web"
)

type recDialer struct {
	mu    sync.Mutex
	addrs []string
	to    string
}

func (d *recDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, "tcp", d.to)
}

func (d *recDialer) calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

func listen(t *testing.T) net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func newProxy(d *recDialer, server string) *Proxy {
	return &Proxy{
		Allowed: []string{"youtube.com"},
		Route:   func(string, string) Route { return Route{Dial: d.dial, Path: stats.PathTunnel, Server: server} },
		Stats:   stats.New(time.Now),
	}
}

func tlsGet(t *testing.T, addr, sni string) (string, error) {
	c := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: sni},
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, addr)
		},
	}, Timeout: 5 * time.Second}
	resp, err := c.Get("https://" + sni + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestProxyForwardsAllowed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") }))
	defer srv.Close()
	d := &recDialer{to: srv.Listener.Addr().String()}
	p := newProxy(d, "srv1")
	l := listen(t)
	go p.ServeTLS(l)

	body, err := tlsGet(t, l.Addr().String(), "www.youtube.com")
	if err != nil || body != "hello" {
		t.Fatalf("body=%q err=%v", body, err)
	}
	if got := d.calls(); len(got) != 1 || got[0] != "www.youtube.com:443" {
		t.Fatalf("dialer calls = %v", got)
	}
}

func TestProxyRejectsOther(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	d := &recDialer{to: srv.Listener.Addr().String()}
	p := newProxy(d, "srv1")
	l := listen(t)
	go p.ServeTLS(l)

	if _, err := tlsGet(t, l.Addr().String(), "example.com"); err == nil {
		t.Fatal("expected failure")
	}
	if got := d.calls(); len(got) != 0 {
		t.Fatalf("dialer called: %v", got)
	}
}

func TestProxyCountsBytes(t *testing.T) {
	payload := strings.Repeat("x", 100_000)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, payload) }))
	defer srv.Close()
	d := &recDialer{to: srv.Listener.Addr().String()}
	p := newProxy(d, "srv1")
	l := listen(t)
	go p.ServeTLS(l)

	if _, err := tlsGet(t, l.Addr().String(), "www.youtube.com"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		day := p.Stats.Snapshot().Today
		if day.Rx >= 100_000 && day.ByServer["srv1"].Rx >= 100_000 {
			if day.Tx <= 0 {
				t.Fatalf("tx not counted: %+v", day)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("rx not counted: %+v", day)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// slowServer streams data forever until the client goes away.
func slowServer(t *testing.T) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for {
			if _, err := io.WriteString(w, "chunk\n"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCloseAllAndReroute(t *testing.T) {
	srvA, srvB := slowServer(t), httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "B") }))
	defer srvB.Close()
	dA := &recDialer{to: srvA.Listener.Addr().String()}
	dB := &recDialer{to: srvB.Listener.Addr().String()}

	var mu sync.Mutex
	cur := Route{Dial: dA.dial, Path: stats.PathTunnel, Server: "A"}
	p := &Proxy{
		Allowed: []string{"youtube.com"},
		Stats:   stats.New(time.Now),
		Route:   func(string, string) Route { mu.Lock(); defer mu.Unlock(); return cur },
	}
	l := listen(t)
	go p.ServeTLS(l)

	// Long-lived connection through A.
	long := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		c := &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, l.Addr().String())
			},
		}}
		resp, err := c.Get("https://www.youtube.com/")
		if err != nil {
			long <- err
			return
		}
		close(started)
		_, err = io.Copy(io.Discard, resp.Body)
		long <- err
	}()
	select {
	case <-started:
	case err := <-long:
		t.Fatalf("long conn failed early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("long conn did not start")
	}

	mu.Lock()
	cur = Route{Dial: dB.dial, Path: stats.PathTunnel, Server: "B"}
	mu.Unlock()
	p.CloseAll()

	select {
	case err := <-long:
		if err == nil {
			t.Log("long conn ended cleanly")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connection via A still open after CloseAll")
	}

	body, err := tlsGet(t, l.Addr().String(), "www.youtube.com")
	if err != nil || body != "B" {
		t.Fatalf("new conn: body=%q err=%v", body, err)
	}
	if len(dA.calls()) != 1 || len(dB.calls()) != 1 {
		t.Fatalf("A=%v B=%v", dA.calls(), dB.calls())
	}
}

func TestCloseAllKillsConnectionMidDial(t *testing.T) {
	srv := slowServer(t)
	release := make(chan struct{})
	inDial := make(chan struct{})
	p := &Proxy{
		Allowed: []string{"youtube.com"},
		Stats:   stats.New(time.Now),
		Route: func(string, string) Route {
			return Route{Path: stats.PathTunnel, Server: "A", Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
				close(inDial)
				<-release
				return net.Dial("tcp", srv.Listener.Addr().String())
			}}
		},
	}
	l := listen(t)
	go p.ServeTLS(l)
	res := make(chan error, 1)
	go func() { _, err := tlsGet(t, l.Addr().String(), "www.youtube.com"); res <- err }()
	<-inDial
	p.CloseAll()
	close(release)
	select {
	case err := <-res:
		if err == nil {
			t.Fatal("expected the mid-dial connection to be closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("mid-dial connection survived CloseAll")
	}
}

func TestHTTPHost(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "plain") }))
	defer up.Close()
	d := &recDialer{to: up.Listener.Addr().String()}
	p := newProxy(d, "srv1")
	l := listen(t)
	go p.ServeHTTP(l)

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: youtube.com\r\nConnection: close\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c)
	if !strings.Contains(string(b), "plain") {
		t.Fatalf("response = %q", b)
	}
	if got := d.calls(); len(got) != 1 || got[0] != "youtube.com:80" {
		t.Fatalf("dialer calls = %v", got)
	}
}

func TestServeReturnsNilOnClose(t *testing.T) {
	p := newProxy(&recDialer{}, "x")
	l := listen(t)
	done := make(chan error, 1)
	go func() { done <- p.ServeTLS(l) }()
	l.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// One port serves both: allowed hosts are proxied, any other Host (an IP,
// another name) reaches the web UI and is not counted as proxy traffic.
func TestHTTPPortSplitsByHost(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "from youtube") }))
	defer up.Close()
	d := &recDialer{to: up.Listener.Addr().String()}
	p := newProxy(d, "srv1")
	l := listen(t)

	h := NewHandoff(l.Addr())
	p.Web = h.Deliver
	mux := http.NewServeMux()
	mux.Handle("/", web.Handler(web.Deps{}))
	mux.HandleFunc("POST /echo", func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) })
	webSrv := &http.Server{Handler: mux}
	go webSrv.Serve(h)
	t.Cleanup(func() { webSrv.Close() })
	go p.ServeHTTP(l)

	get := func(host, path string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "http://"+l.Addr().String()+path, nil)
		req.Host = host
		// A fresh connection per request, as a browser keeps one pool per host.
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, body := get("www.youtube.com", "/watch"); code != 200 || body != "from youtube" {
		t.Fatalf("youtube: %d %q", code, body)
	}
	if calls := d.calls(); len(calls) != 1 || calls[0] != "www.youtube.com:80" {
		t.Fatalf("dial calls %v", calls)
	}
	for _, host := range []string{"192.168.1.5", "192.168.1.5:80", "evil.example", "ytgate"} {
		code, body := get(host, "/")
		if code != 200 || !strings.Contains(body, `lang="es"`) {
			t.Fatalf("%s: %d, want the web UI; body %.80q", host, code, body)
		}
	}
	// The request head is replayed with whatever body was read along with it.
	body := `{"Enabled":true,"pad":"` + strings.Repeat("x", 3000) + `"}`
	req, _ := http.NewRequest(http.MethodPost, "http://"+l.Addr().String()+"/echo", strings.NewReader(body))
	req.Host = "192.168.1.5"
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	echoed, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(echoed) != body {
		t.Fatalf("POST body through the web split: got %d bytes, want %d", len(echoed), len(body))
	}
	if calls := d.calls(); len(calls) != 1 {
		t.Fatalf("non-YouTube hosts were proxied: %v", calls)
	}
	snap := p.Stats.Snapshot()
	if len(snap.Clients) != 1 || snap.ActiveConns != 0 {
		t.Fatalf("web requests counted as proxy traffic: %+v", snap)
	}
}

func TestHandoffClosed(t *testing.T) {
	h := NewHandoff(&net.TCPAddr{})
	h.Close()
	if _, err := h.Accept(); err != net.ErrClosed {
		t.Fatalf("Accept after Close: %v", err)
	}
	a, b := net.Pipe()
	defer b.Close()
	h.Deliver(a) // must not block; closes a
	if _, err := a.Write([]byte("x")); err == nil {
		t.Fatal("delivered conn not closed")
	}
}

func TestProxyUsesFallbackWhenDialFails(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "via vpn") }))
	defer srv.Close()
	d := &recDialer{to: srv.Listener.Addr().String()}
	st := stats.New(time.Now)
	p := &Proxy{
		Allowed: []string{"youtube.com"},
		Stats:   st,
		Route: func(host, port string) Route {
			if host != "www.youtube.com" || port != "443" {
				t.Errorf("Route(%q, %q)", host, port)
			}
			return Route{Path: stats.PathRelay, Server: "relay:x",
				Dial:     func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed },
				Fallback: &Route{Dial: d.dial, Path: stats.PathTunnel, Server: "AL#1"}}
		},
	}
	l := listen(t)
	go p.ServeTLS(l)
	body, err := tlsGet(t, l.Addr().String(), "www.youtube.com")
	if err != nil || body != "via vpn" {
		t.Fatalf("body=%q err=%v", body, err)
	}
	time.Sleep(1200 * time.Millisecond) // stats flush
	snap := st.Snapshot()
	if snap.Total[stats.PathTunnel].Rx == 0 || snap.Total[stats.PathRelay].Rx != 0 {
		t.Fatalf("bytes must be counted on the fallback path: %+v", snap.Total)
	}
}

// An extra HTTP port proxies by Host and dials the same port upstream.
func TestServeHTTPPortDialsSamePort(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "eight") }))
	defer up.Close()
	d := &recDialer{to: up.Listener.Addr().String()}
	p := newProxy(d, "srv1")
	l := listen(t)
	go p.ServeHTTPPort(l, "8080")

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: youtube.com:8080\r\nConnection: close\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c)
	if !strings.Contains(string(b), "eight") {
		t.Fatalf("response = %q", b)
	}
	if got := d.calls(); len(got) != 1 || got[0] != "youtube.com:8080" {
		t.Fatalf("dialer calls = %v", got)
	}
}

func rawHTTP(t *testing.T, addr, req string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, req)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c)
	return string(b)
}

// A redirect to a bare IP is pointed back at the listener, and following it
// reaches that IP through the egress; unknown /__yt/ targets are refused.
func TestHTTPPortRewritesRedirectToIP(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "http://203.0.113.7:8080/live/x.ts?tok=1", http.StatusFound)
			return
		}
		fmt.Fprintf(w, "stream host=%s path=%s q=%s", r.Host, r.URL.Path, r.URL.RawQuery)
	}))
	defer up.Close()
	d := &recDialer{to: up.Listener.Addr().String()}
	p := newProxy(d, "srv1")
	l := listen(t)
	go p.ServeHTTPPort(l, "8080")

	resp := rawHTTP(t, l.Addr().String(), "GET /start HTTP/1.1\r\nHost: youtube.com:8080\r\nConnection: close\r\n\r\n")
	want := "Location: http://youtube.com:8080/__yt/203.0.113.7:8080/live/x.ts?tok=1"
	if !strings.Contains(resp, want) {
		t.Fatalf("redirect not rewritten, got %q", resp)
	}

	resp = rawHTTP(t, l.Addr().String(), "GET /__yt/203.0.113.7:8080/live/x.ts?tok=1 HTTP/1.1\r\nHost: youtube.com:8080\r\nConnection: close\r\n\r\n")
	if !strings.Contains(resp, "stream host=203.0.113.7:8080 path=/live/x.ts q=tok=1") {
		t.Fatalf("followed response = %q", resp)
	}
	if got := d.calls(); len(got) != 2 || got[1] != "203.0.113.7:8080" {
		t.Fatalf("dialer calls = %v", got)
	}

	resp = rawHTTP(t, l.Addr().String(), "GET /__yt/198.51.100.9:8080/x HTTP/1.1\r\nHost: youtube.com:8080\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("unlearned target not refused: %q", resp)
	}
	resp = rawHTTP(t, l.Addr().String(), "GET /x HTTP/1.1\r\nHost: other.example:8080\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("disallowed host not refused: %q", resp)
	}
}

// Redirects to private addresses are left as they are (never proxied).
func TestHTTPPortKeepsPrivateRedirect(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://192.168.1.5:8080/x", http.StatusFound)
	}))
	defer up.Close()
	d := &recDialer{to: up.Listener.Addr().String()}
	p := newProxy(d, "srv1")
	l := listen(t)
	go p.ServeHTTPPort(l, "8080")
	resp := rawHTTP(t, l.Addr().String(), "GET / HTTP/1.1\r\nHost: youtube.com:8080\r\nConnection: close\r\n\r\n")
	if !strings.Contains(resp, "Location: http://192.168.1.5:8080/x") {
		t.Fatalf("private redirect changed: %q", resp)
	}
}
