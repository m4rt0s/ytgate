package proxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ytgate/internal/sni"
	"ytgate/internal/stats"
)

const (
	redirectPrefix = "/__yt/"
	learnedTTL     = 6 * time.Hour
	learnedMax     = 4096
)

type ctxKey int

const (
	keyClientIP ctxKey = iota
	keyClientHost
)

// ServeHTTPPort serves an extra plain-HTTP port as a small reverse proxy: it
// routes by Host like ServeHTTP and dials the same port upstream, but it also
// understands redirects. Servers such as Xtream IPTV answer with a 302 to a
// bare IP (http://1.2.3.4:8080/...) that no DNS rewrite can catch, so the
// client would leave YTGate and stream directly. The Location of such a
// redirect is rewritten to this same listener under /__yt/<host:port>/…, and
// requests there are forwarded to that host. Only hosts seen in a redirect
// from an allowed domain are reachable, so it is not an open proxy.
func (p *Proxy) ServeHTTPPort(l net.Listener, port string) error {
	srv := &http.Server{Handler: p.httpHandler(port), ReadHeaderTimeout: readNameTimeout}
	err := srv.Serve(l)
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (p *Proxy) httpHandler(port string) http.Handler {
	tr := &http.Transport{
		DialContext:         p.dialContext,
		DisableCompression:  true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // streams: send every chunk at once
		Rewrite: func(pr *httputil.ProxyRequest) {
			target, outHost := p.target(pr.In, port)
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = target
			pr.Out.Host = outHost
			if rest, ok := p.learnedPath(pr.In.URL); ok {
				pr.Out.URL.Path, pr.Out.URL.RawPath = rest.Path, rest.RawPath
			}
		},
		ModifyResponse: func(resp *http.Response) error { return p.rewriteRedirect(resp, port) },
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("proxy: %s: %s%s: %v", clientIP(r), r.Host, r.URL.Path, err)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r.Host)
		if strings.HasPrefix(r.URL.Path, redirectPrefix) {
			if _, ok := p.learnedPath(r.URL); !ok {
				log.Printf("proxy: %s: rejected %s", clientIP(r), r.URL.Path)
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		} else if !sni.Allowed(host, p.Allowed) {
			log.Printf("proxy: %s: rejected %q", clientIP(r), host)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), keyClientIP, clientIP(r))
		ctx = context.WithValue(ctx, keyClientHost, r.Host)
		rp.ServeHTTP(w, r.WithContext(ctx))
	})
}

// target returns the host:port to dial and the Host header to send.
func (p *Proxy) target(in *http.Request, port string) (dial, host string) {
	if rest, ok := p.learnedPath(in.URL); ok {
		return rest.Host, rest.Host
	}
	h := in.Host
	if _, _, err := net.SplitHostPort(h); err != nil {
		return net.JoinHostPort(strings.Trim(h, "[]"), port), h
	}
	return h, h
}

// learnedPath parses /__yt/<host:port>/<rest> and reports whether host:port
// was learned from a redirect. The returned URL carries Host and the rest of
// the path.
func (p *Proxy) learnedPath(u *url.URL) (*url.URL, bool) {
	if !strings.HasPrefix(u.Path, redirectPrefix) {
		return nil, false
	}
	after := strings.TrimPrefix(u.EscapedPath(), redirectPrefix)
	hp, rest, _ := strings.Cut(after, "/")
	hp, err := url.PathUnescape(hp)
	if err != nil || !p.isLearned(hp) {
		return nil, false
	}
	out := &url.URL{Host: hp}
	out.RawPath = "/" + rest
	out.Path, err = url.PathUnescape(out.RawPath)
	if err != nil {
		return nil, false
	}
	return out, true
}

func (p *Proxy) isLearned(hp string) bool {
	p.lmu.Lock()
	defer p.lmu.Unlock()
	exp, ok := p.learned[hp]
	return ok && time.Now().Before(exp)
}

func (p *Proxy) learn(hp string) bool {
	p.lmu.Lock()
	defer p.lmu.Unlock()
	now := time.Now()
	if p.learned == nil {
		p.learned = map[string]time.Time{}
	}
	if _, ok := p.learned[hp]; !ok && len(p.learned) >= learnedMax {
		for k, exp := range p.learned {
			if now.After(exp) {
				delete(p.learned, k)
			}
		}
		if len(p.learned) >= learnedMax {
			return false
		}
	}
	p.learned[hp] = now.Add(learnedTTL)
	return true
}

// rewriteRedirect points a redirect to another plain-HTTP host back at this
// listener, so the client keeps going through YTGate.
func (p *Proxy) rewriteRedirect(resp *http.Response, port string) error {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return nil
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Host == "" || loc.Scheme != "http" {
		return nil
	}
	if sni.Allowed(loc.Hostname(), p.Allowed) || !publicTarget(loc.Hostname()) {
		return nil
	}
	hp := loc.Host
	if loc.Port() == "" {
		hp = net.JoinHostPort(loc.Hostname(), "80")
	}
	clientHost, _ := resp.Request.Context().Value(keyClientHost).(string)
	if clientHost == "" || !p.learn(hp) {
		return nil
	}
	rewritten := "http://" + clientHost + redirectPrefix + url.PathEscape(hp) + loc.EscapedPath()
	if loc.RawQuery != "" {
		rewritten += "?" + loc.RawQuery
	}
	resp.Header.Set("Location", rewritten)
	return nil
}

// publicTarget accepts public IP literals and dotted host names; private,
// loopback and link-local addresses are never proxied.
func publicTarget(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return strings.Contains(h, ".") && !strings.HasSuffix(h, ".local") && !strings.HasSuffix(h, ".lan") && !strings.HasSuffix(h, ".internal")
}

func hostOnly(h string) string {
	if hh, _, err := net.SplitHostPort(h); err == nil {
		return hh
	}
	return strings.Trim(h, "[]")
}

func clientIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// dialContext dials an upstream through the egress Route and counts its bytes
// in Stats under the client's address.
func (p *Proxy) dialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	name, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip, _ := ctx.Value(keyClientIP).(string)
	gen := p.generation()
	r := p.Route(name, port)
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	up, err := r.Dial(dctx, "tcp", addr)
	cancel()
	if err != nil && r.Fallback != nil {
		log.Printf("proxy: %s: dial %s via %s: %v; using %s", ip, name, r.Server, err, r.Fallback.Server)
		r = *r.Fallback
		dctx, cancel = context.WithTimeout(ctx, dialTimeout)
		up, err = r.Dial(dctx, "tcp", addr)
		cancel()
	}
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	if !p.track(up, gen) {
		return nil, errors.New("connection closed during dial")
	}
	sc := &statConn{Conn: up, p: p, ip: ip, path: r.Path, server: r.Server, stop: make(chan struct{})}
	go sc.flushLoop()
	return sc, nil
}

// statConn counts the bytes of an upstream connection and reports them to
// Stats every second, so long streams show up while they run.
type statConn struct {
	net.Conn
	p      *Proxy
	ip     string
	path   stats.Path
	server string
	rx, tx atomic.Int64
	once   sync.Once
	stop   chan struct{}
}

func (c *statConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.rx.Add(int64(n))
	return n, err
}

func (c *statConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.tx.Add(int64(n))
	return n, err
}

func (c *statConn) Close() error {
	c.once.Do(func() { close(c.stop) })
	c.p.untrack(c.Conn)
	return nil
}

func (c *statConn) flushLoop() {
	var lrx, ltx int64
	flush := func() {
		crx, ctx := c.rx.Load(), c.tx.Load()
		if crx != lrx || ctx != ltx {
			c.p.Stats.Add(c.ip, c.path, c.server, crx-lrx, ctx-ltx)
			lrx, ltx = crx, ctx
		}
	}
	t := time.NewTicker(flushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			flush()
		case <-c.stop:
			flush()
			return
		}
	}
}
