// Package proxy splices client connections to YouTube upstreams without
// decrypting them, choosing the egress path (tunnel or direct) per connection.
package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"ytgate/internal/sni"
	"ytgate/internal/stats"
)

const (
	readNameTimeout = 10 * time.Second
	dialTimeout     = 10 * time.Second
	flushInterval   = time.Second
)

// Route says how to reach the upstream for a new connection.
type Route struct {
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	Path   stats.Path
	Server string
	// Fallback, if set, is dialed when Dial fails (e.g. relay → VPN).
	Fallback *Route
}

type Proxy struct {
	Allowed []string
	// Route picks the egress for a connection to host on port ("443"/"80").
	Route func(host, port string) Route
	Stats *stats.Stats
	// Web, if set, receives the plain-HTTP connections whose Host is not
	// allowed (the request head is replayed), so one port serves both the
	// YouTube proxy and the status page. They are not counted in Stats.
	Web func(net.Conn)

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed uint64 // bumped by CloseAll
}

// ServeTLS accepts connections on l and routes them by TLS SNI.
func (p *Proxy) ServeTLS(l net.Listener) error { return p.serve(l, sni.ReadServerName, "443", nil) }

// ServeHTTP accepts connections on l and routes them by HTTP Host; other
// hosts go to p.Web when set.
func (p *Proxy) ServeHTTP(l net.Listener) error { return p.serve(l, sni.ReadHost, "80", p.Web) }

// ServeHTTPPort is ServeHTTP for another plain-HTTP port: it routes by Host
// and dials the same port upstream. There is no web UI on it.
func (p *Proxy) ServeHTTPPort(l net.Listener, port string) error {
	return p.serve(l, sni.ReadHost, port, nil)
}

type nameReader func(io.Reader) (string, []byte, error)

func (p *Proxy) serve(l net.Listener, read nameReader, port string, web func(net.Conn)) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go p.handle(c, read, port, web)
	}
}

// track registers c; it returns false (and closes c) if CloseAll ran since gen.
func (p *Proxy) track(c net.Conn, gen uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed != gen {
		c.Close()
		return false
	}
	if p.conns == nil {
		p.conns = map[net.Conn]struct{}{}
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	c.Close()
}

func (p *Proxy) generation() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// CloseAll closes every tracked client and upstream connection. Connections
// that were mid-dial with the previous Route are closed as soon as they
// finish dialing; connections accepted afterwards proceed normally.
func (p *Proxy) CloseAll() {
	p.mu.Lock()
	p.closed++
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

func (p *Proxy) handle(client net.Conn, read nameReader, port string, web func(net.Conn)) {
	ip, _, err := net.SplitHostPort(client.RemoteAddr().String())
	if err != nil {
		ip = client.RemoteAddr().String()
	}

	client.SetReadDeadline(time.Now().Add(readNameTimeout))
	name, consumed, err := read(client)
	client.SetReadDeadline(time.Time{})
	allowed := err == nil && sni.Allowed(name, p.Allowed)
	// A complete request head for another host (or none) is for the web UI.
	if !allowed && web != nil && bytes.Contains(consumed, []byte("\r\n\r\n")) {
		web(&prefixConn{Conn: client, r: io.MultiReader(bytes.NewReader(consumed), client)})
		return
	}

	gen := p.generation()
	if !p.track(client, gen) {
		return
	}
	defer p.untrack(client)
	done := p.Stats.ConnOpened(ip)
	defer done()

	if err != nil {
		log.Printf("proxy: %s: reading name: %v", ip, err)
		return
	}
	if !allowed {
		log.Printf("proxy: %s: rejected %q", ip, name)
		return
	}

	// Route is read once, right before dialing; gen is re-read at the same
	// time so a CloseAll between here and the end of the dial kills us.
	gen = p.generation()
	r := p.Route(name, port)
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	up, err := r.Dial(ctx, "tcp", net.JoinHostPort(name, port))
	cancel()
	if err != nil && r.Fallback != nil {
		log.Printf("proxy: %s: dial %s via %s: %v; using %s", ip, name, r.Server, err, r.Fallback.Server)
		r = *r.Fallback
		ctx, cancel = context.WithTimeout(context.Background(), dialTimeout)
		up, err = r.Dial(ctx, "tcp", net.JoinHostPort(name, port))
		cancel()
	}
	if err != nil {
		log.Printf("proxy: %s: dial %s: %v", ip, name, err)
		return
	}
	if !p.track(up, gen) {
		return
	}
	defer p.untrack(up)

	var rx, tx atomic.Int64
	if _, err := up.Write(consumed); err != nil {
		return
	}
	tx.Add(int64(len(consumed)))

	stop := make(chan struct{})
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		var lrx, ltx int64
		flush := func() {
			crx, ctx := rx.Load(), tx.Load()
			if crx != lrx || ctx != ltx {
				p.Stats.Add(ip, r.Path, r.Server, crx-lrx, ctx-ltx)
				lrx, ltx = crx, ctx
			}
		}
		t := time.NewTicker(flushInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				flush()
			case <-stop:
				flush()
				return
			}
		}
	}()

	var once sync.Once
	closeBoth := func() { once.Do(func() { client.Close(); up.Close() }) }
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(countWriter{up, &tx}, client)
		closeBoth()
	}()
	go func() {
		defer wg.Done()
		io.Copy(countWriter{client, &rx}, up)
		closeBoth()
	}()
	wg.Wait()
	close(stop)
	<-flushed
}

// countWriter counts bytes as they are written so long transfers can be
// flushed to Stats while still in flight.
type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n.Add(int64(n))
	return n, err
}
