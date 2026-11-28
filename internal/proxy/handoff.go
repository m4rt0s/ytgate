package proxy

import (
	"io"
	"net"
	"sync"
)

// Handoff is a net.Listener fed by Proxy.ServeHTTP with the plain-HTTP
// connections that are not for an allowed domain (e.g. the status page by
// IP). Serve an http.Server on it; Deliver is Proxy.Web.
type Handoff struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func NewHandoff(addr net.Addr) *Handoff {
	return &Handoff{addr: addr, ch: make(chan net.Conn), done: make(chan struct{})}
}

// Deliver hands c to the next Accept, or closes it once the listener is closed.
func (h *Handoff) Deliver(c net.Conn) {
	select {
	case h.ch <- c:
	case <-h.done:
		c.Close()
	}
}

func (h *Handoff) Accept() (net.Conn, error) {
	select {
	case c := <-h.ch:
		return c, nil
	case <-h.done:
		return nil, net.ErrClosed
	}
}

func (h *Handoff) Close() error {
	h.once.Do(func() { close(h.done) })
	return nil
}

func (h *Handoff) Addr() net.Addr { return h.addr }

// prefixConn replays the bytes already read (the request head) before
// reading from the connection.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(b []byte) (int, error) { return c.r.Read(b) }
