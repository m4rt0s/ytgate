package main

import (
	"context"
	"net"
	"testing"

	"ytgate/internal/stats"
)

type fakePool struct{ active string }

func (f *fakePool) Active() string { return f.active }
func (f *fakePool) Dial(context.Context, string, string) (net.Conn, error) {
	return nil, net.ErrClosed
}

func TestEgressRoute(t *testing.T) {
	a := newTestApp(t) // router disconnected: VPN route is direct
	closed := 0
	fp := &fakePool{}
	e := &egress{pool: fp, rt: a.rt, direct: a.rt.Route().Dial, closeAll: func() { closed++ }}

	if r := e.Route("www.youtube.com", "443"); r.Path != stats.PathDirect || r.Fallback != nil {
		t.Fatalf("no relay → VPN router route, got %+v", r)
	}
	e.vpnSwitched()
	if closed != 1 {
		t.Fatal("VPN switch without relay must close connections")
	}

	fp.active = "203.0.113.11"
	r := e.Route("rr1---sn-x.googlevideo.com", "443")
	if r.Path != stats.PathRelay || r.Server != "relay:203.0.113.11" || r.Fallback == nil || r.Fallback.Path != stats.PathDirect {
		t.Fatalf("relay route with VPN fallback, got %+v", r)
	}
	if r := e.Route("www.youtube.com", "80"); r.Path == stats.PathRelay {
		t.Fatal("port 80 must not use the relay")
	}
	if r := e.Route("i.ytimg.com", "443"); r.Path != stats.PathDirect || r.Server != "direct" {
		t.Fatalf("thumbnails direct while relay active, got %+v", r)
	}
	if r := e.Route("music.youtube.com", "443"); r.Path == stats.PathRelay {
		t.Fatal("names the relay does not forward use the VPN route")
	}
	e.vpnSwitched()
	if closed != 1 {
		t.Fatal("VPN switch while a relay is active must not cut videos")
	}
}
