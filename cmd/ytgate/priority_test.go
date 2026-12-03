package main

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"ytgate/internal/router"
	"ytgate/internal/stats"
	"ytgate/internal/tunnel"
)

func TestValidPriority(t *testing.T) {
	for _, tc := range []struct {
		in []string
		ok bool
	}{
		{[]string{"relay", "nordvpn"}, true},
		{[]string{"nordvpn", "relay"}, true},
		{[]string{"relay"}, false},
		{[]string{"relay", "relay"}, false},
		{[]string{"relay", "nordvpn", "proton"}, false},
		{[]string{"relay", "bogus"}, false},
		{nil, false},
	} {
		if got := validPriority(tc.in); got != tc.ok {
			t.Errorf("validPriority(%v) = %v", tc.in, got)
		}
	}
}

func TestPriorityDefaultAndPersist(t *testing.T) {
	a := newTestApp(t)
	a.loadPriority()
	if want := []string{"relay", "nordvpn"}; !slices.Equal(a.priority, want) {
		t.Fatalf("default %v, want %v", a.priority, want)
	}
	if err := a.SetPriority([]string{"relay"}); err == nil || err.Error() != msgBadPriority {
		t.Fatalf("incomplete order accepted: %v", err)
	}
	order := []string{"nordvpn", "relay"}
	if err := a.SetPriority(order); err != nil {
		t.Fatal(err)
	}
	b := newTestApp(t)
	b.st = a.st
	b.loadPriority()
	if !slices.Equal(b.priority, order) {
		t.Fatalf("persisted %v, want %v", b.priority, order)
	}
	if st := a.State(); !slices.Equal(st.Priority, order) {
		t.Fatalf("state priority %v", st.Priority)
	}
}

// A priority.json from when Proton existed keeps the relative order of the
// steps that remain.
func TestPriorityDropsProton(t *testing.T) {
	for _, tc := range []struct{ saved, want []string }{
		{[]string{"relay", "nordvpn", "proton"}, []string{"relay", "nordvpn"}},
		{[]string{"proton", "nordvpn", "relay"}, []string{"nordvpn", "relay"}},
		{[]string{"relay", "proton", "nordvpn"}, []string{"relay", "nordvpn"}},
		{[]string{"proton", "relay"}, []string{"relay", "nordvpn"}},
	} {
		a := newTestApp(t)
		if err := a.st.Save(priorityFile, priorityDoc{Order: tc.saved}); err != nil {
			t.Fatal(err)
		}
		a.loadPriority()
		if !slices.Equal(a.priority, tc.want) {
			t.Errorf("saved %v: got %v, want %v", tc.saved, a.priority, tc.want)
		}
	}
}

func TestVPNAboveRelayKeepsTunnel(t *testing.T) {
	a := newTestApp(t)
	a.priority = []string{"relay", "nordvpn"}
	a.syncVPNFirstLocked()
	if a.PreferVPN() || a.keepTunnelLocked() {
		t.Fatal("relay first: the VPN rests")
	}
	a.priority = []string{"nordvpn", "relay"}
	a.syncVPNFirstLocked()
	if !a.PreferVPN() || !a.keepTunnelLocked() {
		t.Fatal("NordVPN above the relay: the tunnel stays and carries YouTube")
	}
}

// upTunnel is a tunnel that always handshakes and dials.
type upTunnel struct{}

func (upTunnel) SetPeer(tunnel.Peer) error { return nil }
func (upTunnel) Down() error               { return nil }
func (upTunnel) LastHandshake() time.Time  { return time.Now().Add(time.Second) }
func (upTunnel) DialContext(context.Context, string, string) (net.Conn, error) {
	c, s := net.Pipe()
	s.Close()
	return c, nil
}

func TestEgressPrefersConnectedVPN(t *testing.T) {
	a := newTestApp(t)
	noDial := func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
	rt := router.New(upTunnel{}, noDial, func() {}, time.Now, a.st)
	rt.Connect(tunnel.Peer{Name: "AL#134"})
	rt.Tick(context.Background())
	if rt.Status().State != router.StateConnected {
		t.Fatalf("state %s", rt.Status().State)
	}
	prefer, closed := false, 0
	e := &egress{pool: &fakePool{active: "203.0.113.11"}, rt: rt, direct: noDial, closeAll: func() { closed++ }, preferVPN: func() bool { return prefer }}
	if r := e.Route("rr1---sn-x.googlevideo.com", "443"); r.Path != stats.PathRelay {
		t.Fatalf("relay first: %+v", r)
	}
	prefer = true
	if r := e.Route("rr1---sn-x.googlevideo.com", "443"); r.Path != stats.PathTunnel {
		t.Fatalf("VPN above relay and connected: %+v", r)
	}
	e.vpnSwitched()
	if closed != 1 {
		t.Fatal("a VPN change must move streams when the VPN carries YouTube")
	}
	rt.Disconnect()
	if r := e.Route("rr1---sn-x.googlevideo.com", "443"); r.Path != stats.PathRelay {
		t.Fatalf("VPN above relay but down: relay, got %+v", r)
	}
}

// Regression: connectLocked holds a.mu and the router's onSwitch reaches
// PreferVPN; it must not take a.mu again.
func TestConnectWhileRelayActiveDoesNotDeadlock(t *testing.T) {
	a := newTestApp(t)
	a.nordKey = testKey
	a.priority = []string{"relay", "nordvpn"}
	noDial := func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
	eg := &egress{pool: &fakePool{active: "203.0.113.11"}, direct: noDial, closeAll: func() {}, preferVPN: a.PreferVPN}
	a.rt = router.New(upTunnel{}, noDial, eg.vpnSwitched, time.Now, a.st)
	eg.rt = a.rt
	if err := a.Connect("AL#134"); err != nil {
		t.Fatal(err)
	}
	a.rt.Tick(context.Background())
	if a.rt.Status().State != router.StateConnected {
		t.Fatalf("state %s", a.rt.Status().State)
	}
	other := ""
	for _, s := range a.servers.Servers {
		if s.Name != "AL#134" && s.Country == "AL" {
			other = s.Name
			break
		}
	}
	if other == "" {
		t.Fatal("no second server in the list")
	}
	done := make(chan error, 1)
	go func() { done <- a.Connect(other) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Connect deadlocked")
	}
}
