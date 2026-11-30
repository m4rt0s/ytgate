package main

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"ytgate/internal/proton"
	"ytgate/internal/router"
	"ytgate/internal/stats"
	"ytgate/internal/tunnel"
)

func TestValidPriority(t *testing.T) {
	for _, tc := range []struct {
		in []string
		ok bool
	}{
		{[]string{"relay", "nordvpn", "proton"}, true},
		{[]string{"proton", "relay", "nordvpn"}, true},
		{[]string{"relay", "nordvpn"}, false},
		{[]string{"relay", "nordvpn", "nordvpn"}, false},
		{[]string{"relay", "nordvpn", "proton", "direct"}, false},
		{[]string{"relay", "nordvpn", "bogus"}, false},
		{nil, false},
	} {
		if got := validPriority(tc.in); got != tc.ok {
			t.Errorf("validPriority(%v) = %v", tc.in, got)
		}
	}
}

func TestDecideProvider(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	both := []string{providerNord, providerProton}
	for _, tc := range []struct {
		name   string
		in     providerInput
		to, rs string
	}{
		{"no credentials at all", providerInput{state: router.StateFallback, current: providerNord, since: now.Add(-time.Hour)}, "", ""},
		{"user turned the VPN off", providerInput{state: router.StateDisconnected, current: providerProton, order: both}, "", ""},
		{"current lost its credentials", providerInput{state: router.StateDisconnected, restorePending: true, current: providerProton, order: []string{providerNord}}, providerNord, "sin credenciales"},
		{"resting on the backup goes back", providerInput{state: router.StateStandby, current: providerProton, order: both}, providerNord, "en reserva"},
		{"resting on the preferred stays", providerInput{state: router.StateStandby, current: providerNord, order: both}, "", ""},
		{"tunnel down 1 min is not enough", providerInput{state: router.StateFallback, since: now.Add(-time.Minute), current: providerNord, order: both}, "", ""},
		{"tunnel down 2 min fails over", providerInput{state: router.StateFallback, since: now.Add(-failoverAfter), current: providerNord, order: both}, providerProton, "túnel caído"},
		{"backup down too, preferred failed recently", providerInput{state: router.StateFallback, since: now.Add(-5 * time.Minute), current: providerProton, order: both,
			failedAt: map[string]time.Time{providerNord: now.Add(-10 * time.Minute)}}, "", ""},
		{"backup down, preferred failed long ago", providerInput{state: router.StateFallback, since: now.Add(-5 * time.Minute), current: providerProton, order: both,
			failedAt: map[string]time.Time{providerNord: now.Add(-providerRetry)}}, providerNord, "túnel caído"},
		{"only one provider never fails over", providerInput{state: router.StateFallback, since: now.Add(-time.Hour), current: providerNord, order: []string{providerNord}}, "", ""},
		{"backup busy stays", providerInput{state: router.StateConnected, current: providerProton, order: both, lastSwitch: now.Add(-time.Hour)}, "", ""},
		{"backup idle but switched recently stays", providerInput{state: router.StateConnected, idle: true, current: providerProton, order: both, lastSwitch: now.Add(-10 * time.Minute)}, "", ""},
		{"backup idle 30 min later goes back", providerInput{state: router.StateConnected, idle: true, current: providerProton, order: both, lastSwitch: now.Add(-providerRetry)}, providerNord, "vuelta al preferido"},
		{"preferred connected stays", providerInput{state: router.StateConnected, idle: true, current: providerNord, order: both}, "", ""},
	} {
		tc.in.now = now
		to, rs := decideProvider(tc.in)
		if to != tc.to || rs != tc.rs {
			t.Errorf("%s: got %q %q, want %q %q", tc.name, to, rs, tc.to, tc.rs)
		}
	}
}

func TestPriorityDefaultAndPersist(t *testing.T) {
	a := newTestApp(t)
	a.provider = providerNord
	a.loadPriority()
	if want := []string{"relay", "nordvpn", "proton"}; !slices.Equal(a.priority, want) {
		t.Fatalf("default %v, want %v", a.priority, want)
	}
	if err := a.SetPriority([]string{"relay", "proton"}); err == nil || err.Error() != msgBadPriority {
		t.Fatalf("incomplete order accepted: %v", err)
	}
	a.providerSwitchAt = time.Now()
	order := []string{"nordvpn", "relay", "proton"}
	if err := a.SetPriority(order); err != nil {
		t.Fatal(err)
	}
	if !a.providerSwitchAt.IsZero() {
		t.Fatal("a new order must allow going back to the preferred provider at once")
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

func TestVPNAboveRelayKeepsTunnel(t *testing.T) {
	a := newTestApp(t)
	a.provider = providerNord
	a.priority = []string{"relay", "nordvpn", "proton"}
	a.syncVPNFirstLocked()
	if a.PreferVPN() || a.keepTunnelLocked() {
		t.Fatal("relay first: the VPN rests")
	}
	a.priority = []string{"nordvpn", "relay", "proton"}
	a.syncVPNFirstLocked()
	if !a.PreferVPN() || !a.keepTunnelLocked() {
		t.Fatal("NordVPN above the relay: the tunnel stays and carries YouTube")
	}
	a.provider = providerProton // backup in use, ranked below the relay
	a.syncVPNFirstLocked()
	if a.PreferVPN() {
		t.Fatal("Proton below the relay must not take YouTube from it")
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

func nordList() proton.ServerList {
	return proton.ServerList{Source: "nordvpn", Servers: []proton.Server{
		{Name: "AL#134", Country: "AL", EntryIP: "187.15.130.147", PublicKey: "uZY855vxpVSR5tCNgGrzRp2BbpIZMayutFmuvS3rjS4=", Load: 10, Score: 10, Status: 1, Available: true},
		{Name: "AL#146", Country: "AL", EntryIP: "187.15.130.150", PublicKey: "uZY855vxpVSR5tCNgGrzRp2BbpIZMayutFmuvS3rjS4=", Load: 30, Score: 30, Status: 1, Available: true},
	}}
}

func TestConnectOnOtherProvider(t *testing.T) {
	a := newTestApp(t)
	a.relays = nil
	a.provider = providerProton
	a.tunDNS = []netip.Addr{tunnelAddr}
	a.nordServers = nordList()
	if err := a.ConnectOn(providerNord, "AL#146"); err == nil || err.Error() != msgNoKey {
		t.Fatalf("without a Nord key: %v", err)
	}
	a.nordKey = "cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA="
	if err := a.ConnectOn(providerNord, "XX#1"); err == nil {
		t.Fatal("unknown server accepted")
	}
	if err := a.ConnectOn("bogus", "AL#146"); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if err := a.ConnectOn(providerNord, "AL#146"); err != nil {
		t.Fatal(err)
	}
	if a.provider != providerNord || a.providerSwitchAt.IsZero() {
		t.Fatalf("provider %s switchAt %v", a.provider, a.providerSwitchAt)
	}
	a.restore()
	if st := a.rt.Status(); st.Peer.Name != "AL#146" {
		t.Fatalf("must connect to the chosen server, got %+v", st)
	}
}

func TestSwitchProviderKeepsCountryAcrossLists(t *testing.T) {
	a := newTestApp(t)
	a.relays = nil
	a.provider = providerProton
	a.tunDNS = []netip.Addr{tunnelAddr}
	a.nordServers = nordList()
	a.rt.Reserve(tunnel.Peer{Name: "AL#38"}) // Proton server in the fallback list
	if err := a.switchProvider(providerNord, ""); err != nil {
		t.Fatal(err)
	}
	// Switching straight back: the peer is still named after a Proton
	// server while the provider is already Nord; the country must survive.
	a.rt.Reserve(tunnel.Peer{Name: "AL#38"})
	if err := a.switchProvider(providerProton, ""); err != nil {
		t.Fatal(err)
	}
	if a.pendingCountry == "" {
		t.Fatalf("country lost: %q", a.pendingCountry)
	}
}

// Regression: connectLocked holds a.mu and the router's onSwitch reaches
// PreferVPN; it must not take a.mu again.
func TestConnectWhileRelayActiveDoesNotDeadlock(t *testing.T) {
	a := newTestApp(t)
	a.manualKey = "cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA="
	a.provider = providerProton
	a.priority = []string{"relay", "proton", "nordvpn"}
	noDial := func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
	eg := &egress{pool: &fakePool{active: "203.0.113.11"}, direct: noDial, closeAll: func() {}, preferVPN: a.PreferVPN}
	a.rt = router.New(upTunnel{}, noDial, eg.vpnSwitched, time.Now, a.st)
	eg.rt = a.rt
	if err := a.Connect("AL#38"); err != nil {
		t.Fatal(err)
	}
	a.rt.Tick(context.Background())
	if a.rt.Status().State != router.StateConnected {
		t.Fatalf("state %s", a.rt.Status().State)
	}
	other := ""
	for _, s := range a.servers.Servers {
		if s.Name != "AL#38" && s.Country == a.servers.Servers[0].Country {
			other = s.Name
			break
		}
	}
	if other == "" {
		t.Fatal("no second server in the fallback list")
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
