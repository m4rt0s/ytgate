package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ytgate/internal/config"
	"ytgate/internal/geo"
	"ytgate/internal/proton"
	"ytgate/internal/proxy"
	"ytgate/internal/router"
	"ytgate/internal/stats"
	"ytgate/internal/store"
	"ytgate/internal/tunnel"
	"ytgate/internal/web"
)

func newTestApp(t *testing.T) *app {
	t.Helper()
	dir := t.TempDir()
	st := store.Store{Dir: dir}
	a := &app{
		cfg:         config.Config{DataDir: dir},
		st:          st,
		stats:       stats.New(time.Now),
		pc:          &proton.Client{Store: st},
		geoKick:     make(chan struct{}, 1),
		serversKick: make(chan struct{}, 1),
		servers:     proton.FallbackServers(),
	}
	key, err := throwawayKey()
	if err != nil {
		t.Fatal(err)
	}
	if a.tun, err = tunnel.New(key, tunnelAddr, []netip.Addr{tunnelAddr}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.tun.Close)
	noDial := func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
	a.rt = router.New(a.tun, noDial, func() {}, time.Now, st)
	return a
}

func TestConnectWithoutKeyIsSpanish(t *testing.T) {
	a := newTestApp(t)
	err := a.Connect("AL#38")
	if err == nil || err.Error() != msgNoKey {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.DataDir, "desired.json")); !os.IsNotExist(err) {
		t.Fatalf("desired.json written on failed connect: %v", err)
	}
}

func TestManualKeyErrorsHideKey(t *testing.T) {
	a := newTestApp(t)
	for _, k := range []string{"not-base64-SECRETVALUE!", "U0VDUkVUVkFMVUU="} {
		err := a.SetManualKey(k)
		if err == nil || strings.Contains(err.Error(), k) || strings.Contains(err.Error(), "SECRET") {
			t.Fatalf("SetManualKey(%q) err = %v", k, err)
		}
	}
}

func TestManualKeyConnectsAndPersists(t *testing.T) {
	a := newTestApp(t)
	key, _ := throwawayKey()
	if err := a.SetManualKey(key); err != nil {
		t.Fatal(err)
	}
	if err := a.Connect("AL#38"); err != nil {
		t.Fatal(err)
	}
	s := a.State()
	if s.State != "connecting" || s.KeySource != keyManual || s.Server.Name != "AL#38" {
		t.Fatalf("state %+v", s)
	}
	info, err := os.Stat(filepath.Join(a.cfg.DataDir, manualKeyFile))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("manual key file: %v %v", info, err)
	}
	d, _ := a.rt.LoadDesired()
	if !d.On || d.Server != "AL#38" {
		t.Fatalf("desired %+v", d)
	}
}

func TestRestoreWaitsWithoutRewritingDesired(t *testing.T) {
	a := newTestApp(t)
	want := router.Desired{On: true, Server: "XX#1"}
	if err := a.st.Save("desired.json", want); err != nil {
		t.Fatal(err)
	}
	a.desired, a.restorePending = want, true
	key, _ := throwawayKey()
	a.manualKey = key

	a.restore() // XX#1 is not in the list: stays pending
	if got, _ := a.rt.LoadDesired(); got != want || !a.restorePending || a.rt.Status().State != router.StateDisconnected {
		t.Fatalf("desired %+v pending %v state %s", got, a.restorePending, a.rt.Status().State)
	}

	a.desired.Server = "AL#38"
	a.restore()
	if a.restorePending || a.rt.Status().State != router.StateConnecting {
		t.Fatalf("pending %v state %s", a.restorePending, a.rt.Status().State)
	}
}

// An exit measured on another route (e.g. the direct path while connecting)
// must not be shown as the current one.
func TestStateHidesExitFromOtherRoute(t *testing.T) {
	a := newTestApp(t)
	ex := geo.Exit{IP: "1.2.3.4", GeoCountry: "ES", YouTubeCountry: "ES", CheckedAt: time.Now()}

	a.setExit(ex, a.rt.Route()) // router disconnected: measured direct
	if got := a.State().Exit; got.IP != ex.IP || got.YouTubeCountry != "ES" || got.CheckedAt.IsZero() {
		t.Fatalf("exit from current route hidden: %+v", got)
	}

	a.setExit(ex, proxy.Route{Path: stats.PathTunnel, Server: "AL#38"})
	if got := a.State().Exit; got != (web.Exit{}) {
		t.Fatalf("exit from another route shown: %+v", got)
	}
}

func TestAutoSwitchSettingDefaultsOnAndPersists(t *testing.T) {
	a := newTestApp(t)
	a.loadAutoSwitch()
	if !a.autoSwitch || !a.State().AutoSwitch {
		t.Fatal("auto switch must default to on")
	}
	if err := a.SetAutoSwitch(false); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(a.cfg.DataDir, autoSwitchFile))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("setting file: %v %v", info, err)
	}
	b := newTestApp(t)
	b.st = a.st
	b.loadAutoSwitch()
	if b.autoSwitch {
		t.Fatal("off setting not restored")
	}
	if a.State().LastAutoSwitch != nil {
		t.Fatal("lastAutoSwitch set without a switch")
	}
}

// Without a connected tunnel the evaluation does nothing, whatever the loads.
func TestAutoSwitchTickNeedsConnected(t *testing.T) {
	a := newTestApp(t)
	a.autoSwitch = true
	a.servers = proton.ServerList{Source: "proton", Servers: []proton.Server{
		{Name: "AL#38", Country: "AL", Load: 95, Available: true, EntryIP: "1.2.3.4"},
		{Name: "AL#52", Country: "AL", Load: 10, Available: true, EntryIP: "1.2.3.5"},
	}}
	a.autoSwitchTick(time.Now().Add(time.Hour))
	if a.lastAutoSwitch != nil || !a.autoSwitchAt.IsZero() || a.rt.Status().State != router.StateDisconnected {
		t.Fatalf("switched while disconnected: %+v", a.lastAutoSwitch)
	}
}

func TestSetProviderSwitchesTunnelAndPicksSameCountry(t *testing.T) {
	a := newTestApp(t)
	a.relays = nil
	a.provider = providerProton
	a.tunDNS = []netip.Addr{tunnelAddr}
	a.restorePending = false
	a.lastServer = "AL#38" // fallback list has Albania
	a.nordServers = proton.ServerList{Source: "nordvpn", Servers: []proton.Server{
		{Name: "AL#133", Country: "AL", EntryIP: "187.15.130.146", PublicKey: "uZY855vxpVSR5tCNgGrzRp2BbpIZMayutFmuvS3rjS4=", Load: 40, Score: 40, Status: 1, Available: true},
		{Name: "AL#134", Country: "AL", EntryIP: "187.15.130.147", PublicKey: "uZY855vxpVSR5tCNgGrzRp2BbpIZMayutFmuvS3rjS4=", Load: 10, Score: 10, Status: 1, Available: true},
		{Name: "AL#109", Country: "AL", EntryIP: "1.1.1.1", PublicKey: "uZY855vxpVSR5tCNgGrzRp2BbpIZMayutFmuvS3rjS4=", Load: 1, Score: 1, Status: 1, Available: true, SmartRouting: true},
	}}
	a.nordKey = "cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA="
	if err := a.Connect("AL#38"); err == nil || err.Error() != msgNoKey {
		// No Proton key in tests; pretend the VPN was on via restorePending below.
		t.Logf("connect: %v", err)
	}
	old := a.tun
	// Mark the VPN as wanted so the switch reconnects.
	a.rt.Reserve(tunnel.Peer{Name: "AL#38"})
	if err := a.SetProvider(providerNord); err != nil {
		t.Fatal(err)
	}
	if a.tun == old || a.provider != providerNord || !a.restorePending || a.pendingCountry != "Albania" && a.pendingCountry != "AL" {
		t.Fatalf("tun swapped %v provider %s pending %v country %q", a.tun != old, a.provider, a.restorePending, a.pendingCountry)
	}
	if err := a.SetProvider("bogus"); err == nil {
		t.Fatal("unknown provider accepted")
	}
	a.pendingCountry = "AL"
	a.restore()
	st := a.rt.Status()
	if st.Peer.Name != "AL#134" {
		t.Fatalf("must pick the least loaded physical server in the same country, got %+v", st)
	}
	if src, _ := a.keyLocked(); src != keyNord {
		t.Fatalf("key source %s", src)
	}
}
