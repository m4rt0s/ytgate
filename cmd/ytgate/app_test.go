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
	"ytgate/internal/proxy"
	"ytgate/internal/router"
	"ytgate/internal/serverlist"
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
		geoKick:     make(chan struct{}, 1),
		serversKick: make(chan struct{}, 1),
		servers:     nordList(),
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

// testKey is a syntactically valid WireGuard private key.
const testKey = "cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA="

func nordList() serverlist.List {
	return serverlist.List{Source: "nordvpn", Servers: []serverlist.Server{
		{Name: "AL#134", Country: "AL", EntryIP: "187.15.130.147", PublicKey: "uZY855vxpVSR5tCNgGrzRp2BbpIZMayutFmuvS3rjS4=", Load: 10, Score: 10, Status: 1, Available: true},
		{Name: "AL#146", Country: "AL", EntryIP: "187.15.130.150", PublicKey: "uZY855vxpVSR5tCNgGrzRp2BbpIZMayutFmuvS3rjS4=", Load: 30, Score: 30, Status: 1, Available: true},
	}}
}

func TestConnectWithoutKeyIsSpanish(t *testing.T) {
	a := newTestApp(t)
	err := a.Connect("AL#134")
	if err == nil || err.Error() != msgNoKey {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.DataDir, "desired.json")); !os.IsNotExist(err) {
		t.Fatalf("desired.json written on failed connect: %v", err)
	}
}

func TestValidKeyErrorsHideKey(t *testing.T) {
	for _, k := range []string{"not-base64-SECRETVALUE!", "U0VDUkVUVkFMVUU="} {
		err := validKey(k)
		if err == nil || strings.Contains(err.Error(), k) || strings.Contains(err.Error(), "SECRET") {
			t.Fatalf("validKey(%q) err = %v", k, err)
		}
	}
	if err := validKey(testKey); err != nil {
		t.Fatal(err)
	}
}

func TestConnectWithNordKey(t *testing.T) {
	a := newTestApp(t)
	a.nordKey = testKey
	if err := a.Connect("AL#134"); err != nil {
		t.Fatal(err)
	}
	if s := a.State(); s.State != "connecting" || s.Server.Name != "AL#134" || s.Server.Country != "AL" {
		t.Fatalf("state %+v", s)
	}
	d, _ := a.rt.LoadDesired()
	if !d.On || d.Server != "AL#134" {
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
	a.nordKey = testKey

	a.restore() // XX#1 is not in the list: stays pending
	if got, _ := a.rt.LoadDesired(); got != want || !a.restorePending || a.rt.Status().State != router.StateDisconnected {
		t.Fatalf("desired %+v pending %v state %s", got, a.restorePending, a.rt.Status().State)
	}

	a.desired.Server = "AL#134"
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

	a.setExit(ex, proxy.Route{Path: stats.PathTunnel, Server: "AL#134"})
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
	a.servers = serverlist.List{Source: "nordvpn", Servers: []serverlist.Server{
		{Name: "AL#38", Country: "AL", Load: 95, Available: true, EntryIP: "1.2.3.4"},
		{Name: "AL#52", Country: "AL", Load: 10, Available: true, EntryIP: "1.2.3.5"},
	}}
	a.autoSwitchTick(time.Now().Add(time.Hour))
	if a.lastAutoSwitch != nil || !a.autoSwitchAt.IsZero() || a.rt.Status().State != router.StateDisconnected {
		t.Fatalf("switched while disconnected: %+v", a.lastAutoSwitch)
	}
}
