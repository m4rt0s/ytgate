package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"time"

	"ytgate/internal/proxy"
	"ytgate/internal/relay"
	"ytgate/internal/router"
	"ytgate/internal/sni"
	"ytgate/internal/stats"
)

const (
	relayInterval    = 30 * time.Second
	discoverInterval = 10 * time.Minute
	measureInterval  = 10 * time.Minute
	measureFirst     = 20 * time.Second // let the first probes finish
)

// Names that do not depend on the country (thumbnails, avatars) leave
// directly while a relay is active, instead of through the slower VPN.
var directWithRelay = []string{"ytimg.com", "ggpht.com"}

type relayPool interface {
	Active() string
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
}

// egress chooses, per connection, between the active SNI relay, the VPN
// router (tunnel, or direct when the tunnel is down) and the direct path.
type egress struct {
	pool      relayPool
	rt        *router.Router
	direct    func(ctx context.Context, network, addr string) (net.Conn, error)
	closeAll  func()
	preferVPN func() bool // a provider ranked above the relay is in use
}

// Route implements proxy.Proxy.Route.
func (e *egress) Route(host, port string) proxy.Route {
	vpn := e.rt.Route()
	active := e.pool.Active()
	switch {
	case active == "":
		return vpn
	case vpn.Path == stats.PathTunnel && e.preferVPN != nil && e.preferVPN():
		return vpn
	case relay.Supports(host, port):
		return proxy.Route{Dial: e.pool.Dial, Path: stats.PathRelay, Server: "relay:" + active, Fallback: &vpn}
	case sni.Allowed(host, directWithRelay):
		return proxy.Route{Dial: e.direct, Path: stats.PathDirect, Server: "direct"}
	}
	return vpn
}

// vpnSwitched is the router's onSwitch. While a relay carries YouTube, a VPN
// change only affects the few names that use it; those connections are left
// to fail on their own instead of cutting every video.
func (e *egress) vpnSwitched() {
	if e.pool.Active() == "" || (e.preferVPN != nil && e.preferVPN()) {
		e.closeAll()
	}
}

// relayLoop probes the relays now and every 30 s.
func (a *app) relayLoop(ctx context.Context) {
	t := time.NewTicker(relayInterval)
	defer t.Stop()
	for {
		a.relays.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// measureLoop measures speed, YouTube country and CAPTCHA of every relay
// shortly after start and every 10 minutes; a faster relay only takes over
// while nobody is watching YouTube (same rule as the automatic server switch).
func (a *app) measureLoop(ctx context.Context) {
	first := time.NewTimer(measureFirst)
	defer first.Stop()
	t := time.NewTicker(measureInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-first.C:
		case <-t.C:
		}
		a.relays.MeasureAll(ctx, a.stats.Quiet(autoSwitchIdle, autoSwitchIdleBytes))
	}
}

// discoverLoop refreshes the relays from the RELAY_DOH resolver now and
// every 10 minutes. A failed lookup keeps the previous list.
func (a *app) discoverLoop(ctx context.Context, dohURL string) {
	client := &http.Client{Transport: &http.Transport{DialContext: router.DirectDialer(a.cfg.DirectDNS)}}
	t := time.NewTicker(discoverInterval)
	defer t.Stop()
	var last []string
	for {
		addrs, err := relay.Discover(ctx, client, dohURL)
		switch {
		case err != nil:
			log.Printf("relay: discover: %v (keeping %v)", err, last)
		case !equal(addrs, last):
			log.Printf("relay: discovered %v", addrs)
			last = addrs
			a.relays.SetDiscovered(addrs)
			go a.relays.Tick(ctx) // probe new relays without waiting 30 s
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, x := range a {
		seen[x] = true
	}
	for _, x := range b {
		if !seen[x] {
			return false
		}
	}
	return true
}
