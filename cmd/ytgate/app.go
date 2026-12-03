package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"ytgate/internal/adguard"
	"ytgate/internal/config"
	"ytgate/internal/geo"
	"ytgate/internal/nordvpn"
	"ytgate/internal/proxy"
	"ytgate/internal/relay"
	"ytgate/internal/router"
	"ytgate/internal/serverlist"
	"ytgate/internal/stats"
	"ytgate/internal/store"
	"ytgate/internal/tunnel"
	"ytgate/internal/web"
)

const (
	wgPort     = 51820
	apiTimeout = 90 * time.Second
)

// tunnelAddr is the address NordLynx gives every client inside the tunnel.
var tunnelAddr = netip.MustParseAddr("10.5.0.2")

// Texts shown in the UI.
const (
	msgNoKey         = "Pega tu token de NordVPN en la pestaña VPN."
	msgNoServer      = "Elige un servidor."
	msgUnknownServer = "El servidor %s no está en la lista."
	msgBadServer     = "El servidor %s no tiene una dirección válida."
)

// app holds the wiring between the packages and implements web.Deps.
type app struct {
	cfg    config.Config
	st     store.Store
	stats  *stats.Stats
	tun    *tunnel.Tunnel
	rt     *router.Router
	relays *relay.Pool
	dns    *adguard.Syncer     // active relay → AdGuard DNS for devices away from home
	home   *adguard.HomeSyncer // AdGuard Home rewrites → YTGate, for the LAN

	geoKick     chan struct{} // buffered(1): schedule an exit check soon
	serversKick chan struct{} // buffered(1): fetch the server list now

	mu             sync.Mutex
	appliedKey     string // key currently set on the tunnel ("" = throwaway)
	servers        serverlist.List
	lastServer     string
	exit           geo.Exit
	exitPath       stats.Path // route the exit was measured on
	exitServer     string
	desired        router.Desired
	restorePending bool // desired.On but not restored yet (no key or server)

	autoSwitch     bool              // setting, persisted in autoswitch.json
	autoSwitchAt   time.Time         // last automatic switch attempt (cooldown)
	lastAutoSwitch *autoSwitchRecord // last successful one, for the UI
	autoSwitches   int               // successful automatic switches since start

	nc        *nordvpn.Client // NordVPN API
	nordToken string          // access token from Nord Account
	nordKey   string          // NordLynx private key obtained with it
	nordErr   string          // last NordVPN error shown in the UI

	priority []string    // exit order: relay and VPN (priority.json)
	vpnFirst atomic.Bool // the VPN ranks above the relay (read lock-free by egress)

	keepVPN      bool      // keep the tunnel up even while a relay works (keepvpn.json)
	relayOKSince time.Time // tick loop only: since when a relay has been usable
}

func (a *app) findLocked(name string) (serverlist.Server, bool) {
	for _, s := range a.servers.Servers {
		if s.Name == name {
			return s, true
		}
	}
	return serverlist.Server{}, false
}

// Connect points the tunnel at the named server ("" = the last one).
func (a *app) Connect(name string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.connectLocked(name)
}

func (a *app) connectLocked(name string) error {
	a.restorePending = false
	if name == "" {
		name = a.rt.Status().Peer.Name
	}
	if name == "" {
		name = a.lastServer
	}
	if name == "" {
		return web.UserError(http.StatusBadRequest, msgNoServer)
	}
	key := a.nordKey
	if key == "" {
		return web.UserError(http.StatusConflict, msgNoKey)
	}
	srv, ok := a.findLocked(name)
	if !ok {
		return web.UserError(http.StatusBadRequest, fmt.Sprintf(msgUnknownServer, name))
	}
	ip, err := netip.ParseAddr(srv.EntryIP)
	if err != nil {
		return web.UserError(http.StatusBadGateway, fmt.Sprintf(msgBadServer, name))
	}
	if key != a.appliedKey {
		if err := a.tun.SetPrivateKey(key); err != nil {
			return fmt.Errorf("set key: %w", err) // tunnel errors never include the key
		}
		a.appliedKey = key
	}
	a.lastServer = name
	err = a.rt.Connect(tunnel.Peer{PublicKey: srv.PublicKey, Endpoint: netip.AddrPortFrom(ip, wgPort), Name: name})
	a.kickGeo()
	return err
}

func (a *app) Disconnect() error {
	a.mu.Lock()
	a.restorePending = false
	a.mu.Unlock()
	a.rt.Disconnect()
	a.kickGeo()
	return nil
}

// restore reconnects to the desired server once there is a key and the
// server is in the list. Until then it stays pending; desired.json is never
// rewritten here.
func (a *app) restore() {
	a.mu.Lock()
	pending, name := a.restorePending, a.desired.Server
	hasKey := a.nordKey != ""
	_, found := a.findLocked(name)
	a.mu.Unlock()
	if !pending {
		return
	}
	if !hasKey || !found {
		log.Printf("restore %s: waiting (key %v, in list %v)", name, hasKey, found)
		return
	}
	a.mu.Lock()
	keep := a.keepTunnelLocked()
	a.mu.Unlock()
	if !keep && a.relays != nil && a.relays.Active() != "" {
		a.mu.Lock()
		a.restorePending = false
		a.lastServer = name
		a.mu.Unlock()
		log.Printf("restore: relay %s working, %s in reserve without connecting", a.relays.Active(), name)
		a.rt.Reserve(tunnel.Peer{Name: name})
		return
	}
	log.Printf("restore: connecting to %s", name)
	if err := a.Connect(name); err != nil {
		log.Printf("restore %s: %v", name, err)
	}
}

func (a *app) State() web.State {
	st := a.rt.Status()
	a.mu.Lock()
	defer a.mu.Unlock()
	name := st.Peer.Name
	if name == "" {
		name = a.lastServer
	}
	srv, _ := a.findLocked(name)
	// An exit measured on another route (e.g. direct while connecting) says
	// nothing about the current one: report it unknown until the next check.
	var exit web.Exit
	if path, server := routeOf(st); a.exitPath == path && a.exitServer == server {
		exit = web.Exit{IP: a.exit.IP, GeoCountry: a.exit.GeoCountry, YouTubeCountry: a.exit.YouTubeCountry, CheckedAt: a.exit.CheckedAt}
	}
	return web.State{
		State:         string(st.State),
		Server:        web.Server{Name: name, Country: srv.Country, City: srv.City},
		Exit:          exit,
		Since:         st.Since,
		LastHandshake: st.LastHandshake,
		AutoSwitch:    a.autoSwitch,
		AutoSwitches:  a.autoSwitches,
		LastAutoSwitch: func() *web.AutoSwitch {
			r := a.lastAutoSwitch
			if r == nil {
				return nil
			}
			return &web.AutoSwitch{From: r.From, To: r.To, FromLoad: r.FromLoad, ToLoad: r.ToLoad, At: r.At}
		}(),
		Relays:      a.relayState(),
		KeepVPN:     a.keepVPN,
		Nord:        web.NordAccount{LoggedIn: a.nordKey != "", Error: a.nordErr},
		Priority:    append([]string(nil), a.priority...),
		DNSServer:   a.dnsServerState(),
		AdGuardHome: a.adguardHomeState(),
	}
}

func (a *app) relayState() web.Relays {
	if a.relays == nil {
		return web.Relays{}
	}
	c := a.relays.Config()
	out := web.Relays{Enabled: c.Enabled, DoH: a.cfg.RelayDoH != "", Active: a.relays.Active(),
		Countries: a.relays.Countries(), Manual: c.Relays, Switches: a.relays.Switches(), List: []web.Relay{}}
	for _, s := range a.relays.Statuses() {
		out.List = append(out.List, web.Relay{Addr: s.Addr, Source: s.Source, Up: s.Up, Known: s.Known,
			Active: s.Active, Usable: s.Usable, LatencyMs: float64(s.Latency.Microseconds()) / 1000,
			CheckedAt: s.CheckedAt, Err: s.Err, Speed: s.Speed, Country: s.Country, Captcha: s.Captcha,
			MeasuredAt: s.MeasuredAt, MeasureErr: s.MeasureErr})
	}
	return out
}

// SetRelays saves and applies the relay setting (manual relays only; the
// discovered ones come from RELAY_DOH).
func (a *app) SetRelays(enabled bool, manual []string) error {
	if err := a.relays.SetConfig(relay.Config{Enabled: enabled, Relays: manual}); err != nil {
		return err
	}
	log.Printf("relays: enabled=%v manual=%v", enabled, manual)
	return nil
}

func (a *app) Servers() serverlist.List {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.servers
}

// validKey checks a WireGuard private key. Errors never include the key.
func validKey(key string) error {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return errors.New("wireguard key: not valid base64")
	}
	if len(raw) != 32 {
		return fmt.Errorf("wireguard key: %d bytes, want 32", len(raw))
	}
	return nil
}

// setExit records an exit check and the route it was measured on.
func (a *app) setExit(ex geo.Exit, rt proxy.Route) {
	a.mu.Lock()
	a.exit, a.exitPath, a.exitServer = ex, rt.Path, rt.Server
	a.mu.Unlock()
}

// routeOf mirrors Router.Route for a Status snapshot, so the exit shown
// matches the state shown.
func routeOf(st router.Status) (stats.Path, string) {
	if st.State == router.StateConnected {
		return stats.PathTunnel, st.Peer.Name
	}
	return stats.PathDirect, "direct"
}

func (a *app) kickGeo() {
	select {
	case a.geoKick <- struct{}{}:
	default:
	}
}

// throwawayKey returns a random WireGuard private key, used only so the
// tunnel exists before a real key is known. It is never persisted.
func throwawayKey() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return base64.StdEncoding.EncodeToString(k[:]), nil
}
