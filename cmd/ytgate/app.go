package main

import (
	"context"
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
	"ytgate/internal/proton"
	"ytgate/internal/proxy"
	"ytgate/internal/relay"
	"ytgate/internal/router"
	"ytgate/internal/stats"
	"ytgate/internal/store"
	"ytgate/internal/tunnel"
	"ytgate/internal/web"
)

const (
	manualKeyFile = "manualkey.json"
	wgPort        = 51820
	protonTimeout = 90 * time.Second

	keyProton = "proton"
	keyManual = "manual"
	keyNone   = "none"
)

// Texts shown in the UI.
const (
	msgNoKey         = "Inicia sesión en Proton o añade una clave WireGuard."
	msgNoServer      = "Elige un servidor."
	msgUnknownServer = "El servidor %s no está en la lista."
	msgBadServer     = "El servidor %s no tiene una dirección válida."
	msgExpired       = "La sesión de Proton ha caducado. Vuelve a iniciar sesión."
	msgHV            = "Proton pide verificación humana. Inténtalo más tarde o usa una clave manual."
	msgNoContact     = "No se pudo contactar con Proton."
)

type manualKeyDoc struct{ PrivateKey string }

// app holds the wiring between the packages and implements web.Deps.
type app struct {
	cfg    config.Config
	st     store.Store
	stats  *stats.Stats
	pc     *proton.Client
	tun    *tunnel.Tunnel
	rt     *router.Router
	relays *relay.Pool
	dns    *adguard.Syncer // active relay → DNS server for devices away from home

	geoKick     chan struct{} // buffered(1): schedule an exit check soon
	serversKick chan struct{} // buffered(1): fetch the Proton list now

	mu             sync.Mutex
	protonKey      string // WireGuard key from keys.json while its certificate is valid
	manualKey      string
	appliedKey     string // key currently set on the tunnel ("" = throwaway)
	servers        proton.ServerList
	lastServer     string
	username       string
	accountErr     string
	exit           geo.Exit
	exitPath       stats.Path // route the exit was measured on
	exitServer     string
	desired        router.Desired
	restorePending bool // desired.On but not restored yet (no key or server)

	autoSwitch     bool              // setting, persisted in autoswitch.json
	autoSwitchAt   time.Time         // last automatic switch attempt (cooldown)
	lastAutoSwitch *autoSwitchRecord // last successful one, for the UI
	autoSwitches   int               // successful automatic switches since start

	provider       string            // providerProton | providerNord (provider.json)
	nc             *nordvpn.Client   // NordVPN API
	nordToken      string            // access token from Nord Account
	nordKey        string            // NordLynx private key obtained with it
	nordErr        string            // last NordVPN error shown in the UI
	nordServers    proton.ServerList // NordVPN WireGuard servers
	tunDNS         []netip.Addr      // resolvers inside the tunnel (to rebuild it)
	pendingCountry string            // after a provider switch: country to pick a server in

	priority           []string              // exit order: relay and providers (priority.json)
	vpnFirst           atomic.Bool           // provider in use ranks above the relay (read lock-free by egress)
	providerSwitchAt   time.Time             // last provider change, automatic or by hand
	providerFailedAt   map[string]time.Time  // when a provider's tunnel was given up
	lastProviderSwitch *providerSwitchRecord // last automatic change, for the UI
	providerSwitches   int                   // automatic changes since start

	keepVPN      bool      // keep the tunnel up even while a relay works (keepvpn.json)
	relayOKSince time.Time // tick loop only: since when a relay has been usable
}

// keyLocked returns the key source to use for the next Connect and its key.
// Proton wins over a manual key while logged in with a valid certificate.
func (a *app) keyLocked() (source, key string) {
	if a.provider == providerNord {
		if a.nordKey != "" {
			return keyNord, a.nordKey
		}
		return keyNone, ""
	}
	switch {
	case a.protonKey != "" && a.pc.LoggedIn():
		return keyProton, a.protonKey
	case a.manualKey != "":
		return keyManual, a.manualKey
	}
	return keyNone, ""
}

func (a *app) findLocked(name string) (proton.Server, bool) {
	for _, s := range a.listLocked().Servers {
		if s.Name == name {
			return s, true
		}
	}
	return proton.Server{}, false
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
	src, key := a.keyLocked()
	if src == keyNone {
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
			return fmt.Errorf("set %s key: %w", src, err) // tunnel errors never include the key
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
	if name == "" && a.pendingCountry != "" { // after a provider switch
		if s, ok := proton.Fastest(*a.listLocked(), a.pendingCountry); ok {
			name = s.Name
		}
	}
	src, _ := a.keyLocked()
	_, found := a.findLocked(name)
	a.mu.Unlock()
	if !pending {
		return
	}
	if src == keyNone || !found {
		log.Printf("restore %s: waiting (key %s, in list %v)", name, src, found)
		return
	}
	a.mu.Lock()
	keep := a.keepTunnelLocked()
	a.mu.Unlock()
	if !keep && a.relays != nil && a.relays.Active() != "" {
		a.mu.Lock()
		a.restorePending, a.pendingCountry = false, ""
		a.lastServer = name
		a.mu.Unlock()
		log.Printf("restore: relay %s working, %s in reserve without connecting", a.relays.Active(), name)
		a.rt.Reserve(tunnel.Peer{Name: name})
		return
	}
	log.Printf("restore: connecting to %s (key %s)", name, src)
	a.mu.Lock()
	a.pendingCountry = ""
	a.mu.Unlock()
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
	src, _ := a.keyLocked()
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
		Account:       web.Account{LoggedIn: a.pc.LoggedIn(), Username: a.username, Error: a.accountErr},
		KeySource:     src,
		AutoSwitch:    a.autoSwitch,
		AutoSwitches:  a.autoSwitches,
		LastAutoSwitch: func() *web.AutoSwitch {
			r := a.lastAutoSwitch
			if r == nil {
				return nil
			}
			return &web.AutoSwitch{From: r.From, To: r.To, FromLoad: r.FromLoad, ToLoad: r.ToLoad, At: r.At}
		}(),
		Relays:   a.relayState(),
		KeepVPN:  a.keepVPN,
		Provider: a.provider,
		Nord:     web.NordAccount{LoggedIn: a.nordKey != "", Error: a.nordErr},

		Priority:         append([]string(nil), a.priority...),
		Preferred:        first(a.vpnOrderLocked()),
		ProviderSwitches: a.providerSwitches,
		ProviderSwitch: func() *web.ProviderSwitch {
			r := a.lastProviderSwitch
			if r == nil {
				return nil
			}
			return &web.ProviderSwitch{From: r.From, To: r.To, Reason: r.Reason, At: r.At}
		}(),
		DNSServer: a.dnsServerState(),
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

func (a *app) Servers() proton.ServerList {
	return a.ServersOf("")
}

// ServersOf is the server list of a provider ("" = the one in use).
func (a *app) ServersOf(provider string) proton.ServerList {
	a.mu.Lock()
	defer a.mu.Unlock()
	if provider == "" {
		provider = a.provider
	}
	return *a.listOfLocked(provider)
}

func (a *app) Login(user, pass string) error {
	ctx, cancel := context.WithTimeout(context.Background(), protonTimeout)
	defer cancel()
	if err := a.pc.Login(ctx, user, pass); err != nil {
		if errors.Is(err, proton.Err2FARequired) {
			a.mu.Lock()
			a.username = user
			a.mu.Unlock()
		}
		return err
	}
	a.mu.Lock()
	a.username = user
	a.mu.Unlock()
	a.afterLogin(ctx)
	return nil
}

func (a *app) Submit2FA(code string) error {
	ctx, cancel := context.WithTimeout(context.Background(), protonTimeout)
	defer cancel()
	if err := a.pc.Submit2FA(ctx, code); err != nil {
		return err
	}
	a.afterLogin(ctx)
	return nil
}

// afterLogin gets the certificate (so the Proton key is ready for Connect)
// and asks the servers loop for the full list.
func (a *app) afterLogin(ctx context.Context) {
	a.mu.Lock()
	a.accountErr = ""
	a.mu.Unlock()
	a.refreshCert(ctx)
	select {
	case a.serversKick <- struct{}{}:
	default:
	}
}

// Logout forgets the session. A running tunnel keeps its key (the
// certificate stays valid until it expires); the next Connect uses the
// manual key, if any.
func (a *app) Logout() error {
	ctx, cancel := context.WithTimeout(context.Background(), protonTimeout)
	defer cancel()
	if err := a.pc.Logout(ctx); err != nil {
		log.Printf("proton logout (session forgotten locally): %v", err)
	}
	a.mu.Lock()
	a.username, a.accountErr = "", ""
	a.mu.Unlock()
	return nil
}

// SetManualKey validates and stores a WireGuard private key. Errors never
// include the key.
func (a *app) SetManualKey(key string) error {
	if err := validKey(key); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.st.Save(manualKeyFile, manualKeyDoc{PrivateKey: key}); err != nil {
		return fmt.Errorf("save manual key: %w", err)
	}
	a.manualKey = key
	return nil
}

func validKey(key string) error {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return errors.New("manual key: not valid base64")
	}
	if len(raw) != 32 {
		return fmt.Errorf("manual key: %d bytes, want 32", len(raw))
	}
	return nil
}

// refreshCert runs EnsureCert while logged in. A failed request still leaves
// the old key usable while its certificate has not expired.
func (a *app) refreshCert(ctx context.Context) {
	if !a.pc.LoggedIn() {
		return
	}
	k, err := a.pc.EnsureCert(ctx)
	if err != nil {
		log.Printf("proton certificate: %v", err)
	}
	usable := k.Ed25519 != nil && k.Certificate != "" && time.Now().Before(k.CertExpires)
	a.mu.Lock()
	if usable {
		a.protonKey = k.WGPrivateKey()
	} else {
		a.protonKey = ""
	}
	a.mu.Unlock()
	a.setAccountErr(err)
}

// setAccountErr shows a Proton failure on the account card (nil clears it).
func (a *app) setAccountErr(err error) {
	msg := ""
	switch {
	case err == nil:
	case errors.Is(err, proton.ErrSessionExpired):
		msg = msgExpired
	case errors.Is(err, proton.ErrHumanVerification):
		msg = msgHV
	default:
		msg = msgNoContact
	}
	a.mu.Lock()
	a.accountErr = msg
	a.mu.Unlock()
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
