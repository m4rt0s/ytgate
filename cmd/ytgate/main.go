// Command ytgate proxies YouTube for the LAN through Proton VPN
// (userspace WireGuard) and serves a status page.
//
//	ytgate          run (configuration from the environment)
//	ytgate health   exit 0 if the local web answers /api/state
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"
	_ "time/tzdata" // TZ=Europe/Madrid in a scratch image

	"ytgate/internal/config"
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

// tunnelAddr is Proton's tunnel address (tests); see tunnelAddrFor.
var tunnelAddr = tunnelAddrFor(providerProton)

// version is set at build time (-ldflags "-X main.version=..."); otherwise
// the VCS revision Go embedded, if any.
var version = ""

func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return s.Value[:12]
			}
		}
	}
	return "dev"
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "health" {
		os.Exit(health())
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// health GETs /api/state on the HTTP proxy port with Host 127.0.0.1, which is
// not a proxied domain, so the web UI answers.
func health() int {
	_, port, err := net.SplitHostPort(config.Load(os.Getenv).ProxyHTTP)
	if err != nil {
		fmt.Fprintln(os.Stderr, "health:", err)
		return 1
	}
	cl := http.Client{Timeout: 2 * time.Second}
	resp, err := cl.Get("http://" + net.JoinHostPort("127.0.0.1", port) + "/api/state")
	if err != nil {
		fmt.Fprintln(os.Stderr, "health:", err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "health: status", resp.StatusCode)
		return 1
	}
	return 0
}

func run() error {
	cfg := config.Load(os.Getenv)
	st := store.Store{Dir: cfg.DataDir}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return err
	}

	a := &app{
		cfg:         cfg,
		st:          st,
		stats:       stats.New(time.Now),
		geoKick:     make(chan struct{}, 1),
		serversKick: make(chan struct{}, 1),
		servers:     proton.FallbackServers(),
	}

	var days []stats.Day
	if err := st.Load(statsFile, &days); err != nil {
		log.Printf("load stats (starting empty): %v", err)
	}
	a.stats.Import(days)

	a.pc = &proton.Client{AppVersion: cfg.AppVersion, Store: st}
	if err := a.pc.Init(); err != nil {
		log.Printf("proton init (no session): %v", err)
	}
	var sess proton.Session
	if err := st.Load("session.json", &sess); err == nil && a.pc.LoggedIn() {
		a.username = sess.Username
	}
	a.loadManualKey()
	a.loadAutoSwitch()
	a.loadKeepVPN()
	a.loadProvider()
	a.loadPriority()
	a.nc = &nordvpn.Client{}

	dns, err := config.ParseTunnelDNS(cfg.TunnelDNS)
	if err != nil {
		return fmt.Errorf("TUNNEL_DNS: %w", err)
	}
	initial, err := throwawayKey()
	if err != nil {
		return err
	}
	a.tunDNS = dns
	if a.tun, err = tunnel.New(initial, tunnelAddrFor(a.provider), dns); err != nil {
		return err
	}
	defer func() {
		a.mu.Lock()
		t := a.tun
		a.mu.Unlock()
		t.Close()
	}()

	px := &proxy.Proxy{Allowed: cfg.AllowedDomains, Stats: a.stats}
	direct := router.DirectDialer(cfg.DirectDNS)
	eg := &egress{direct: direct, closeAll: px.CloseAll, preferVPN: a.PreferVPN}
	a.rt = router.New(a.tun, direct, eg.vpnSwitched, time.Now, st)
	a.relays = relay.New(st, relay.Dialer(direct), px.CloseAll, time.Now)
	a.relays.SetCountries(cfg.RelayCountries)
	a.dns = newDNSSync(st, a.relays)
	if err := a.dns.Load(); err != nil {
		log.Printf("load dns server settings: %v", err)
	}
	eg.rt, eg.pool = a.rt, a.relays
	px.Route = eg.Route

	if a.desired, err = a.rt.LoadDesired(); err != nil {
		log.Printf("load desired mode: %v", err)
	}
	a.lastServer = a.desired.Server
	a.restorePending = a.desired.On

	tlsL, err := net.Listen("tcp", cfg.ProxyTLS)
	if err != nil {
		return err
	}
	httpL, err := net.Listen("tcp", cfg.ProxyHTTP)
	if err != nil {
		return err
	}
	// The web UI answers on the HTTP proxy port for any non-YouTube Host;
	// LISTEN_WEB optionally adds a listener of its own.
	handoff := proxy.NewHandoff(httpL.Addr())
	px.Web = handoff.Deliver
	var webL net.Listener
	if cfg.Web != "" {
		if webL, err = net.Listen("tcp", cfg.Web); err != nil {
			return err
		}
	}
	// No WriteTimeout: it would cut the SSE stream.
	srv := &http.Server{Handler: web.Handler(a.deps()), ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	go serve("proxy tls", func() error { return px.ServeTLS(tlsL) })
	go serve("proxy http", func() error { return px.ServeHTTP(httpL) })
	go serve("web", func() error { return srv.Serve(handoff) })
	if webL != nil {
		go serve("web "+cfg.Web, func() error { return srv.Serve(webL) })
	}
	statsDone := make(chan struct{})
	go a.statsLoop(ctx, statsDone)
	go a.tickLoop(ctx)
	go a.certLoop(ctx)
	go a.serversLoop(ctx)
	go a.geoLoop(ctx)
	go a.relayLoop(ctx)
	go a.measureLoop(ctx)
	go a.dns.Run(ctx)
	if cfg.RelayDoH != "" {
		go a.discoverLoop(ctx, cfg.RelayDoH)
	}

	a.mu.Lock()
	src, _ := a.keyLocked()
	a.mu.Unlock()
	log.Printf("ytgate: proxy %s/%s (web on %[2]s by Host), extra web listener %q, data %s, key %s, desired %+v, auto switch %v, app version %s, build %s",
		cfg.ProxyTLS, cfg.ProxyHTTP, cfg.Web, cfg.DataDir, src, a.desired, a.autoSwitch, a.pc.CurrentAppVersion(), buildVersion())

	<-ctx.Done()
	log.Printf("ytgate: shutting down")
	tlsL.Close()
	httpL.Close()
	srv.Close()
	px.CloseAll()
	<-statsDone
	return nil
}

func serve(name string, fn func() error) {
	if err := fn(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("%s: %v", name, err)
	}
}

func (a *app) deps() web.Deps {
	return web.Deps{
		State:         a.State,
		Snapshot:      a.stats.Snapshot,
		Days:          a.stats.Days,
		Servers:       a.Servers,
		Connect:       a.Connect,
		Disconnect:    a.Disconnect,
		Login:         a.Login,
		Submit2FA:     a.Submit2FA,
		Logout:        a.Logout,
		SetManualKey:  a.SetManualKey,
		SetAutoSwitch: a.SetAutoSwitch,
		SetRelays:     a.SetRelays,
		SetKeepVPN:    a.SetKeepVPN,
		ServersOf:     a.ServersOf,
		ConnectOn:     a.ConnectOn,
		SetPriority:   a.SetPriority,
		NordLogin:     a.NordLogin,
		NordLogout:    a.NordLogout,
		SetDNSServer:  a.SetDNSServer,
		DNSServers:    a.DNSServers,
		Version:       buildVersion(),
	}
}

// loadManualKey prefers the key saved from the web over WG_PRIVATE_KEY.
func (a *app) loadManualKey() {
	var doc manualKeyDoc
	if err := a.st.Load(manualKeyFile, &doc); err != nil {
		log.Printf("load manual key: %v", err)
	}
	for _, k := range []struct{ from, key string }{{manualKeyFile, doc.PrivateKey}, {"WG_PRIVATE_KEY", a.cfg.ManualWGKey}} {
		if k.key == "" {
			continue
		}
		if err := validKey(k.key); err != nil {
			log.Printf("ignoring manual key from %s: %v", k.from, err)
			continue
		}
		a.manualKey = k.key
		return
	}
}
