package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"ytgate/internal/nordvpn"
	"ytgate/internal/proton"
	"ytgate/internal/router"
	"ytgate/internal/tunnel"
	"ytgate/internal/web"
)

// VPN providers. Both use WireGuard with the userspace tunnel; they differ in
// how the key and the server list are obtained and in the tunnel address.
const (
	providerProton = "proton"
	providerNord   = "nordvpn"
	providerFile   = "provider.json"
	nordFile       = "nordvpn.json"
	keyNord        = "nordvpn"
)

const (
	msgBadProvider = "Proveedor de VPN desconocido."
	msgNordToken   = "NordVPN ha rechazado el token. Genera uno nuevo en Nord Account (NordVPN → Configuración manual)."
	msgNordNoKey   = "Pega tu token de acceso de NordVPN."
)

func tunnelAddrFor(provider string) netip.Addr {
	if provider == providerNord {
		return netip.MustParseAddr("10.5.0.2")
	}
	return netip.MustParseAddr("10.2.0.2")
}

type providerDoc struct{ Provider string }

// nordDoc keeps the access token (to fetch the key again) and the NordLynx
// key itself; the file is 0600 inside the 0700 data directory.
type nordDoc struct {
	Token      string
	PrivateKey string
}

func (a *app) loadProvider() {
	doc := providerDoc{Provider: providerProton}
	if err := a.st.Load(providerFile, &doc); err != nil {
		log.Printf("load provider (using proton): %v", err)
	}
	if doc.Provider != providerNord {
		doc.Provider = providerProton
	}
	a.provider = doc.Provider
	var nd nordDoc
	if err := a.st.Load(nordFile, &nd); err != nil {
		log.Printf("load nordvpn credentials: %v", err)
	}
	if nd.PrivateKey != "" && validKey(nd.PrivateKey) == nil {
		a.nordToken, a.nordKey = nd.Token, nd.PrivateKey
	}
}

// listLocked is the server list of the active provider.
func (a *app) listLocked() *proton.ServerList {
	return a.listOfLocked(a.provider)
}

func (a *app) listOfLocked(provider string) *proton.ServerList {
	if provider == providerNord {
		return &a.nordServers
	}
	return &a.servers
}

func (a *app) findInLocked(provider, name string) (proton.Server, bool) {
	for _, s := range a.listOfLocked(provider).Servers {
		if s.Name == name {
			return s, true
		}
	}
	return proton.Server{}, false
}

// findAnyLocked looks a server up in both providers' lists, active first.
func (a *app) findAnyLocked(name string) (proton.Server, bool) {
	if s, ok := a.findLocked(name); ok {
		return s, true
	}
	other := providerNord
	if a.provider == providerNord {
		other = providerProton
	}
	return a.findInLocked(other, name)
}

// NordLogin exchanges an access token for the account's NordLynx key.
func (a *app) NordLogin(token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return web.UserError(http.StatusBadRequest, msgNordNoKey)
	}
	ctx, cancel := context.WithTimeout(context.Background(), protonTimeout)
	defer cancel()
	key, err := a.nc.PrivateKey(ctx, token)
	if errors.Is(err, nordvpn.ErrBadToken) {
		return web.UserError(http.StatusUnauthorized, msgNordToken)
	}
	if err != nil {
		log.Printf("nordvpn login: %v", err)
		return web.UserError(http.StatusBadGateway, "No se pudo contactar con NordVPN.")
	}
	if err := validKey(key); err != nil {
		return fmt.Errorf("nordvpn key: %w", err)
	}
	if err := a.st.Save(nordFile, nordDoc{Token: token, PrivateKey: key}); err != nil {
		return err
	}
	a.mu.Lock()
	a.nordToken, a.nordKey, a.nordErr = token, key, ""
	a.mu.Unlock()
	log.Printf("nordvpn: key obtained with the access token")
	a.kickServers()
	return nil
}

func (a *app) NordLogout() error {
	if err := a.st.Save(nordFile, nordDoc{}); err != nil {
		return err
	}
	a.mu.Lock()
	a.nordToken, a.nordKey = "", ""
	a.mu.Unlock()
	return nil
}

// switchProvider moves the VPN to provider p: a new tunnel with the
// provider's address, then (if the VPN was on) server, or the fastest server
// of the same country, connected or in reserve as the relay logic decides.
func (a *app) switchProvider(p, server string) error {
	a.mu.Lock()
	if a.provider == p && server == "" {
		a.mu.Unlock()
		return nil
	}
	if err := a.st.Save(providerFile, providerDoc{Provider: p}); err != nil {
		a.mu.Unlock()
		return err
	}
	st := a.rt.Status()
	name := st.Peer.Name
	if name == "" {
		name = a.lastServer
	}
	country := a.pendingCountry
	if s, ok := a.findAnyLocked(name); ok {
		country = s.Country
	}
	key, err := throwawayKey()
	if err != nil {
		a.mu.Unlock()
		return err
	}
	nt, err := tunnel.New(key, tunnelAddrFor(p), a.tunDNS)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	old := a.tun
	a.tun, a.appliedKey, a.provider = nt, "", p
	a.syncVPNFirstLocked()
	a.lastServer, a.desired.Server = "", server
	a.restorePending = st.State != router.StateDisconnected || server != ""
	a.pendingCountry = country
	a.mu.Unlock()

	a.rt.SetTunnel(nt)
	old.Close()
	log.Printf("vpn provider: %s (was connected to %s, will pick %q in %q)", p, name, server, country)
	a.kickServers()
	a.kickGeo()
	return nil
}

// ConnectOn connects to a server of the given provider ("" = the one in
// use). A server of the other provider switches to it; the priority brings
// the preferred one back later, when nobody is watching.
func (a *app) ConnectOn(provider, server string) error {
	a.mu.Lock()
	same := provider == "" || provider == a.provider
	a.mu.Unlock()
	if same {
		return a.Connect(server)
	}
	if provider != providerProton && provider != providerNord {
		return web.UserError(http.StatusBadRequest, msgBadProvider)
	}
	if server == "" {
		return web.UserError(http.StatusBadRequest, msgNoServer)
	}
	a.mu.Lock()
	if _, ok := a.findInLocked(provider, server); !ok {
		a.mu.Unlock()
		return web.UserError(http.StatusBadRequest, fmt.Sprintf(msgUnknownServer, server))
	}
	if !a.hasCredsLocked(provider) {
		a.mu.Unlock()
		return web.UserError(http.StatusConflict, msgNoKey)
	}
	a.providerSwitchAt = time.Now()
	a.mu.Unlock()
	return a.switchProvider(provider, server)
}

func (a *app) kickServers() {
	select {
	case a.serversKick <- struct{}{}:
	default:
	}
}

func (a *app) fetchNordServers(ctx context.Context) {
	list, err := a.nc.FetchServers(ctx)
	if err != nil {
		log.Printf("nordvpn servers: %v", err)
		a.mu.Lock()
		a.nordErr = "No se pudo descargar la lista de servidores de NordVPN."
		a.mu.Unlock()
		return
	}
	log.Printf("nordvpn servers: %d", len(list.Servers))
	a.mu.Lock()
	a.nordServers, a.nordErr = list, ""
	a.mu.Unlock()
}

// fetchNordLoads refreshes the loads of the current server's country.
func (a *app) fetchNordLoads(ctx context.Context) {
	a.mu.Lock()
	cp := a.nordServers
	cp.Servers = append([]proton.Server(nil), a.nordServers.Servers...)
	country := a.pendingCountry
	if s, ok := a.findAnyLocked(a.lastServer); ok {
		country = s.Country
	}
	if s, ok := a.findAnyLocked(a.rt.Status().Peer.Name); ok {
		country = s.Country
	}
	a.mu.Unlock()
	if cp.Source != nordvpn.Source || country == "" {
		return
	}
	if err := a.nc.FetchLoads(ctx, &cp, country); err != nil {
		log.Printf("nordvpn loads: %v", err)
		return
	}
	a.mu.Lock()
	if a.nordServers.Source == nordvpn.Source {
		a.nordServers = cp
	}
	a.mu.Unlock()
}
