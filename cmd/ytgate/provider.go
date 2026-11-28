package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"

	"ytgate/internal/nordvpn"
	"ytgate/internal/proton"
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
	if a.provider == providerNord {
		return &a.nordServers
	}
	return &a.servers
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

// SetProvider switches the VPN provider: a new tunnel with the provider's
// address, then (if the VPN was on) the fastest server of the same country,
// connected or in reserve as the relay logic decides.
func (a *app) SetProvider(p string) error {
	if p != providerProton && p != providerNord {
		return web.UserError(http.StatusBadRequest, msgBadProvider)
	}
	a.mu.Lock()
	if a.provider == p {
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
	country := ""
	if s, ok := a.findLocked(name); ok {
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
	a.lastServer, a.desired.Server = "", ""
	a.restorePending = st.State != "disconnected"
	a.pendingCountry = country
	a.mu.Unlock()

	a.rt.SetTunnel(nt)
	old.Close()
	log.Printf("vpn provider: %s (was connected to %s, will pick a server in %q)", p, name, country)
	a.kickServers()
	a.kickGeo()
	return nil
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
	if s, ok := a.findLocked(a.lastServer); ok {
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
