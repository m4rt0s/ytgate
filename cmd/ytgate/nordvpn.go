package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"ytgate/internal/nordvpn"
	"ytgate/internal/serverlist"
	"ytgate/internal/web"
)

const (
	nordFile     = "nordvpn.json"
	msgNordToken = "NordVPN ha rechazado el token. Genera uno nuevo en Nord Account (NordVPN → Configuración manual)."
	msgNordNoKey = "Pega tu token de acceso de NordVPN."
)

// nordDoc keeps the access token (to fetch the key again) and the NordLynx
// key itself; the file is 0600 inside the 0700 data directory.
type nordDoc struct {
	Token      string
	PrivateKey string
}

func (a *app) loadNord() {
	var nd nordDoc
	if err := a.st.Load(nordFile, &nd); err != nil {
		log.Printf("load nordvpn credentials: %v", err)
	}
	if nd.PrivateKey != "" && validKey(nd.PrivateKey) == nil {
		a.nordToken, a.nordKey = nd.Token, nd.PrivateKey
	}
}

// NordLogin exchanges an access token for the account's NordLynx key.
func (a *app) NordLogin(token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return web.UserError(http.StatusBadRequest, msgNordNoKey)
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiTimeout)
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

func (a *app) kickServers() {
	select {
	case a.serversKick <- struct{}{}:
	default:
	}
}

// fetchServers downloads the NordVPN server list (public, no token needed).
func (a *app) fetchServers(ctx context.Context) {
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
	a.servers, a.nordErr = list, ""
	a.mu.Unlock()
}

// fetchLoads refreshes the loads of the current server's country.
func (a *app) fetchLoads(ctx context.Context) {
	a.mu.Lock()
	cp := a.servers
	cp.Servers = append([]serverlist.Server(nil), a.servers.Servers...)
	country := ""
	if s, ok := a.findLocked(a.lastServer); ok {
		country = s.Country
	}
	if s, ok := a.findLocked(a.rt.Status().Peer.Name); ok {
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
	if a.servers.Source == nordvpn.Source {
		a.servers = cp
	}
	a.mu.Unlock()
}
