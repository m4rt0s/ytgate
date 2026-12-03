package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"ytgate/internal/adguard"
	"ytgate/internal/relay"
	"ytgate/internal/store"
	"ytgate/internal/web"
)

const dnsServerTimeout = 30 * time.Second

// newDNSSync builds the sync of the active relay into a DNS server for
// devices away from home. It only reads the relay pool (its own lock) and
// never takes app.mu, so it is safe from any goroutine.
func newDNSSync(st store.Store, pool *relay.Pool) *adguard.Syncer {
	exact, suffixes := relay.Forwarded()
	return &adguard.Syncer{Active: pool.Active, Store: st, Exact: exact, Suffixes: suffixes}
}

// dnsServerState is the sync status for the UI and /metrics.
func (a *app) dnsServerState() web.DNSServer {
	if a.dns == nil {
		return web.DNSServer{}
	}
	s := a.dns.Status()
	return web.DNSServer{Kind: s.Kind, HasKey: s.HasKey, ServerID: s.ServerID, ServerName: s.ServerName,
		Relay: s.Relay, OK: s.OK, LastSync: s.LastSync, LastWrite: s.LastWrite, Err: s.Err, Errors: s.Errors}
}

// SetDNSServer saves the DNS server settings from the web.
func (a *app) SetDNSServer(kind, key, server string) error {
	ctx, cancel := context.WithTimeout(context.Background(), dnsServerTimeout)
	defer cancel()
	return dnsUserErr(a.dns.SetConfig(ctx, kind, key, server))
}

// DNSServers lists the servers of the account behind key ("" = saved key).
func (a *app) DNSServers(key string) ([]web.DNSServerOption, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsServerTimeout)
	defer cancel()
	list, err := a.dns.Servers(ctx, key)
	if err != nil {
		return nil, dnsUserErr(err)
	}
	out := make([]web.DNSServerOption, 0, len(list))
	for _, s := range list {
		out = append(out, web.DNSServerOption{ID: s.ID, Name: s.Name, Default: s.Default, Devices: s.Devices})
	}
	return out, nil
}

func dnsUserErr(err error) error {
	var ue adguard.UserError
	if errors.As(err, &ue) {
		return web.UserError(http.StatusBadRequest, ue.Msg)
	}
	return err
}
