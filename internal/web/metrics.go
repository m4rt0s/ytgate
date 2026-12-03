package web

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"ytgate/internal/stats"
)

// metrics serves GET /metrics in the Prometheus text format 0.0.4. Each
// source (state, traffic, server list) is read once, each under its own lock.
func (d Deps) metrics(w http.ResponseWriter, r *http.Request) {
	st := d.State()
	snap := d.Snapshot()
	list := d.Servers()
	now := time.Now()

	var m metricWriter
	version := d.Version
	if version == "" {
		version = "dev"
	}
	m.family("build_info", "gauge", "Build of the running binary.")
	m.sample("build_info", labels{"version", version}, 1)

	m.family("state", "gauge", "1 for the current tunnel state.")
	for _, s := range []string{"connected", "connecting", "fallback", "disconnected", "standby"} {
		m.sample("state", labels{"state", s}, boolf(st.State == s))
	}
	if !st.Since.IsZero() {
		m.family("state_since_timestamp_seconds", "gauge", "Unix time of the last state change.")
		m.sample("state_since_timestamp_seconds", nil, float64(st.Since.Unix()))
	}
	if st.State != "disconnected" && st.State != "standby" && st.LastHandshake.Year() > 2000 {
		m.family("handshake_age_seconds", "gauge", "Seconds since the last WireGuard handshake.")
		m.sample("handshake_age_seconds", nil, now.Sub(st.LastHandshake).Seconds())
	}

	if st.Server.Name != "" {
		m.family("vpn_server_info", "gauge", "Current (or last) VPN server.")
		m.sample("vpn_server_info", labels{"server", st.Server.Name, "country", st.Server.Country, "city", st.Server.City}, 1)
		for _, s := range list.Servers {
			if s.Name == st.Server.Name && s.Load >= 0 {
				m.family("vpn_server_load_percent", "gauge", "Load of the current VPN server from the latest NordVPN refresh.")
				m.sample("vpn_server_load_percent", nil, float64(s.Load))
				break
			}
		}
	}
	if st.Exit.IP != "" {
		m.family("exit_info", "gauge", "Exit IP and the country Cloudflare and YouTube place it in.")
		m.sample("exit_info", labels{"ip", st.Exit.IP, "geo_country", st.Exit.GeoCountry, "youtube_country", st.Exit.YouTubeCountry}, 1)
	}

	if len(st.Priority) > 0 {
		m.family("priority_rank", "gauge", "Position of each exit step in the priority (1 = first); direct is always last.")
		for i, p := range st.Priority {
			m.sample("priority_rank", labels{"step", p}, float64(i+1))
		}
	}
	m.family("exit_path", "gauge", "1 for the path YouTube leaves through now: relay, vpn or direct.")
	cur := ExitPath(st)
	for _, p := range []string{"relay", "vpn", "direct"} {
		m.sample("exit_path", labels{"path", p}, boolf(cur == p))
	}
	m.family("keep_vpn", "gauge", "1 if the VPN stays connected while a relay works.")
	m.sample("keep_vpn", nil, boolf(st.KeepVPN))
	type syncRow struct {
		kind string
		ok   bool
		last time.Time
		errs int
	}
	var syncs []syncRow
	if ds := st.DNSServer; ds.Kind != "" {
		syncs = append(syncs, syncRow{ds.Kind, ds.OK, ds.LastSync, ds.Errors})
	}
	if h := st.AdGuardHome; h.Enabled {
		syncs = append(syncs, syncRow{"adguard-home", h.OK, h.LastSync, h.Errors})
	}
	if len(syncs) > 0 {
		m.family("adguard_sync_success", "gauge", "1 if the last sync into AdGuard (DNS: active relay; Home: YTGate's IP) worked.")
		for _, r := range syncs {
			m.sample("adguard_sync_success", labels{"kind", r.kind}, boolf(r.ok))
		}
		m.family("adguard_sync_last_timestamp_seconds", "gauge", "Unix time of the last good sync into AdGuard.")
		for _, r := range syncs {
			if !r.last.IsZero() {
				m.sample("adguard_sync_last_timestamp_seconds", labels{"kind", r.kind}, float64(r.last.Unix()))
			}
		}
		m.family("adguard_sync_errors_total", "counter", "Failed syncs into AdGuard since start.")
		for _, r := range syncs {
			m.sample("adguard_sync_errors_total", labels{"kind", r.kind}, float64(r.errs))
		}
	}
	rs := st.Relays
	m.family("relay_enabled", "gauge", "1 if SNI relays are enabled.")
	m.sample("relay_enabled", nil, boolf(rs.Enabled))
	m.family("relay_switches_total", "counter", "Moves to a faster relay since start.")
	m.sample("relay_switches_total", nil, float64(rs.Switches))
	if len(rs.List) > 0 {
		m.family("relay_up", "gauge", "1 if the relay answers TLS for www.youtube.com.")
		for _, r := range rs.List {
			m.sample("relay_up", labels{"relay", r.Addr, "source", r.Source}, boolf(r.Up))
		}
		m.family("relay_usable", "gauge", "1 if the relay is up, in an accepted YouTube country and without CAPTCHA.")
		for _, r := range rs.List {
			m.sample("relay_usable", labels{"relay", r.Addr}, boolf(r.Usable))
		}
		m.family("relay_active", "gauge", "1 for the relay YouTube currently leaves through.")
		for _, r := range rs.List {
			m.sample("relay_active", labels{"relay", r.Addr}, boolf(r.Active))
		}
		m.family("relay_latency_seconds", "gauge", "TCP + TLS handshake time of the last good probe.")
		for _, r := range rs.List {
			if r.LatencyMs > 0 {
				m.sample("relay_latency_seconds", labels{"relay", r.Addr}, r.LatencyMs/1000)
			}
		}
		m.family("relay_speed_bytes_per_second", "gauge", "Smoothed download speed of YouTube's home page through the relay.")
		for _, r := range rs.List {
			if r.Speed > 0 {
				m.sample("relay_speed_bytes_per_second", labels{"relay", r.Addr}, r.Speed)
			}
		}
		m.family("relay_captcha", "gauge", "1 if Google answers the relay with its CAPTCHA page.")
		for _, r := range rs.List {
			m.sample("relay_captcha", labels{"relay", r.Addr, "country", r.Country}, boolf(r.Captcha))
		}
	}

	paths := []struct {
		name string
		p    stats.Path
	}{{"vpn", stats.PathTunnel}, {"direct", stats.PathDirect}, {"relay", stats.PathRelay}}
	m.family("traffic_bytes_total", "counter", "Proxied bytes since start; rx is towards the LAN clients.")
	for _, p := range paths {
		t := snap.Total[p.p]
		m.sample("traffic_bytes_total", labels{"path", p.name, "direction", "rx"}, float64(t.Rx))
		m.sample("traffic_bytes_total", labels{"path", p.name, "direction", "tx"}, float64(t.Tx))
	}
	m.family("traffic_rate_bytes_per_second", "gauge", "Proxied bytes in the last complete second.")
	for _, p := range paths {
		m.sample("traffic_rate_bytes_per_second", labels{"path", p.name, "direction", "rx"}, snap.RateRx[p.p])
		m.sample("traffic_rate_bytes_per_second", labels{"path", p.name, "direction", "tx"}, snap.RateTx[p.p])
	}
	m.family("open_connections", "gauge", "Open proxied connections.")
	m.sample("open_connections", nil, float64(snap.ActiveConns))
	m.family("active_clients", "gauge", "LAN clients seen in the last 10 minutes.")
	m.sample("active_clients", nil, float64(len(snap.Clients)))
	if len(snap.Clients) > 0 {
		clients := append([]stats.Client(nil), snap.Clients...)
		sort.Slice(clients, func(i, j int) bool { return clients[i].IP < clients[j].IP })
		m.family("client_traffic_bytes", "gauge", "Bytes per LAN client while it stays in the 10-minute window.")
		for _, c := range clients {
			m.sample("client_traffic_bytes", labels{"client", c.IP, "direction", "rx"}, float64(c.Rx))
			m.sample("client_traffic_bytes", labels{"client", c.IP, "direction", "tx"}, float64(c.Tx))
		}
	}

	m.family("auto_switches_total", "counter", "Automatic switches to a less loaded server since start.")
	m.sample("auto_switches_total", nil, float64(st.AutoSwitches))
	m.family("auto_switch_enabled", "gauge", "1 if the automatic switch is on.")
	m.sample("auto_switch_enabled", nil, boolf(st.AutoSwitch))

	m.family("server_list_source", "gauge", "Where the server list comes from.")
	m.sample("server_list_source", labels{"source", list.Source}, 1)
	avail := 0
	for _, s := range list.Servers {
		if s.Available {
			avail++
		}
	}
	m.family("servers_available", "gauge", "Servers usable with this account.")
	m.sample("servers_available", nil, float64(avail))

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(m.b.String()))
}

const metricPrefix = "ytgate_"

// labels is a flat list of name, value pairs.
type labels []string

type metricWriter struct{ b strings.Builder }

func (m *metricWriter) family(name, typ, help string) {
	fmt.Fprintf(&m.b, "# HELP %s%s %s\n# TYPE %s%s %s\n", metricPrefix, name, help, metricPrefix, name, typ)
}

func (m *metricWriter) sample(name string, l labels, v float64) {
	m.b.WriteString(metricPrefix + name)
	if len(l) > 0 {
		m.b.WriteByte('{')
		for i := 0; i+1 < len(l); i += 2 {
			if i > 0 {
				m.b.WriteByte(',')
			}
			m.b.WriteString(l[i] + `="` + escapeLabel(l[i+1]) + `"`)
		}
		m.b.WriteByte('}')
	}
	m.b.WriteString(" " + strconv.FormatFloat(v, 'f', -1, 64) + "\n")
}

// escapeLabel escapes a label value: backslash, double quote and newline.
func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// ExitPath is where YouTube leaves through now, as the UI shows it: the
// active relay unless NordVPN ranks above it and is connected; else the VPN
// when connected; else directly.
func ExitPath(st State) string {
	vpnFirst := false
	for _, s := range st.Priority {
		if s == "relay" {
			break
		}
		if s == "nordvpn" {
			vpnFirst = true
			break
		}
	}
	switch {
	case st.Relays.Active != "" && !(vpnFirst && st.State == "connected"):
		return "relay"
	case st.State == "connected":
		return "vpn"
	}
	return "direct"
}

func boolf(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
