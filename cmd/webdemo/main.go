// Command webdemo serves the web UI with fake data, for looking at it without
// a tunnel or a NordVPN account. Development only.
//
//	go run ./cmd/webdemo [-addr :8099] [-relays] [-nokey]
//
// Switch state with /demo/state?s=connected|connecting|fallback|disconnected.
// /demo/autoswitch?s=none hides the last automatic switch, ?s=recent shows one
// from 10 minutes ago. Any NordVPN token is accepted; the AdGuard DNS key
// "bad" is rejected.
package main

import (
	"flag"
	"log"
	"math"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ytgate/internal/serverlist"
	"ytgate/internal/stats"
	"ytgate/internal/web"
)

type demo struct {
	mu       sync.Mutex
	state    string
	server   serverlist.Server
	since    time.Time
	list     serverlist.List
	rx       map[string]int64
	auto     bool
	lastAuto *web.AutoSwitch
	relays   bool // -relays: YouTube through a relay, VPN in reserve
	priority []string
	nord     bool // NordVPN token saved
	dns      web.DNSServer
	home     web.AdGuardHome
}

// setAdGuardHome fakes AdGuard Home: password "bad" is rejected.
func (d *demo) setAdGuardHome(enabled bool, url, user, password, ip string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !enabled {
		d.home.Enabled, d.home.OK, d.home.Err = false, false, ""
		return nil
	}
	switch {
	case url == "":
		return web.UserError(http.StatusBadRequest, "Escribe la dirección de AdGuard Home, por ejemplo http://192.168.0.3.")
	case password == "bad":
		return web.UserError(http.StatusBadRequest, "AdGuard Home rechaza el usuario o la contraseña.")
	case password == "" && !d.home.HasPassword:
		return web.UserError(http.StatusBadRequest, "Escribe el usuario y la contraseña de AdGuard Home.")
	}
	if ip == "" {
		ip = "192.168.0.5"
	}
	d.home = web.AdGuardHome{Enabled: true, URL: url, User: user, HasPassword: true, IP: ip}
	time.AfterFunc(time.Second, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.home.Enabled {
			d.home.OK, d.home.LastSync, d.home.LastWrite = true, time.Now(), time.Now()
		}
	})
	return nil
}

// Fake AdGuard DNS account: the key "bad" is rejected.
var demoDNSServers = []web.DNSServerOption{{ID: "s1", Name: "DNS", Default: true, Devices: 5}, {ID: "s2", Name: "Móviles", Devices: 1}}

func (d *demo) setDNSServer(kind, key, server string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case kind == "":
		d.dns = web.DNSServer{HasKey: d.dns.HasKey}
		return nil
	case kind != "adguard-dns":
		return web.UserError(http.StatusBadRequest, "Ese tipo de servidor DNS todavía no está disponible.")
	case key == "bad":
		return web.UserError(http.StatusBadRequest, "AdGuard DNS rechaza la API key.")
	case key == "" && !d.dns.HasKey:
		return web.UserError(http.StatusBadRequest, "Pega una API key de AdGuard DNS.")
	}
	for _, s := range demoDNSServers {
		if s.ID == server {
			d.dns = web.DNSServer{Kind: kind, HasKey: true, ServerID: s.ID, ServerName: s.Name}
			time.AfterFunc(time.Second, func() {
				d.mu.Lock()
				defer d.mu.Unlock()
				if d.dns.ServerID == s.ID {
					d.dns.OK, d.dns.LastSync, d.dns.LastWrite = true, time.Now(), time.Now()
				}
			})
			return nil
		}
	}
	return web.UserError(http.StatusBadRequest, "Elige el servidor DNS.")
}

func main() {
	addr := flag.String("addr", ":8099", "listen address")
	relays := flag.Bool("relays", false, "YouTube through an SNI relay, VPN in reserve")
	nokey := flag.Bool("nokey", false, "start without a NordVPN token")
	flag.Parse()

	d := &demo{state: "disconnected", since: time.Now().Add(-42 * time.Minute),
		rx: map[string]int64{"direct": 2_300_000_000}, list: fakeList(), nord: !*nokey}
	d.auto = true
	d.server, _ = serverlist.Fastest(d.list, "US")
	d.recentAutoSwitch()

	if *relays {
		d.relays, d.state = true, "standby"
		d.server, _ = serverlist.Fastest(d.list, "CH")
	}

	deps := web.Deps{
		SetRelays:  func(bool, []string) error { return nil },
		SetKeepVPN: func(bool) error { return nil },
		SetPriority: func(order []string) error {
			d.mu.Lock()
			d.priority = order
			d.mu.Unlock()
			return nil
		},
		SetDNSServer:   d.setDNSServer,
		SetAdGuardHome: d.setAdGuardHome,
		DNSServers: func(key string) ([]web.DNSServerOption, error) {
			if key == "bad" {
				return nil, web.UserError(http.StatusBadRequest, "AdGuard DNS rechaza la API key.")
			}
			return demoDNSServers, nil
		},
		NordLogin: func(string) error {
			d.mu.Lock()
			d.nord = true
			d.mu.Unlock()
			return nil
		},
		NordLogout: func() error {
			d.mu.Lock()
			d.nord = false
			d.mu.Unlock()
			return nil
		},
		State:    d.State,
		Snapshot: d.Snapshot,
		Days:     d.Days,
		Servers:  func() serverlist.List { return d.list },
		Connect:  d.Connect,
		Disconnect: func() error {
			d.set("disconnected")
			return nil
		},
		SetAutoSwitch: func(on bool) error {
			d.mu.Lock()
			d.auto = on
			d.mu.Unlock()
			return nil
		},
	}

	mux := http.NewServeMux()
	mux.Handle("/", web.Handler(deps))
	mux.HandleFunc("GET /demo/state", func(w http.ResponseWriter, r *http.Request) {
		d.set(r.URL.Query().Get("s"))
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /demo/autoswitch", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("s") == "none" {
			d.mu.Lock()
			d.lastAuto = nil
			d.mu.Unlock()
		} else {
			d.recentAutoSwitch()
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	log.Printf("webdemo on http://localhost%s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

// recentAutoSwitch fakes an automatic switch 10 minutes ago into the current server.
func (d *demo) recentAutoSwitch() {
	d.mu.Lock()
	defer d.mu.Unlock()
	from := "AL#47"
	for _, s := range d.list.Servers {
		if s.Country == d.server.Country && s.Name != d.server.Name && !s.SmartRouting {
			from = s.Name
			break
		}
	}
	d.lastAuto = &web.AutoSwitch{From: from, To: d.server.Name, FromLoad: 85, ToLoad: d.server.Load, At: time.Now().Add(-10 * time.Minute)}
}

func (d *demo) set(s string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch s {
	case "connected", "connecting", "fallback", "disconnected":
		d.state, d.since = s, time.Now()
	}
}

func (d *demo) Connect(name string) error {
	d.mu.Lock()
	if name != "" {
		for _, s := range d.list.Servers {
			if s.Name == name {
				d.server = s
			}
		}
	}
	d.state, d.since = "connecting", time.Now()
	d.mu.Unlock()
	time.AfterFunc(2*time.Second, func() { d.set("connected") })
	return nil
}

func (d *demo) State() web.State {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := web.State{
		State:          d.state,
		Since:          d.since,
		AutoSwitch:     d.auto,
		LastAutoSwitch: d.lastAuto,
	}
	st.Server = web.Server{Name: d.server.Name, Country: d.server.Country, City: d.server.City}
	st.Nord.LoggedIn = d.nord
	st.DNSServer = d.dns
	st.AdGuardHome = d.home
	if d.dns.OK && d.relays {
		st.DNSServer.Relay = "203.0.113.12"
	}
	st.Priority = d.priority
	if len(st.Priority) == 0 {
		st.Priority = []string{"relay", "nordvpn"}
	}
	if d.relays {
		now := time.Now()
		st.Relays = web.Relays{Enabled: true, DoH: true, Active: "203.0.113.12", Countries: []string{"US", "AL"}, Manual: []string{},
			List: []web.Relay{
				{Addr: "203.0.113.10", Source: "doh", Up: true, Known: true, Usable: true, LatencyMs: 191, Speed: 4.2e6, Country: "US", CheckedAt: now, MeasuredAt: now.Add(-3 * time.Minute)},
				{Addr: "203.0.113.11", Source: "doh", Up: true, Known: true, Usable: true, LatencyMs: 201, Speed: 4.9e6, Country: "US", CheckedAt: now, MeasuredAt: now.Add(-3 * time.Minute)},
				{Addr: "203.0.113.12", Source: "doh", Up: true, Known: true, Active: true, Usable: true, LatencyMs: 174, Speed: 4.9e6, Country: "US", CheckedAt: now, MeasuredAt: now.Add(-3 * time.Minute)},
				{Addr: "203.0.113.13", Source: "doh", Up: true, Known: true, Captcha: true, LatencyMs: 216, Country: "US", CheckedAt: now, MeasuredAt: now.Add(-3 * time.Minute)},
			}}
	}
	switch d.state {
	case "connected":
		st.Exit = web.Exit{IP: "185.159.157.23", GeoCountry: d.server.Country, YouTubeCountry: d.server.Country, CheckedAt: time.Now()}
		st.LastHandshake = time.Now().Add(-17 * time.Second)
	case "connecting":
		st.Exit = web.Exit{IP: "88.27.194.10", GeoCountry: "ES", YouTubeCountry: "ES"}
	case "fallback":
		st.Exit = web.Exit{IP: "88.27.194.10", GeoCountry: "ES", YouTubeCountry: "ES", CheckedAt: time.Now()}
		st.LastHandshake = time.Now().Add(-3 * time.Minute)
	default:
		st.Exit = web.Exit{IP: "88.27.194.10", GeoCountry: "ES", YouTubeCountry: "ES", CheckedAt: time.Now()}
		st.LastHandshake = time.Now().Add(-1 * time.Hour) // stale; the UI hides it
	}
	return st
}

func (d *demo) Snapshot() stats.Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := float64(time.Now().Unix())
	rate := math.Max(0, 900_000+700_000*math.Sin(t/20)+rand.Float64()*400_000)
	snap := stats.Snapshot{
		RateRx:      map[stats.Path]float64{stats.PathTunnel: 0, stats.PathDirect: 0},
		RateTx:      map[stats.Path]float64{stats.PathTunnel: 0, stats.PathDirect: 0},
		ActiveConns: 7,
		Clients: []stats.Client{
			{IP: "192.168.1.31", Rx: 1_240_000_000, Tx: 21_000_000, Conns: 5, LastSeen: time.Now()},
			{IP: "192.168.1.112", Rx: 310_000_000, Tx: 4_000_000, Conns: 2, LastSeen: time.Now()},
		},
	}
	path, key := stats.PathDirect, "direct"
	if d.state == "connected" {
		path, key = stats.PathTunnel, d.server.Name
	}
	if d.relays {
		path, key = stats.PathRelay, "relay:203.0.113.12"
	}
	snap.RateRx[path] = rate
	snap.RateTx[path] = rate / 30
	d.rx[key] += int64(rate)
	return snap
}

func (d *demo) Days() []stats.Day {
	d.mu.Lock()
	defer d.mu.Unlock()
	day := stats.Day{Date: time.Now().Format("2006-01-02"), ByServer: map[string]stats.Totals{}}
	for k, v := range d.rx {
		day.ByServer[k] = stats.Totals{Rx: v, Tx: v / 40}
		day.Rx += v
		day.Tx += v / 40
	}
	days := []stats.Day{}
	if d.relays { // a bit of history for the chart
		for i := 9; i >= 1; i-- {
			date := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
			r := int64((3 + i%4) * 400_000_000)
			v := int64((i % 3) * 150_000_000)
			h := int64((i%2)*60_000_000 + 20_000_000)
			days = append(days, stats.Day{Date: date, Rx: r + v + h, Tx: (r + v + h) / 40, ByServer: map[string]stats.Totals{
				"relay:203.0.113.12": {Rx: r}, "AL#54": {Rx: v}, "direct": {Rx: h}}})
		}
	}
	return append(days, day)
}

func fakeList() serverlist.List {
	cities := map[string][]string{
		"CH": {"Zúrich", "Ginebra"}, "DE": {"Fráncfort", "Berlín"}, "US": {"Nueva York", "Los Ángeles", "Miami"},
		"JP": {"Tokio"}, "GB": {"Londres"}, "FR": {"París"}, "BR": {"São Paulo"}, "IN": {"Bombay"},
	}
	l := serverlist.List{Source: "nordvpn", UpdatedAt: time.Now()}
	for cc, cs := range cities {
		for i := 1; i <= 9; i++ {
			l.Servers = append(l.Servers, serverlist.Server{
				Name: cc + "#" + strconv.Itoa(i*3-1), Country: cc, City: cs[i%len(cs)],
				Load: rand.IntN(95), Score: rand.Float64() * 3, Available: true, Status: 1,
				P2P: i%2 == 0, SmartRouting: strings.Contains("INBR", cc) && i%3 == 0,
			})
		}
	}
	return l
}
