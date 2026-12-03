// Package web serves the LAN status page: a JSON API, a live SSE stream and
// the embedded single-page UI. There is no login; it is meant for the LAN only.
package web

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"sort"
	"strings"
	"time"

	"ytgate/internal/proton"
	"ytgate/internal/stats"
)

//go:embed static
var staticFS embed.FS

// State is the GET /api/state document. main fills it from the router, the
// geo checker and the Proton client.
type State struct {
	State         string    `json:"state"` // connected|connecting|fallback|disconnected
	Server        Server    `json:"server"`
	Exit          Exit      `json:"exit"`
	Since         time.Time `json:"since"`
	LastHandshake time.Time `json:"lastHandshake"`
	Account       Account   `json:"account"`
	KeySource     string    `json:"keySource"` // proton|manual|none

	AutoSwitch     bool        `json:"autoSwitch"`               // switch to a less loaded server when idle
	LastAutoSwitch *AutoSwitch `json:"lastAutoSwitch,omitempty"` // nil until one happened
	AutoSwitches   int         `json:"-"`                        // since start; /metrics only

	Relays  Relays `json:"relays"`
	KeepVPN bool   `json:"keepVpn"` // false = the VPN rests while a relay works

	Provider string      `json:"provider"` // proton|nordvpn
	Nord     NordAccount `json:"nord"`

	// Priority is the exit order (relay, nordvpn, proton); going out directly
	// is always last. Preferred is the first provider with credentials.
	Priority         []string        `json:"priority"`
	Preferred        string          `json:"preferred"`
	ProviderSwitch   *ProviderSwitch `json:"providerSwitch,omitempty"` // last automatic change
	ProviderSwitches int             `json:"-"`                        // since start; /metrics only

	DNSServer DNSServer `json:"dnsServer"`
}

// DNSServer is the DNS server YTGate keeps pointed at the active relay, for
// devices away from home. The API key is never sent back.
type DNSServer struct {
	Kind       string    `json:"kind"` // "" (off) | adguard-dns
	HasKey     bool      `json:"hasKey"`
	ServerID   string    `json:"serverId"`
	ServerName string    `json:"serverName"`
	Relay      string    `json:"relay"` // relay in the rules after the last good sync
	OK         bool      `json:"ok"`
	LastSync   time.Time `json:"lastSync"`
	LastWrite  time.Time `json:"lastWrite"`
	Err        string    `json:"err"`
	Errors     int       `json:"-"` // failed syncs since start; /metrics only
}

// DNSServerOption is one server of the DNS provider account.
type DNSServerOption struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Default bool   `json:"default"`
	Devices int    `json:"devices"`
}

// ProviderSwitch is an automatic move between VPN providers.
type ProviderSwitch struct {
	From   string    `json:"from"`
	To     string    `json:"to"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// NordAccount is the NordVPN access-token login (no password involved).
type NordAccount struct {
	LoggedIn bool   `json:"loggedIn"`
	Error    string `json:"error"`
}

// Relays is the SNI relay pool: when one is active, YouTube leaves through it
// and the VPN is only the fallback.
type Relays struct {
	Enabled   bool     `json:"enabled"`
	DoH       bool     `json:"doh"`    // RELAY_DOH is configured (relays discovered)
	Active    string   `json:"active"` // "" = none usable: VPN or direct
	Countries []string `json:"countries"`
	Manual    []string `json:"manual"`
	List      []Relay  `json:"list"`
	Switches  int      `json:"-"` // moves to a faster relay since start; /metrics only
}

type Relay struct {
	Addr       string    `json:"addr"`
	Source     string    `json:"source"` // doh|manual|doh+manual
	Up         bool      `json:"up"`
	Known      bool      `json:"known"`
	Active     bool      `json:"active"`
	Usable     bool      `json:"usable"`
	LatencyMs  float64   `json:"latencyMs"`
	CheckedAt  time.Time `json:"checkedAt"`
	Err        string    `json:"err"`
	Speed      float64   `json:"speed"` // bytes/s, 0 = not measured
	Country    string    `json:"country"`
	Captcha    bool      `json:"captcha"`
	MeasuredAt time.Time `json:"measuredAt"`
	MeasureErr string    `json:"measureErr"`
}

// AutoSwitch is the last automatic move to a less loaded server.
type AutoSwitch struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	FromLoad int       `json:"fromLoad"`
	ToLoad   int       `json:"toLoad"`
	At       time.Time `json:"at"`
}

type Server struct {
	Name    string `json:"name"`
	Country string `json:"country"`
	City    string `json:"city"`
}

type Exit struct {
	IP             string    `json:"ip"`
	GeoCountry     string    `json:"geoCountry"`
	YouTubeCountry string    `json:"youtubeCountry"`
	CheckedAt      time.Time `json:"checkedAt"`
}

type Account struct {
	LoggedIn bool   `json:"loggedIn"`
	Username string `json:"username"`
	Error    string `json:"error"` // e.g. session expired, shown as is
}

// Deps are the actions and views the web layer needs; main wires them.
type Deps struct {
	State         func() State
	Snapshot      func() stats.Snapshot
	Days          func() []stats.Day
	Servers       func() proton.ServerList
	Connect       func(server string) error // "" = last server
	Disconnect    func() error
	Login         func(user, pass string) error
	Submit2FA     func(code string) error
	Logout        func() error
	SetManualKey  func(key string) error
	SetAutoSwitch func(enabled bool) error
	SetRelays     func(enabled bool, manual []string) error
	SetKeepVPN    func(enabled bool) error
	ServersOf     func(provider string) proton.ServerList // nil = Servers for every provider
	ConnectOn     func(provider, server string) error     // nil = Connect
	SetPriority   func(order []string) error
	NordLogin     func(token string) error
	NordLogout    func() error
	SetDNSServer  func(kind, apiKey, serverID string) error      // nil = no DNS server sync
	DNSServers    func(apiKey string) ([]DNSServerOption, error) // "" = the saved key

	Version string // build version for /metrics ("" = dev)
}

const (
	eventInterval = time.Second
	maxBody       = 64 << 10
)

// Error texts shown in the UI.
const (
	msgBadRequest = "Petición no válida."
	msgHV         = "Proton pide verificación humana. Inténtalo más tarde o usa una clave manual."
	msg2FA        = "Introduce el código de verificación en dos pasos."
	msgExpired    = "La sesión de Proton ha caducado. Vuelve a iniciar sesión."
	msgBadLogin   = "Usuario o contraseña incorrectos."
	msgNoCountry  = "No hay servidores disponibles en ese país."
	msgBadKey     = "La clave privada no es válida. Pega la clave WireGuard en base64."
	msgFailed     = "No se ha podido completar la acción."
)

// protonBadCredentials is Proton's API code for a wrong username/password.
const protonBadCredentials = 8002

// Handler returns the web UI and API.
func Handler(d Deps) http.Handler {
	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err) // embedded at build time
	}
	files := http.FileServerFS(static)

	mux := http.NewServeMux()
	mux.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	}))
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, d.State())
	})
	mux.HandleFunc("GET /api/events", d.events)
	mux.HandleFunc("GET /metrics", d.metrics)
	mux.HandleFunc("GET /api/stats", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, daysDTO(d.Days()))
	})
	mux.HandleFunc("GET /api/servers", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, groupServers(d.serversOf(r.URL.Query().Get("provider"))))
	})

	mux.HandleFunc("POST /api/connect", action(func(in struct{ Server, Country, Provider string }) error {
		name := in.Server
		if in.Country != "" {
			s, ok := proton.Fastest(d.serversOf(in.Provider), in.Country)
			if !ok {
				return userError{http.StatusBadRequest, msgNoCountry}
			}
			name = s.Name
		}
		if d.ConnectOn != nil {
			return d.ConnectOn(in.Provider, name)
		}
		return d.Connect(name)
	}))
	mux.HandleFunc("POST /api/priority", action(func(in struct{ Order []string }) error {
		if d.SetPriority == nil {
			return userError{http.StatusNotFound, msgFailed}
		}
		return d.SetPriority(in.Order)
	}))
	mux.HandleFunc("POST /api/dns-server", action(func(in struct{ Kind, APIKey, ServerID string }) error {
		if d.SetDNSServer == nil {
			return userError{http.StatusNotFound, msgFailed}
		}
		return d.SetDNSServer(in.Kind, in.APIKey, in.ServerID)
	}))
	mux.HandleFunc("POST /api/dns-server/servers", func(w http.ResponseWriter, r *http.Request) {
		if d.DNSServers == nil {
			writeError(w, userError{http.StatusNotFound, msgFailed})
			return
		}
		if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": msgBadRequest})
			return
		}
		var in struct{ APIKey string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msgBadRequest})
			return
		}
		list, err := d.DNSServers(in.APIKey)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, list)
	})
	mux.HandleFunc("POST /api/disconnect", action(func(struct{}) error { return d.Disconnect() }))
	mux.HandleFunc("POST /api/login", action(func(in struct{ Username, Password string }) error {
		if in.Username == "" || in.Password == "" {
			return userError{http.StatusBadRequest, "Escribe el usuario y la contraseña de Proton."}
		}
		return d.Login(in.Username, in.Password)
	}))
	mux.HandleFunc("POST /api/2fa", action(func(in struct{ Code string }) error {
		return d.Submit2FA(strings.TrimSpace(in.Code))
	}))
	mux.HandleFunc("POST /api/logout", action(func(struct{}) error { return d.Logout() }))
	mux.HandleFunc("POST /api/auto-switch", action(func(in struct{ Enabled *bool }) error {
		if in.Enabled == nil {
			return userError{http.StatusBadRequest, msgBadRequest}
		}
		return d.SetAutoSwitch(*in.Enabled)
	}))
	mux.HandleFunc("POST /api/nord/login", action(func(in struct{ Token string }) error {
		return d.NordLogin(in.Token)
	}))
	mux.HandleFunc("POST /api/nord/logout", action(func(struct{}) error { return d.NordLogout() }))
	mux.HandleFunc("POST /api/keep-vpn", action(func(in struct{ Enabled *bool }) error {
		if in.Enabled == nil {
			return userError{http.StatusBadRequest, msgBadRequest}
		}
		return d.SetKeepVPN(*in.Enabled)
	}))
	mux.HandleFunc("POST /api/relays", action(func(in struct {
		Enabled *bool
		Manual  *[]string
	}) error {
		cur := d.State().Relays
		enabled, manual := cur.Enabled, cur.Manual
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		if in.Manual != nil {
			manual = *in.Manual
		}
		if in.Enabled == nil && in.Manual == nil {
			return userError{http.StatusBadRequest, msgBadRequest}
		}
		if err := d.SetRelays(enabled, manual); err != nil {
			return userError{http.StatusBadRequest, err.Error()}
		}
		return nil
	}))
	mux.HandleFunc("POST /api/manual-key", action(func(in struct{ PrivateKey string }) error {
		if err := d.SetManualKey(strings.TrimSpace(in.PrivateKey)); err != nil {
			if isProtonErr(err) {
				return err
			}
			log.Printf("web: manual key: %v", err)
			return userError{http.StatusBadRequest, msgBadKey}
		}
		return nil
	}))
	return mux
}

func (d Deps) serversOf(provider string) proton.ServerList {
	if provider != "" && d.ServersOf != nil {
		return d.ServersOf(provider)
	}
	return d.Servers()
}

// event is one SSE message: the state plus the live traffic.
type event struct {
	State
	RateRx      paths       `json:"rateRx"`
	RateTx      paths       `json:"rateTx"`
	ActiveConns int         `json:"activeConns"`
	Clients     []clientDTO `json:"clients"`
}

type paths struct {
	Tunnel float64 `json:"tunnel"`
	Direct float64 `json:"direct"`
	Relay  float64 `json:"relay"`
}

type clientDTO struct {
	IP       string    `json:"ip"`
	Rx       int64     `json:"rx"`
	Tx       int64     `json:"tx"`
	Conns    int       `json:"conns"`
	LastSeen time.Time `json:"lastSeen"`
}

func (d Deps) event() event {
	snap := d.Snapshot()
	ev := event{
		State:       d.State(),
		RateRx:      paths{snap.RateRx[stats.PathTunnel], snap.RateRx[stats.PathDirect], snap.RateRx[stats.PathRelay]},
		RateTx:      paths{snap.RateTx[stats.PathTunnel], snap.RateTx[stats.PathDirect], snap.RateTx[stats.PathRelay]},
		ActiveConns: snap.ActiveConns,
		Clients:     make([]clientDTO, 0, len(snap.Clients)),
	}
	for _, c := range snap.Clients {
		ev.Clients = append(ev.Clients, clientDTO{c.IP, c.Rx, c.Tx, c.Conns, c.LastSeen})
	}
	return ev
}

// events streams an event right away and then every second until the client
// goes away. The http.Server must not set a WriteTimeout or it cuts the stream.
func (d Deps) events(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	t := time.NewTicker(eventInterval)
	defer t.Stop()
	for {
		b, err := json.Marshal(d.event())
		if err != nil {
			log.Printf("web: event: %v", err)
			return
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
		}
	}
}

type dayDTO struct {
	Date     string               `json:"date"`
	Rx       int64                `json:"rx"`
	Tx       int64                `json:"tx"`
	ByServer map[string]totalsDTO `json:"byServer"`
}

type totalsDTO struct {
	Rx int64 `json:"rx"`
	Tx int64 `json:"tx"`
}

func daysDTO(days []stats.Day) []dayDTO {
	out := make([]dayDTO, 0, len(days))
	for _, d := range days {
		by := make(map[string]totalsDTO, len(d.ByServer))
		for k, v := range d.ByServer {
			by[k] = totalsDTO{v.Rx, v.Tx}
		}
		out = append(out, dayDTO{d.Date, d.Rx, d.Tx, by})
	}
	return out
}

type countryDTO struct {
	Country string      `json:"country"` // ISO code (Proton) or name (fallback list)
	Servers []serverDTO `json:"servers"`
}

type serverDTO struct {
	Name       string `json:"name"`
	City       string `json:"city"`
	Load       int    `json:"load"` // -1 = unknown
	SecureCore bool   `json:"secureCore"`
	Streaming  bool   `json:"streaming"`
	P2P        bool   `json:"p2p"`
}

// groupServers returns the available servers grouped by country, countries
// sorted by code/name and servers in list order. The UI re-sorts countries by
// their Spanish name. Smart Routing servers are never listed: they are
// physically in another country, so YouTube would not place you in the one
// shown (a country with only those disappears). Connecting to one by name
// still works, so an old desired.json restores.
func groupServers(list proton.ServerList) []countryDTO {
	idx := map[string]int{}
	out := []countryDTO{}
	for _, s := range list.Servers {
		if !s.Available || s.SmartRouting {
			continue
		}
		i, ok := idx[s.Country]
		if !ok {
			i = len(out)
			idx[s.Country] = i
			out = append(out, countryDTO{Country: s.Country})
		}
		out[i].Servers = append(out[i].Servers, serverDTO{s.Name, s.City, s.Load, s.SecureCore, s.Streaming, s.P2P})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Country < out[b].Country })
	return out
}

// userError is an error whose message is already the Spanish text to show.
type userError struct {
	status int
	msg    string
}

func (e userError) Error() string { return e.msg }

// UserError returns an error whose msg (Spanish) the UI shows as is, with the
// given HTTP status. Deps can return it, wrapped or not.
func UserError(status int, msg string) error { return userError{status, msg} }

// action decodes a JSON body into T, runs fn and answers {"ok":true} or a
// Spanish error. Requiring application/json keeps other web sites from
// posting here: a cross-site form cannot send that content type.
func action[T any](fn func(T) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": msgBadRequest})
			return
		}
		var in T
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
		if err := dec.Decode(&in); err != nil && !errors.Is(err, io.EOF) { // empty body = {}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msgBadRequest})
			return
		}
		if err := fn(in); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func isProtonErr(err error) bool {
	var api *proton.APIError
	return errors.Is(err, proton.ErrHumanVerification) || errors.Is(err, proton.Err2FARequired) ||
		errors.Is(err, proton.ErrSessionExpired) || errors.As(err, &api)
}

func writeError(w http.ResponseWriter, err error) {
	var ue userError
	var api *proton.APIError
	switch {
	case errors.As(err, &ue):
		writeJSON(w, ue.status, map[string]string{"error": ue.msg})
	case errors.Is(err, proton.Err2FARequired):
		writeJSON(w, http.StatusConflict, map[string]any{"error": msg2FA, "need2fa": true})
	case errors.Is(err, proton.ErrHumanVerification):
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msgHV})
	case errors.Is(err, proton.ErrSessionExpired):
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msgExpired})
	case errors.As(err, &api) && api.Code == protonBadCredentials:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msgBadLogin})
	case errors.As(err, &api):
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Proton ha respondido con un error: " + api.Message})
	default:
		log.Printf("web: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msgFailed})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("web: write: %v", err)
	}
}
