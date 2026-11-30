package web

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ytgate/internal/proton"
	"ytgate/internal/stats"
)

func fakeDeps() Deps {
	return Deps{
		State: func() State {
			return State{State: "connected", Server: Server{Name: "CH#12", Country: "CH", City: "Zúrich"}}
		},
		Snapshot: func() stats.Snapshot {
			return stats.Snapshot{
				RateRx:  map[stats.Path]float64{stats.PathTunnel: 1000, stats.PathDirect: 0},
				RateTx:  map[stats.Path]float64{stats.PathTunnel: 100, stats.PathDirect: 0},
				Clients: []stats.Client{{IP: "192.168.1.20", Rx: 5, Tx: 1, Conns: 2}},
			}
		},
		Days:    func() []stats.Day { return nil },
		Servers: func() proton.ServerList { return proton.ServerList{Source: "proton"} },
	}
}

func postJSON(t *testing.T, h http.Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestStateJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler(fakeDeps()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"state", "server", "exit", "since", "lastHandshake", "account", "keySource"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %q in %s", k, rec.Body)
		}
	}
	nested := map[string][]string{
		"server":  {"name", "country", "city"},
		"exit":    {"ip", "geoCountry", "youtubeCountry", "checkedAt"},
		"account": {"loggedIn", "username", "error"},
	}
	for obj, keys := range nested {
		var sub map[string]json.RawMessage
		if err := json.Unmarshal(m[obj], &sub); err != nil {
			t.Fatalf("%s: %v", obj, err)
		}
		for _, k := range keys {
			if _, ok := sub[k]; !ok {
				t.Errorf("missing key %s.%s", obj, k)
			}
		}
	}
}

func TestConnectByCountry(t *testing.T) {
	var got []string
	d := fakeDeps()
	d.Servers = func() proton.ServerList {
		return proton.ServerList{Source: "proton", Servers: []proton.Server{
			{Name: "CH#1", Country: "CH", Score: 3, Available: true},
			{Name: "CH#7", Country: "CH", Score: 1, Available: true},
			{Name: "CH#9", Country: "CH", Score: 0.5, Available: false},
			{Name: "DE#1", Country: "DE", Score: 0.1, Available: true},
		}}
	}
	d.Connect = func(name string) error { got = append(got, name); return nil }
	h := Handler(d)

	if rec := postJSON(t, h, "/api/connect", `{"country":"CH"}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if rec := postJSON(t, h, "/api/connect", `{"server":"DE#1"}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if rec := postJSON(t, h, "/api/connect", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	want := []string{"CH#7", "DE#1", ""}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("Connect calls = %q, want %q", got, want)
	}

	rec := postJSON(t, h, "/api/connect", `{"country":"FR"}`)
	if rec.Code != http.StatusBadRequest || len(got) != 3 {
		t.Fatalf("unknown country: status %d, calls %d", rec.Code, len(got))
	}
}

func TestLoginHVMessage(t *testing.T) {
	d := fakeDeps()
	var user, pass string
	d.Login = func(u, p string) error {
		user, pass = u, p
		return fmt.Errorf("login: %w", proton.ErrHumanVerification)
	}
	rec := postJSON(t, Handler(d), "/api/login", `{"username":"ana","password":"s3cret"}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status %d", rec.Code)
	}
	if user != "ana" || pass != "s3cret" {
		t.Fatalf("Login(%q, %q)", user, pass)
	}
	var body struct{ Error string }
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	const want = "Proton pide verificación humana. Inténtalo más tarde o usa una clave manual."
	if body.Error != want {
		t.Fatalf("error = %q, want %q", body.Error, want)
	}
}

func TestLogin2FARequired(t *testing.T) {
	d := fakeDeps()
	d.Login = func(u, p string) error { return proton.Err2FARequired }
	rec := postJSON(t, Handler(d), "/api/login", `{"username":"ana","password":"x"}`)
	var body struct {
		Error   string
		Need2FA bool `json:"need2fa"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusConflict || !body.Need2FA || body.Error == "" {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
}

func TestPostRequiresJSON(t *testing.T) {
	called := false
	d := fakeDeps()
	d.Disconnect = func() error { called = true; return nil }
	req := httptest.NewRequest(http.MethodPost, "/api/disconnect", strings.NewReader("x=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	Handler(d).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType || called {
		t.Fatalf("status %d, called %v", rec.Code, called)
	}
	if rec := postJSON(t, Handler(d), "/api/disconnect", `{}`); rec.Code != http.StatusOK || !called {
		t.Fatalf("json post: status %d, called %v", rec.Code, called)
	}
}

func TestActionErrorMessages(t *testing.T) {
	d := fakeDeps()
	d.Submit2FA = func(string) error { return proton.ErrSessionExpired }
	rec := postJSON(t, Handler(d), "/api/2fa", `{"code":"123456"}`)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "La sesión de Proton ha caducado. Vuelve a iniciar sesión.") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	d.SetManualKey = func(string) error { return errors.New("bad key") }
	rec = postJSON(t, Handler(d), "/api/manual-key", `{"privateKey":"zzz"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("manual key status %d", rec.Code)
	}
}

func TestServersGrouped(t *testing.T) {
	d := fakeDeps()
	d.Servers = func() proton.ServerList {
		return proton.ServerList{Source: "proton", Servers: []proton.Server{
			{Name: "CH#1", Country: "CH", City: "Zúrich", Load: 40, Available: true},
			{Name: "DE#1", Country: "DE", Available: true},
			{Name: "CH#2", Country: "CH", Available: true},
			{Name: "CH#3", Country: "CH", Available: false},
		}}
	}
	groups := getServers(t, d)
	if len(groups) != 2 || groups[0].Country != "CH" || len(groups[0].Servers) != 2 || groups[1].Country != "DE" {
		t.Fatalf("groups = %+v", groups)
	}
	s := groups[0].Servers[0]
	if s["name"] != "CH#1" || s["city"] != "Zúrich" || s["load"] != float64(40) {
		t.Fatalf("server = %v", s)
	}
}

type serverGroup struct {
	Country string
	Servers []map[string]any
}

func getServers(t *testing.T, d Deps) []serverGroup {
	t.Helper()
	rec := httptest.NewRecorder()
	Handler(d).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/servers", nil))
	var groups []serverGroup
	if err := json.Unmarshal(rec.Body.Bytes(), &groups); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	return groups
}

// Smart Routing servers are never listed (a country with only those
// disappears); connecting to one by name still works.
func TestServersHideSmartRouting(t *testing.T) {
	d := fakeDeps()
	d.Servers = func() proton.ServerList {
		return proton.ServerList{Source: "proton", Servers: []proton.Server{
			{Name: "AL#25", Country: "AL", SmartRouting: true, HostCountry: "FR", Available: true},
			{Name: "AL#49", Country: "AL", Available: true},
			{Name: "AL#60", Country: "AL", SmartRouting: true, HostCountry: "FR", Available: true},
			{Name: "AL#70", Country: "AL", Available: false},
			{Name: "IN#5", Country: "IN", SmartRouting: true, HostCountry: "SG", Available: true},
			{Name: "IN#8", Country: "IN", SmartRouting: true, HostCountry: "GB", Available: true},
			{Name: "IN#9", Country: "IN", Available: false}, // unavailable: does not count
		}}
	}
	var got []string
	d.Connect = func(name string) error { got = append(got, name); return nil }

	groups := getServers(t, d)
	if len(groups) != 1 || groups[0].Country != "AL" {
		t.Fatalf("groups = %+v, want only AL (IN has only Smart Routing)", groups)
	}
	if al := groups[0].Servers; len(al) != 1 || al[0]["name"] != "AL#49" {
		t.Fatalf("AL = %v, want only AL#49", al)
	}
	if rec := postJSON(t, Handler(d), "/api/connect", `{"country":"IN"}`); rec.Code != http.StatusBadRequest || len(got) != 0 {
		t.Fatalf("fastest of SR-only country: status %d, calls %v", rec.Code, got)
	}

	if rec := postJSON(t, Handler(d), "/api/connect", `{"server":"AL#25"}`); rec.Code != http.StatusOK || fmt.Sprint(got) != "[AL#25]" {
		t.Fatalf("connect to hidden SR server: status %d, calls %v", rec.Code, got)
	}
}

func TestIndexServed(t *testing.T) {
	for path, ctype := range map[string]string{"/": "text/html", "/app.js": "javascript", "/style.css": "text/css"} {
		rec := httptest.NewRecorder()
		Handler(fakeDeps()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), ctype) {
			t.Errorf("%s: status %d, type %q", path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	rec := httptest.NewRecorder()
	Handler(fakeDeps()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(rec.Body.String(), `lang="es"`) {
		t.Errorf("index.html not served")
	}
}

func TestSSEEmits(t *testing.T) {
	srv := httptest.NewServer(Handler(fakeDeps()))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content type %q", ct)
	}

	sc := bufio.NewScanner(resp.Body)
	var events []map[string]json.RawMessage
	for len(events) < 2 && sc.Scan() {
		line, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok {
			continue
		}
		var ev map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("event %q: %v", line, err)
		}
		events = append(events, ev)
	}
	if len(events) < 2 {
		t.Fatalf("got %d events before timeout (%v)", len(events), sc.Err())
	}
	for _, k := range []string{"state", "server", "rateRx", "rateTx", "activeConns", "clients"} {
		if _, ok := events[1][k]; !ok {
			t.Errorf("event missing %q", k)
		}
	}
	var rx struct{ Tunnel, Direct float64 }
	_ = json.Unmarshal(events[0]["rateRx"], &rx)
	if rx.Tunnel != 1000 {
		t.Errorf("rateRx = %s", events[0]["rateRx"])
	}
}

// The stream handler must return once the client goes away.
func TestSSEStopsOnDisconnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/api/events", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { Handler(fakeDeps()).ServeHTTP(rec, req); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler still running after client disconnect")
	}
}

func TestUserErrorShownAsIs(t *testing.T) {
	d := fakeDeps()
	d.Connect = func(string) error {
		return fmt.Errorf("connect: %w", UserError(http.StatusConflict, "Inicia sesión en Proton o añade una clave WireGuard."))
	}
	rec := postJSON(t, Handler(d), "/api/connect", `{}`)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Inicia sesión en Proton o añade una clave WireGuard.") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
}

func TestAutoSwitchState(t *testing.T) {
	d := fakeDeps()
	get := func() map[string]json.RawMessage {
		rec := httptest.NewRecorder()
		Handler(d).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
		var m map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := get()
	if string(m["autoSwitch"]) != "false" {
		t.Errorf("autoSwitch = %s", m["autoSwitch"])
	}
	if _, ok := m["lastAutoSwitch"]; ok {
		t.Errorf("lastAutoSwitch present with no switch: %s", m["lastAutoSwitch"])
	}

	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	d.State = func() State {
		return State{State: "connected", AutoSwitch: true, LastAutoSwitch: &AutoSwitch{From: "AL#47", To: "AL#52", FromLoad: 85, ToLoad: 31, At: at}}
	}
	m = get()
	var last struct {
		From, To         string
		FromLoad, ToLoad int
		At               time.Time
	}
	if err := json.Unmarshal(m["lastAutoSwitch"], &last); err != nil {
		t.Fatal(err)
	}
	if string(m["autoSwitch"]) != "true" || last.From != "AL#47" || last.To != "AL#52" || last.FromLoad != 85 || last.ToLoad != 31 || !last.At.Equal(at) {
		t.Fatalf("state = %v, last = %+v", m, last)
	}
	for _, k := range []string{`"from"`, `"to"`, `"fromLoad"`, `"toLoad"`, `"at"`} {
		if !strings.Contains(string(m["lastAutoSwitch"]), k) {
			t.Errorf("lastAutoSwitch missing %s", k)
		}
	}
}

func TestAutoSwitchAction(t *testing.T) {
	d := fakeDeps()
	var got []bool
	d.SetAutoSwitch = func(on bool) error { got = append(got, on); return nil }
	h := Handler(d)
	for _, body := range []string{`{"Enabled":false}`, `{"enabled":true}`} {
		if rec := postJSON(t, h, "/api/auto-switch", body); rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d %s", body, rec.Code, rec.Body)
		}
	}
	if fmt.Sprint(got) != "[false true]" {
		t.Fatalf("calls %v", got)
	}
	if rec := postJSON(t, h, "/api/auto-switch", `{}`); rec.Code != http.StatusBadRequest || len(got) != 2 {
		t.Fatalf("missing field: status %d, calls %v", rec.Code, got)
	}
}

func TestRelaysAction(t *testing.T) {
	d := fakeDeps()
	d.State = func() State {
		return State{Relays: Relays{Enabled: true, Manual: []string{"1.2.3.4"}}}
	}
	var calls []string
	d.SetRelays = func(on bool, manual []string) error {
		calls = append(calls, fmt.Sprint(on, manual))
		if len(manual) == 1 && manual[0] == "bad" {
			return errors.New("dirección de relay no válida: \"bad\"")
		}
		return nil
	}
	h := Handler(d)
	if rec := postJSON(t, h, "/api/relays", `{"enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if rec := postJSON(t, h, "/api/relays", `{"manual":["5.6.7.8"]}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	rec := postJSON(t, h, "/api/relays", `{"manual":["bad"]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no válida") {
		t.Fatalf("invalid relay: %d %s", rec.Code, rec.Body)
	}
	if rec := postJSON(t, h, "/api/relays", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty body: %d", rec.Code)
	}
	if fmt.Sprint(calls) != "[false [1.2.3.4] true [5.6.7.8] true [bad]]" {
		t.Fatalf("calls %v", calls)
	}
}

func TestPriorityAndProviderParams(t *testing.T) {
	d := fakeDeps()
	var order []string
	d.SetPriority = func(o []string) error { order = o; return nil }
	var askedFor, connProv, connName string
	d.ServersOf = func(p string) proton.ServerList {
		askedFor = p
		return proton.ServerList{Source: "nordvpn", Servers: []proton.Server{
			{Name: "AL#134", Country: "AL", EntryIP: "1.2.3.4", PublicKey: "k", Load: 10, Score: 10, Status: 1, Available: true},
		}}
	}
	d.ConnectOn = func(p, s string) error { connProv, connName = p, s; return nil }
	h := Handler(d)

	if rec := postJSON(t, h, "/api/priority", `{"order":["relay","nordvpn","proton"]}`); rec.Code != http.StatusOK {
		t.Fatalf("priority: %d %s", rec.Code, rec.Body)
	}
	if strings.Join(order, ",") != "relay,nordvpn,proton" {
		t.Fatalf("order %v", order)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/servers?provider=nordvpn", nil))
	if askedFor != "nordvpn" || !strings.Contains(rec.Body.String(), "AL#134") {
		t.Fatalf("servers of nordvpn: asked %q body %s", askedFor, rec.Body)
	}
	if rec := postJSON(t, h, "/api/connect", `{"provider":"nordvpn","country":"AL"}`); rec.Code != http.StatusOK {
		t.Fatalf("connect: %d %s", rec.Code, rec.Body)
	}
	if connProv != "nordvpn" || connName != "AL#134" {
		t.Fatalf("connect on %q %q", connProv, connName)
	}
}
