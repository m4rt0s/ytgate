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

	"ytgate/internal/serverlist"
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
		Servers: func() serverlist.List { return serverlist.List{Source: "nordvpn"} },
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
	for _, k := range []string{"state", "server", "exit", "since", "lastHandshake", "nord", "priority"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %q in %s", k, rec.Body)
		}
	}
	nested := map[string][]string{
		"server": {"name", "country", "city"},
		"exit":   {"ip", "geoCountry", "youtubeCountry", "checkedAt"},
		"nord":   {"loggedIn", "error"},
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
	d.Servers = func() serverlist.List {
		return serverlist.List{Source: "nordvpn", Servers: []serverlist.Server{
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

func TestServersGrouped(t *testing.T) {
	d := fakeDeps()
	d.Servers = func() serverlist.List {
		return serverlist.List{Source: "nordvpn", Servers: []serverlist.Server{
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
	d.Servers = func() serverlist.List {
		return serverlist.List{Source: "nordvpn", Servers: []serverlist.Server{
			{Name: "AL#25", Country: "AL", SmartRouting: true, Available: true},
			{Name: "AL#49", Country: "AL", Available: true},
			{Name: "AL#60", Country: "AL", SmartRouting: true, Available: true},
			{Name: "AL#70", Country: "AL", Available: false},
			{Name: "IN#5", Country: "IN", SmartRouting: true, Available: true},
			{Name: "IN#8", Country: "IN", SmartRouting: true, Available: true},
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
		return fmt.Errorf("connect: %w", UserError(http.StatusConflict, "Pega tu token de NordVPN en la pestaña VPN."))
	}
	rec := postJSON(t, Handler(d), "/api/connect", `{}`)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Pega tu token de NordVPN en la pestaña VPN.") {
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

func TestPriorityAndConnectByCountry(t *testing.T) {
	d := fakeDeps()
	var order []string
	d.SetPriority = func(o []string) error { order = o; return nil }
	var connName string
	d.Servers = func() serverlist.List {
		return serverlist.List{Source: "nordvpn", Servers: []serverlist.Server{
			{Name: "AL#134", Country: "AL", EntryIP: "1.2.3.4", PublicKey: "k", Load: 10, Score: 10, Status: 1, Available: true},
		}}
	}
	d.Connect = func(s string) error { connName = s; return nil }
	h := Handler(d)

	if rec := postJSON(t, h, "/api/priority", `{"order":["nordvpn","relay"]}`); rec.Code != http.StatusOK {
		t.Fatalf("priority: %d %s", rec.Code, rec.Body)
	}
	if strings.Join(order, ",") != "nordvpn,relay" {
		t.Fatalf("order %v", order)
	}
	if rec := postJSON(t, h, "/api/connect", `{"country":"AL"}`); rec.Code != http.StatusOK {
		t.Fatalf("connect: %d %s", rec.Code, rec.Body)
	}
	if connName != "AL#134" {
		t.Fatalf("connect to %q", connName)
	}
}
