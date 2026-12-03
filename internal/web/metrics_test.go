package web

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"ytgate/internal/serverlist"
	"ytgate/internal/stats"
)

var (
	sampleRe = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})? (\S+)$`)
	labelRe  = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"`)
)

// parseMetrics checks the text format and returns "name{labels}" -> value,
// with label values unescaped and labels in output order.
func parseMetrics(t *testing.T, body string) map[string]float64 {
	t.Helper()
	typed := map[string]bool{}
	out := map[string]float64{}
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := sc.Text()
		if f := strings.Fields(line); len(f) >= 4 && f[0] == "#" && f[1] == "TYPE" {
			if f[3] != "gauge" && f[3] != "counter" {
				t.Errorf("bad type: %q", line)
			}
			typed[f[2]] = true
			continue
		}
		if strings.HasPrefix(line, "# HELP ") {
			continue
		}
		m := sampleRe.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("bad sample line %q", line)
		}
		if !typed[m[1]] {
			t.Errorf("sample before its TYPE: %q", line)
		}
		v, err := strconv.ParseFloat(m[4], 64)
		if err != nil {
			t.Fatalf("bad value in %q", line)
		}
		key := m[1]
		if m[3] != "" {
			var parts []string
			rest := m[3]
			for _, lm := range labelRe.FindAllStringSubmatch(m[3], -1) {
				val := strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\n`, "\n").Replace(lm[2])
				parts = append(parts, lm[1]+"="+val)
				rest = strings.Replace(rest, lm[0], "", 1)
			}
			if strings.Trim(rest, ",") != "" {
				t.Fatalf("bad labels in %q", line)
			}
			key += "{" + strings.Join(parts, ",") + "}"
		}
		if _, dup := out[key]; dup {
			t.Errorf("duplicate sample %s", key)
		}
		out[key] = v
	}
	return out
}

func getMetrics(t *testing.T, d Deps) (map[string]float64, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	Handler(d).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("status %d type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	return parseMetrics(t, rec.Body.String()), rec.Body.String()
}

func TestMetrics(t *testing.T) {
	since := time.Unix(1_764_000_000, 0)
	d := fakeDeps()
	d.Version = "abc123"
	d.State = func() State {
		return State{
			State: "connected", Since: since, LastHandshake: time.Now().Add(-30 * time.Second),
			Server:     Server{Name: "AL#52", Country: "AL", City: `Tirana "centro"`},
			Exit:       Exit{IP: "185.1.2.3", GeoCountry: "AL", YouTubeCountry: "US"},
			AutoSwitch: true, AutoSwitches: 2,
		}
	}
	d.Snapshot = func() stats.Snapshot {
		return stats.Snapshot{
			RateRx:      map[stats.Path]float64{stats.PathTunnel: 1500, stats.PathDirect: 0},
			RateTx:      map[stats.Path]float64{stats.PathTunnel: 50, stats.PathDirect: 0},
			Total:       map[stats.Path]stats.Totals{stats.PathTunnel: {Rx: 9_000_000, Tx: 300}, stats.PathDirect: {Rx: 7, Tx: 1}},
			ActiveConns: 3,
			Clients:     []stats.Client{{IP: "192.168.1.31", Rx: 100, Tx: 10}, {IP: "192.168.1.112", Rx: 5, Tx: 1}},
		}
	}
	d.Servers = func() serverlist.List {
		return serverlist.List{Source: "nordvpn", Servers: []serverlist.Server{
			{Name: "AL#52", Country: "AL", Load: 31, Available: true},
			{Name: "AL#47", Country: "AL", Load: 85, Available: true},
			{Name: "AL#9", Country: "AL", Load: 10, Available: false},
		}}
	}
	got, body := getMetrics(t, d)

	want := map[string]float64{
		"ytgate_build_info{version=abc123}":                                    1,
		"ytgate_state{state=connected}":                                        1,
		"ytgate_state{state=connecting}":                                       0,
		"ytgate_state{state=fallback}":                                         0,
		"ytgate_state{state=disconnected}":                                     0,
		"ytgate_state_since_timestamp_seconds":                                 1_764_000_000,
		`ytgate_vpn_server_info{server=AL#52,country=AL,city=Tirana "centro"}`: 1,
		"ytgate_vpn_server_load_percent":                                       31,
		"ytgate_exit_info{ip=185.1.2.3,geo_country=AL,youtube_country=US}":     1,
		"ytgate_traffic_bytes_total{path=vpn,direction=rx}":                    9_000_000,
		"ytgate_traffic_bytes_total{path=vpn,direction=tx}":                    300,
		"ytgate_traffic_bytes_total{path=direct,direction=rx}":                 7,
		"ytgate_traffic_bytes_total{path=direct,direction=tx}":                 1,
		"ytgate_traffic_rate_bytes_per_second{path=vpn,direction=rx}":          1500,
		"ytgate_traffic_rate_bytes_per_second{path=vpn,direction=tx}":          50,
		"ytgate_traffic_rate_bytes_per_second{path=direct,direction=rx}":       0,
		"ytgate_traffic_rate_bytes_per_second{path=direct,direction=tx}":       0,
		"ytgate_open_connections":                                              3,
		"ytgate_active_clients":                                                2,
		"ytgate_client_traffic_bytes{client=192.168.1.31,direction=rx}":        100,
		"ytgate_client_traffic_bytes{client=192.168.1.112,direction=tx}":       1,
		"ytgate_auto_switches_total":                                           2,
		"ytgate_auto_switch_enabled":                                           1,
		"ytgate_server_list_source{source=nordvpn}":                            1,
		"ytgate_servers_available":                                             2,
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %v (present %v), want %v", k, g, ok, v)
		}
	}
	if age := got["ytgate_handshake_age_seconds"]; age < 29 || age > 40 {
		t.Errorf("handshake age = %v", age)
	}
	if !strings.Contains(body, `city="Tirana \"centro\""`) {
		t.Errorf("label value not escaped:\n%s", body)
	}
	if !strings.Contains(body, "# TYPE ytgate_traffic_bytes_total counter") || !strings.Contains(body, "# TYPE ytgate_auto_switches_total counter") {
		t.Error("counters not typed as counter")
	}
}

// Unknown values are omitted rather than reported as zero.
func TestMetricsOmitsUnknown(t *testing.T) {
	d := fakeDeps()
	d.State = func() State {
		return State{State: "disconnected", LastHandshake: time.Now(), Server: Server{Name: "AL#38", Country: "Albania"}}
	}
	d.Servers = func() serverlist.List {
		return serverlist.List{Source: "nordvpn", Servers: []serverlist.Server{{Name: "AL#38", Load: -1, Available: true}}}
	}
	got, _ := getMetrics(t, d)
	for _, k := range []string{"ytgate_handshake_age_seconds", "ytgate_vpn_server_load_percent", "ytgate_state_since_timestamp_seconds"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s present", k)
		}
	}
	for k := range got {
		if strings.HasPrefix(k, "ytgate_exit_info") {
			t.Errorf("%s present without an exit IP", k)
		}
	}
	if got["ytgate_build_info{version=dev}"] != 1 || got["ytgate_server_list_source{source=nordvpn}"] != 1 || got["ytgate_state{state=disconnected}"] != 1 {
		t.Errorf("metrics = %v", got)
	}
}

func TestEscapeLabel(t *testing.T) {
	if got := escapeLabel("a\\b\"c\nd"); got != `a\\b\"c\nd` {
		t.Fatalf("got %q", got)
	}
}

func TestExitPath(t *testing.T) {
	relay := Relays{Active: "203.0.113.1"}
	for _, tc := range []struct {
		name string
		st   State
		want string
	}{
		{"relay carries, VPN in reserve", State{State: "standby", Relays: relay, Priority: []string{"relay", "nordvpn"}}, "relay"},
		{"relay first, VPN kept connected", State{State: "connected", Relays: relay, Priority: []string{"relay", "nordvpn"}}, "relay"},
		{"VPN first and connected", State{State: "connected", Relays: relay, Priority: []string{"nordvpn", "relay"}}, "vpn"},
		{"VPN first but down: relay", State{State: "fallback", Relays: relay, Priority: []string{"nordvpn", "relay"}}, "relay"},
		{"no relay, VPN connected", State{State: "connected", Priority: []string{"relay", "nordvpn"}}, "vpn"},
		{"no relay, tunnel down", State{State: "fallback"}, "direct"},
		{"nothing", State{State: "disconnected"}, "direct"},
	} {
		if got := ExitPath(tc.st); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}
