package proton

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

const logicalsFixture = `{"Code":1000,"LogicalServers":[
 {"ID":"a","Name":"AL#1","ExitCountry":"AL","EntryCountry":"AL","City":"Tirana","Tier":0,"Features":12,"Score":1.5,"Load":30,"Status":1,
  "Servers":[{"EntryIP":"10.0.0.9","Status":0,"X25519PublicKey":"dead"},{"EntryIP":"10.0.0.1","Status":1,"X25519PublicKey":"key1"}]},
 {"ID":"b","Name":"CH-AL#1","ExitCountry":"AL","EntryCountry":"CH","City":"Tirana","Tier":2,"Features":1,"Score":1,"Load":10,"Status":1,
  "Servers":[{"EntryIP":"10.0.0.2","Status":1,"X25519PublicKey":"key2"}]},
 {"ID":"c","Name":"AL#2","ExitCountry":"AL","HostCountry":"RO","City":"Tirana","Tier":0,"Features":0,"Score":2,"Load":40,"Status":1,
  "Servers":[{"EntryIP":"10.0.0.3","Status":1,"X25519PublicKey":"key3"}]},
 {"ID":"e","Name":"AL#4","ExitCountry":"AL","HostCountry":"AL","City":"Tirana","Tier":0,"Features":0,"Score":2,"Load":40,"Status":1,
  "Servers":[{"EntryIP":"10.0.0.5","Status":1,"X25519PublicKey":"key5"}]},
 {"ID":"d","Name":"AL#3","ExitCountry":"AL","City":"Tirana","Tier":2,"Features":0,"Score":0.5,"Load":5,"Status":1,
  "Servers":[{"EntryIP":"10.0.0.4","Status":1,"X25519PublicKey":"key4"}]}
]}`

func serversAPI(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vpn/v2":
			writeJSON(w, 200, map[string]any{"Code": 1000, "VPN": map[string]any{"MaxTier": 0}})
		case "/vpn/v1/logicals":
			if r.URL.Query().Get("SecureCoreFilter") != "all" || r.URL.Query().Get("WithState") != "true" {
				t.Errorf("query: %s", r.URL.RawQuery)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(logicalsFixture))
		case "/vpn/v1/loads":
			writeJSON(w, 200, map[string]any{"Code": 1000, "LogicalServers": []map[string]any{
				{"ID": "a", "Load": 90, "Score": 3.0, "Status": 1},
				{"ID": "c", "Load": 10, "Score": 1.2, "Status": 0},
			}})
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	}))
}

func TestParseLogicals(t *testing.T) {
	srv := serversAPI(t)
	defer srv.Close()
	list, err := newClient(t, srv).FetchServers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Server{}
	for _, s := range list.Servers {
		by[s.ID] = s
	}
	a := by["a"]
	if !a.Available || !a.P2P || !a.Streaming || a.SecureCore || a.SmartRouting || a.EntryIP != "10.0.0.1" || a.PublicKey != "key1" || a.Country != "AL" {
		t.Errorf("a = %+v", a)
	}
	if b := by["b"]; !b.SecureCore || b.Available {
		t.Errorf("secure core must be unavailable: %+v", b)
	}
	if e := by["e"]; e.SmartRouting || e.HostCountry != "" {
		t.Errorf("host country equal to exit country is not smart routing: %+v", e)
	}
	if c := by["c"]; !c.SmartRouting || !c.Available || c.HostCountry != "RO" {
		t.Errorf("host country must flag smart routing: %+v", c)
	}
	if d := by["d"]; d.Available {
		t.Errorf("tier 2 with MaxTier 0 must be unavailable: %+v", d)
	}
	if list.Source != "proton" || list.MaxTier != 0 {
		t.Errorf("list = %+v", list)
	}
}

func TestFetchLoads(t *testing.T) {
	srv := serversAPI(t)
	defer srv.Close()
	c := newClient(t, srv)
	list, _ := c.FetchServers(context.Background())
	if err := c.FetchLoads(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	for _, s := range list.Servers {
		switch s.ID {
		case "a":
			if s.Load != 90 || s.Score != 3 {
				t.Errorf("a = %+v", s)
			}
		case "c":
			if s.Available || s.Status != 0 || s.Load != 10 {
				t.Errorf("c = %+v", s)
			}
		}
	}
	unknown := ServerList{Source: "proton", Servers: []Server{{ID: "zzz"}}}
	if err := c.FetchLoads(context.Background(), &unknown); err == nil {
		t.Error("loads matching no server must fail")
	}
	fb := FallbackServers()
	if err := c.FetchLoads(context.Background(), &fb); err == nil {
		t.Error("loads on fallback list must fail")
	}
}

func TestFallbackHasAlbania(t *testing.T) {
	list := FallbackServers()
	if list.Source != "fallback" || len(list.Servers) == 0 {
		t.Fatalf("empty fallback: %+v", list.Source)
	}
	for _, s := range list.Servers {
		if s.PublicKey == "" || s.EntryIP == "" {
			t.Fatalf("incomplete entry %+v", s)
		}
		if s.Name == "AL#38" {
			if s.Load != -1 || !s.Available || s.Country != "Albania" || s.CountryName != "Albania" {
				t.Fatalf("AL#38 = %+v", s)
			}
			return
		}
	}
	t.Fatal("AL#38 not found")
}

func TestFastest(t *testing.T) {
	list := ServerList{Servers: []Server{
		{Name: "AL#1", Country: "AL", Score: 2, Load: 10, Available: true},
		{Name: "AL#2", Country: "AL", Score: 1, Load: 50, Available: true},
		{Name: "AL#3", Country: "AL", Score: 0.1, Load: 1, Available: false},
		{Name: "AL#4", Country: "AL", Score: 1, Load: 20, Available: true},
		{Name: "CH#1", Country: "CH", Score: 0.01, Available: true},
	}}
	if s, ok := Fastest(list, "AL"); !ok || s.Name != "AL#4" {
		t.Fatalf("got %+v %v (lowest score, tie -> lowest load)", s, ok)
	}
	sr := ServerList{Servers: []Server{
		{Name: "AL#25", Country: "AL", Score: 0.1, Load: 5, SmartRouting: true, HostCountry: "FR", Available: true},
		{Name: "AL#49", Country: "AL", Score: 3, Load: 60, Available: true},
	}}
	if s, ok := Fastest(sr, "AL"); !ok || s.Name != "AL#49" {
		t.Fatalf("got %+v: in-country server must beat smart routing", s)
	}
	sr.Servers[1].Available = false
	if s, ok := Fastest(sr, "AL"); ok {
		t.Fatalf("got %+v: smart routing must never be picked", s)
	}
	if _, ok := Fastest(list, "XX"); ok {
		t.Fatal("unknown country must not match")
	}
	fb := FallbackServers()
	if s, ok := Fastest(fb, "Albania"); !ok || s.Country != "Albania" {
		t.Fatalf("fallback Fastest: %+v %v", s, ok)
	}
}

func TestIsoCountry(t *testing.T) {
	if isoCountry("UK") != "GB" || isoCountry("fr") != "FR" {
		t.Fatal("isoCountry")
	}
}
