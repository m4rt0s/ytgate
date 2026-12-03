package nordvpn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"ytgate/internal/serverlist"
)

func api(t *testing.T) *httptest.Server {
	t.Helper()
	fixture, err := os.ReadFile("testdata/servers.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/servers":
			if r.URL.Query().Get("filters[servers_technologies][identifier]") != "wireguard_udp" {
				t.Errorf("query %s", r.URL.RawQuery)
			}
			w.Write(fixture)
		case "/v1/servers/countries":
			w.Write([]byte(`[{"id":2,"code":"AL","name":"Albania"},{"id":227,"code":"UK","name":"United Kingdom"}]`))
		case "/v1/servers/recommendations":
			if r.URL.Query().Get("filters[country_id]") != "2" {
				t.Errorf("country filter %s", r.URL.RawQuery)
			}
			w.Write(fixture[:0])
			w.Write([]byte(`[{"id":0,"load":3}]`))
		case "/v1/users/services/credentials":
			u, p, ok := r.BasicAuth()
			if !ok || u != "token" || p != "good" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Write([]byte(`{"id":1,"username":"x","password":"y","nordlynx_private_key":"cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MDA="}`))
		default:
			t.Errorf("unexpected %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchServers(t *testing.T) {
	c := &Client{BaseURL: api(t).URL}
	list, err := c.FetchServers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if list.Source != Source || len(list.Servers) != 3 {
		t.Fatalf("list %+v", list)
	}
	s := list.Servers[0]
	if s.Name != "AL#133" || s.Country != "AL" || s.City != "Tirana" || s.PublicKey == "" || s.EntryIP == "" || !s.Available || s.SmartRouting {
		t.Fatalf("physical server %+v", s)
	}
	if v := list.Servers[2]; !v.SmartRouting || v.Name != "AL#109" {
		t.Fatalf("virtual location must be flagged like Smart Routing: %+v", v)
	}
	if f, ok := serverlist.Fastest(list, "AL"); !ok || f.SmartRouting {
		t.Fatalf("fastest %+v %v", f, ok)
	}
}

func TestPrivateKey(t *testing.T) {
	c := &Client{BaseURL: api(t).URL}
	if k, err := c.PrivateKey(context.Background(), " good "); err != nil || k == "" {
		t.Fatalf("key %q err %v", k, err)
	}
	if _, err := c.PrivateKey(context.Background(), "bad"); err != ErrBadToken {
		t.Fatalf("bad token: %v", err)
	}
	if _, err := c.PrivateKey(context.Background(), ""); err != ErrBadToken {
		t.Fatalf("empty token: %v", err)
	}
}

func TestFetchLoads(t *testing.T) {
	c := &Client{BaseURL: api(t).URL}
	list := serverlist.List{Source: Source, Servers: []serverlist.Server{{ID: "0", Load: 50}, {ID: "9", Load: 20}}}
	if err := c.FetchLoads(context.Background(), &list, "al"); err != nil {
		t.Fatal(err)
	}
	if list.Servers[0].Load != 3 || list.Servers[1].Load != 20 {
		t.Fatalf("loads %+v", list.Servers)
	}
	pl := serverlist.List{Source: "other"}
	if err := c.FetchLoads(context.Background(), &pl, "AL"); err == nil {
		t.Fatal("another source accepted")
	}
}

func TestShortName(t *testing.T) {
	if n := shortName(apiServer{Hostname: "us8123.nordvpn.com"}); n != "US#8123" {
		t.Fatal(n)
	}
	if n := shortName(apiServer{Hostname: "weird", Name: "Weird #1"}); n != "Weird #1" {
		t.Fatal(n)
	}
}
