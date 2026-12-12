package config

import (
	"net/netip"
	"reflect"
	"testing"
)

func empty(string) string { return "" }

func TestLoadDefaults(t *testing.T) {
	c := Load(empty)
	if c.ProxyTLS != ":443" || c.ProxyHTTP != ":80" || c.Web != "" {
		t.Fatalf("listen defaults: %+v", c)
	}
	if c.DirectDNS != "1.1.1.1:53" || c.TunnelDNS != "1.1.1.1:53" {
		t.Fatalf("dns defaults: %+v", c)
	}
	want := []string{"youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtubei.googleapis.com", "youtube.googleapis.com", "youtube-nocookie.com"}
	if !reflect.DeepEqual(c.AllowedDomains, want) {
		t.Fatalf("domains: %v", c.AllowedDomains)
	}
	if c.DataDir != "/data" {
		t.Fatalf("data dir: %q", c.DataDir)
	}
}

func TestLoadAllowedDomainsTrims(t *testing.T) {
	c := Load(func(k string) string {
		if k == "ALLOWED_DOMAINS" {
			return " a.com , b.com,"
		}
		return ""
	})
	if want := []string{"a.com", "b.com"}; !reflect.DeepEqual(c.AllowedDomains, want) {
		t.Fatalf("got %v", c.AllowedDomains)
	}
}

func TestLoadOverrides(t *testing.T) {
	env := map[string]string{
		"LISTEN_PROXY_TLS": ":1", "LISTEN_PROXY_HTTP": ":2", "LISTEN_WEB": ":3",
		"DIRECT_DNS": "9.9.9.9:53", "TUNNEL_DNS": "8.8.8.8:53",
		"DATA_DIR": "/x",
	}
	c := Load(func(k string) string { return env[k] })
	if c.ProxyTLS != ":1" || c.ProxyHTTP != ":2" || c.Web != ":3" || c.DirectDNS != "9.9.9.9:53" ||
		c.TunnelDNS != "8.8.8.8:53" || c.DataDir != "/x" {
		t.Fatalf("got %+v", c)
	}
}

func TestParseTunnelDNS(t *testing.T) {
	a := netip.MustParseAddr
	for in, want := range map[string][]netip.Addr{
		"1.1.1.1:53":                 {a("1.1.1.1")},
		"1.1.1.1":                    {a("1.1.1.1")},
		" 1.1.1.1:53 , 9.9.9.9,":     {a("1.1.1.1"), a("9.9.9.9")},
		"8.8.8.8,8.8.4.4:53,1.0.0.1": {a("8.8.8.8"), a("8.8.4.4"), a("1.0.0.1")},
	} {
		got, err := ParseTunnelDNS(in)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("ParseTunnelDNS(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", " , ", "1.1.1.1:5353", "dns.example", "1.1.1.1,nope"} {
		if got, err := ParseTunnelDNS(in); err == nil {
			t.Errorf("ParseTunnelDNS(%q) = %v, want error", in, got)
		}
	}
}

func TestLoadExtraHTTPPorts(t *testing.T) {
	if got := Load(empty).ExtraHTTPPorts; len(got) != 0 {
		t.Fatalf("default: %v", got)
	}
	c := Load(func(k string) string {
		if k == "EXTRA_HTTP_PORTS" {
			return " 8080, ,8000 "
		}
		return ""
	})
	if want := []string{"8080", "8000"}; !reflect.DeepEqual(c.ExtraHTTPPorts, want) {
		t.Fatalf("ports: %v", c.ExtraHTTPPorts)
	}
}
