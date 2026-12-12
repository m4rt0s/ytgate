// Package config loads ytgate settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Config holds the settings. The web UI is always served on ProxyHTTP for
// any Host that is not an allowed domain; Web (LISTEN_WEB) adds a separate
// listener for it and is empty by default. TunnelDNS (TUNNEL_DNS) is a
// comma-separated list of DNS server IPs used inside the tunnel, each optionally with ":53"; the
// netstack resolver only queries port 53, so any other port is rejected. Parse
// it with ParseTunnelDNS.
type Config struct {
	ProxyTLS, ProxyHTTP, Web string
	// ExtraHTTPPorts (EXTRA_HTTP_PORTS) are more plain-HTTP ports proxied by
	// Host, like :80 but forwarding to the same port (e.g. 8080). They never
	// serve the web UI.
	ExtraHTTPPorts                []string
	AllowedDomains                []string
	DirectDNS, TunnelDNS, DataDir string
	// RelayDoH (RELAY_DOH) is a DoH URL (RFC 8484) of a Smart DNS profile
	// used to discover the SNI relays; "" = only relays added by hand.
	RelayDoH string
	// RelayCountries (RELAY_COUNTRIES) are the YouTube regions accepted for a
	// relay, comma-separated; "" = US,AL (YouTube says US for Albania).
	RelayCountries []string
}

var defaultDomains = []string{"youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtubei.googleapis.com", "youtube.googleapis.com", "youtube-nocookie.com"}

func Load(getenv func(string) string) Config {
	get := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return def
	}
	c := Config{
		ProxyTLS:  get("LISTEN_PROXY_TLS", ":443"),
		ProxyHTTP: get("LISTEN_PROXY_HTTP", ":80"),
		Web:       getenv("LISTEN_WEB"), // "" = web only on the HTTP proxy port, by Host
		DirectDNS: get("DIRECT_DNS", "1.1.1.1:53"),
		TunnelDNS: get("TUNNEL_DNS", "1.1.1.1:53"),
		DataDir:   get("DATA_DIR", "/data"),
		RelayDoH:  strings.TrimSpace(getenv("RELAY_DOH")),
	}
	for _, d := range strings.Split(getenv("ALLOWED_DOMAINS"), ",") {
		if d = strings.TrimSpace(d); d != "" {
			c.AllowedDomains = append(c.AllowedDomains, d)
		}
	}
	for _, p := range strings.Split(getenv("EXTRA_HTTP_PORTS"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			c.ExtraHTTPPorts = append(c.ExtraHTTPPorts, p)
		}
	}
	for _, d := range strings.Split(getenv("RELAY_COUNTRIES"), ",") {
		if d = strings.ToUpper(strings.TrimSpace(d)); d != "" {
			c.RelayCountries = append(c.RelayCountries, d)
		}
	}
	if len(c.AllowedDomains) == 0 {
		c.AllowedDomains = append([]string(nil), defaultDomains...)
	}
	return c
}

// ParseTunnelDNS parses a comma-separated list of "IP" or "IP:53" entries.
func ParseTunnelDNS(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if ip, err := netip.ParseAddr(f); err == nil {
			out = append(out, ip)
			continue
		}
		ap, err := netip.ParseAddrPort(f)
		if err != nil {
			return nil, fmt.Errorf("%q: not an IP or IP:53", f)
		}
		if ap.Port() != 53 {
			return nil, fmt.Errorf("%q: only port 53 is supported", f)
		}
		out = append(out, ap.Addr())
	}
	if len(out) == 0 {
		return nil, errors.New("no DNS server")
	}
	return out, nil
}
