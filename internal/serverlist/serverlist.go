// Package serverlist holds the VPN server list shared by the provider
// client and the rest of ytgate, and picks the fastest server of a country.
package serverlist

import (
	"strings"
	"time"
)

// Server is one VPN server as shown in the UI.
type Server struct {
	ID        string
	Name      string
	Country   string // ISO 3166 code
	City      string
	EntryIP   string
	PublicKey string // WireGuard X25519 public key, base64
	Load      int    // percent, -1 = unknown
	Status    int    // 1 = online
	Score     float64

	// SmartRouting marks a virtual location: announced in one country but
	// physically in another. YouTube places you where it really is, so these
	// are hidden and never picked.
	SmartRouting bool
	P2P          bool
	Available    bool
}

// List is a provider's server list.
type List struct {
	Source    string // provider that produced it
	UpdatedAt time.Time
	Servers   []Server
}

// Fastest picks the available server of country (ISO code, case-insensitive)
// with the lowest Score; ties go to the lowest Load, then the name. Virtual
// locations are never picked.
func Fastest(list List, country string) (Server, bool) {
	var best Server
	found := false
	for _, s := range list.Servers {
		if !s.Available || s.SmartRouting || !strings.EqualFold(s.Country, country) {
			continue
		}
		if !found || less(s, best) {
			best, found = s, true
		}
	}
	return best, found
}

func less(a, b Server) bool {
	if a.Score != b.Score {
		return a.Score < b.Score
	}
	if a.Load != b.Load {
		return a.Load < b.Load
	}
	return a.Name < b.Name
}
