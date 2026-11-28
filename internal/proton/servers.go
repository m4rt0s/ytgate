package proton

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	featSecureCore = 1
	featP2P        = 4
	featStreaming  = 8
)

// Server is one logical server as shown in the UI.
type Server struct {
	ID          string // Proton logical ID (empty for the fallback list)
	Name        string
	Country     string // ISO code (Proton) or country name (fallback)
	CountryName string // fallback only; the UI maps ISO codes for Proton
	City        string
	HostCountry string // Smart Routing: ISO code of the physical location, "" otherwise
	EntryIP     string
	PublicKey   string // WireGuard X25519 public key, base64
	Load, Tier  int
	Status      int
	Score       float64

	SecureCore, Streaming, P2P, SmartRouting, Available bool
}

type ServerList struct {
	Source    string // "proton" | "fallback"
	UpdatedAt time.Time
	MaxTier   int
	Servers   []Server
}

type logicalsResp struct {
	LogicalServers []struct {
		ID          string
		Name        string
		ExitCountry string
		HostCountry string
		City        string
		Tier        int
		Features    int
		Score       float64
		Load        int
		Status      int
		Servers     []struct {
			EntryIP         string
			Status          int
			X25519PublicKey string
		}
	}
}

func available(s Server, maxTier int) bool {
	return s.Status == 1 && s.Tier <= maxTier && !s.SecureCore && s.EntryIP != ""
}

// FetchServers downloads the logical servers and the account's max tier.
func (c *Client) FetchServers(ctx context.Context) (ServerList, error) {
	var vpn struct{ VPN struct{ MaxTier int } }
	if err := c.Do(ctx, "GET", "/vpn/v2", nil, &vpn); err != nil {
		return ServerList{}, err
	}
	var lr logicalsResp
	if err := c.Do(ctx, "GET", "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true", nil, &lr); err != nil {
		return ServerList{}, err
	}
	list := ServerList{Source: "proton", UpdatedAt: time.Now(), MaxTier: vpn.VPN.MaxTier}
	for _, l := range lr.LogicalServers {
		s := Server{
			ID: l.ID, Name: l.Name, Country: l.ExitCountry, City: l.City,
			Load: l.Load, Tier: l.Tier, Status: l.Status, Score: l.Score,
			SecureCore: l.Features&featSecureCore != 0,
			Streaming:  l.Features&featStreaming != 0,
			P2P:        l.Features&featP2P != 0,
		}
		// Proton sets HostCountry on Smart Routing servers to where the machine
		// really is; some lists repeat the exit country there, which is not SR.
		if l.HostCountry != "" && !strings.EqualFold(l.HostCountry, l.ExitCountry) {
			s.SmartRouting, s.HostCountry = true, isoCountry(l.HostCountry)
		}
		for _, p := range l.Servers {
			if p.Status == 1 {
				s.EntryIP, s.PublicKey = p.EntryIP, p.X25519PublicKey
				break
			}
		}
		s.Available = available(s, list.MaxTier)
		list.Servers = append(list.Servers, s)
	}
	return list, nil
}

// isoCountry maps Proton's country codes to ISO 3166 (Proton uses "UK").
func isoCountry(c string) string {
	c = strings.ToUpper(c)
	if c == "UK" {
		return "GB"
	}
	return c
}

// FetchLoads refreshes Load, Score and Status of a Proton list in place.
func (c *Client) FetchLoads(ctx context.Context, list *ServerList) error {
	if list.Source != "proton" {
		return errors.New("proton: loads only apply to a proton server list")
	}
	var lr struct {
		LogicalServers []struct {
			ID     string
			Load   int
			Score  float64
			Status int
		}
	}
	if err := c.Do(ctx, "GET", "/vpn/v1/loads", nil, &lr); err != nil {
		return err
	}
	byID := make(map[string]int, len(list.Servers))
	for i, s := range list.Servers {
		byID[s.ID] = i
	}
	matched := 0
	for _, l := range lr.LogicalServers {
		if i, ok := byID[l.ID]; ok {
			matched++
			s := &list.Servers[i]
			s.Load, s.Score, s.Status = l.Load, l.Score, l.Status
			s.Available = available(*s, list.MaxTier)
		}
	}
	if len(lr.LogicalServers) > 0 && matched == 0 {
		return errors.New("proton: loads response matched no known server")
	}
	list.UpdatedAt = time.Now()
	return nil
}

//go:embed fallback/protonvpn.json
var fallbackJSON []byte

// FallbackServers returns the embedded snapshot of gluetun's public Proton
// server list (WireGuard entries only). Load is -1 (unknown).
func FallbackServers() ServerList {
	var doc struct {
		Timestamp int64
		Servers   []struct {
			VPN, Country, City string
			ServerName         string `json:"server_name"`
			WGPubKey           string
			IPs                []string
		}
	}
	list := ServerList{Source: "fallback"}
	if err := json.Unmarshal(fallbackJSON, &doc); err != nil {
		return list // embedded file is validated by tests
	}
	list.UpdatedAt = time.Unix(doc.Timestamp, 0)
	for _, e := range doc.Servers {
		if e.VPN != "wireguard" || e.WGPubKey == "" || len(e.IPs) == 0 {
			continue
		}
		list.Servers = append(list.Servers, Server{
			Name: e.ServerName, Country: e.Country, CountryName: e.Country, City: e.City,
			EntryIP: e.IPs[0], PublicKey: e.WGPubKey, Load: -1, Status: 1, Available: true,
		})
	}
	return list
}

// Fastest picks the available server of country (ISO code or name,
// case-insensitive) with the lowest Score; ties go to the lowest Load, then
// the name (so the fallback list, with no scores, is deterministic). Smart
// Routing servers are never picked: they are physically elsewhere, so YouTube
// would place you in that other country.
func Fastest(list ServerList, country string) (Server, bool) {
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
