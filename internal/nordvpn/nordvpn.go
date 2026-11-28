// Package nordvpn talks to NordVPN's public API: the WireGuard (NordLynx)
// server list with loads, and the account's NordLynx private key, obtained
// with an access token generated in Nord Account (manual setup). Servers are
// returned as proton.Server values so the rest of ytgate handles both
// providers the same way.
package nordvpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ytgate/internal/proton"
)

const (
	DefaultBaseURL = "https://api.nordvpn.com"
	Source         = "nordvpn"
	listPath       = "/v1/servers?limit=16384&filters%5Bservers_technologies%5D%5Bidentifier%5D=wireguard_udp"
	countriesPath  = "/v1/servers/countries"
	credsPath      = "/v1/users/services/credentials"
	recPath        = "/v1/servers/recommendations?limit=200&filters%5Bservers_technologies%5D%5Bidentifier%5D=wireguard_udp&filters%5Bcountry_id%5D="
	timeout        = 60 * time.Second
	maxCredsBody   = 64 << 10
)

// ErrBadToken means Nord rejected the access token.
var ErrBadToken = errors.New("nordvpn: access token rejected")

type Client struct {
	HTTP    *http.Client // nil = a client with a 60 s timeout
	BaseURL string       // "" = DefaultBaseURL

	mu        sync.Mutex
	countries map[string]int // ISO code → Nord country id
}

func (c *Client) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return DefaultBaseURL
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: timeout}
}

func (c *Client) get(ctx context.Context, path, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ytgate")
	if token != "" {
		req.SetBasicAuth("token", token)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if token != "" && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return nil, ErrBadToken
		}
		return nil, fmt.Errorf("nordvpn: %s: HTTP %d", strings.SplitN(path, "?", 2)[0], resp.StatusCode)
	}
	return resp, nil
}

// PrivateKey returns the account's NordLynx (WireGuard) private key.
func (c *Client) PrivateKey(ctx context.Context, token string) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", ErrBadToken
	}
	resp, err := c.get(ctx, credsPath, token)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Key string `json:"nordlynx_private_key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxCredsBody)).Decode(&out); err != nil {
		return "", fmt.Errorf("nordvpn: credentials: %w", err)
	}
	if out.Key == "" {
		return "", errors.New("nordvpn: the account has no NordLynx key (is the subscription active?)")
	}
	return out.Key, nil
}

type apiServer struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Hostname  string `json:"hostname"`
	Station   string `json:"station"`
	Load      int    `json:"load"`
	Status    string `json:"status"`
	Locations []struct {
		Country struct {
			Code string `json:"code"`
			City struct {
				Name string `json:"name"`
			} `json:"city"`
		} `json:"country"`
	} `json:"locations"`
	Groups []struct {
		Title string `json:"title"`
	} `json:"groups"`
	Technologies []struct {
		Identifier string `json:"identifier"`
		Metadata   []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"metadata"`
	} `json:"technologies"`
	Specifications []struct {
		Identifier string `json:"identifier"`
		Values     []struct {
			Value string `json:"value"`
		} `json:"values"`
	} `json:"specifications"`
}

// shortName turns "al152.nordvpn.com" into "AL#152" (Proton's style).
func shortName(s apiServer) string {
	h := strings.SplitN(s.Hostname, ".", 2)[0]
	i := strings.IndexFunc(h, func(r rune) bool { return r >= '0' && r <= '9' })
	if i <= 0 {
		return s.Name
	}
	return strings.ToUpper(h[:i]) + "#" + h[i:]
}

func toServer(s apiServer) proton.Server {
	out := proton.Server{
		ID: strconv.Itoa(s.ID), Name: shortName(s), EntryIP: s.Station, Load: s.Load,
	}
	if len(s.Locations) > 0 {
		out.Country = strings.ToUpper(s.Locations[0].Country.Code)
		if out.Country == "UK" {
			out.Country = "GB"
		}
		out.City = s.Locations[0].Country.City.Name
	}
	for _, t := range s.Technologies {
		if t.Identifier != "wireguard_udp" {
			continue
		}
		for _, m := range t.Metadata {
			if m.Name == "public_key" {
				out.PublicKey = m.Value
			}
		}
	}
	for _, g := range s.Groups {
		if g.Title == "P2P" {
			out.P2P = true
		}
	}
	// A virtual location is physically in another country; like Proton's
	// Smart Routing it is hidden and never picked as the fastest.
	for _, sp := range s.Specifications {
		if sp.Identifier == "virtual_location" {
			for _, v := range sp.Values {
				if v.Value == "true" {
					out.SmartRouting = true
				}
			}
		}
	}
	if s.Status == "online" {
		out.Status = 1
	}
	out.Available = out.Status == 1 && out.PublicKey != "" && out.EntryIP != ""
	// Nord has no score; load orders Fastest.
	out.Score = float64(out.Load)
	return out
}

// FetchServers downloads every WireGuard server (about 25 MB, decoded as a
// stream).
func (c *Client) FetchServers(ctx context.Context) (proton.ServerList, error) {
	resp, err := c.get(ctx, listPath, "")
	if err != nil {
		return proton.ServerList{}, err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return proton.ServerList{}, fmt.Errorf("nordvpn: server list: unexpected start %v %v", t, err)
	}
	list := proton.ServerList{Source: Source, UpdatedAt: time.Now()}
	for dec.More() {
		var s apiServer
		if err := dec.Decode(&s); err != nil {
			return proton.ServerList{}, fmt.Errorf("nordvpn: server list: %w", err)
		}
		list.Servers = append(list.Servers, toServer(s))
	}
	if len(list.Servers) == 0 {
		return proton.ServerList{}, errors.New("nordvpn: empty server list")
	}
	return list, nil
}

func (c *Client) countryID(ctx context.Context, code string) (int, error) {
	c.mu.Lock()
	id, ok := c.countries[code]
	c.mu.Unlock()
	if ok {
		return id, nil
	}
	resp, err := c.get(ctx, countriesPath, "")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var cs []struct {
		ID   int    `json:"id"`
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&cs); err != nil {
		return 0, fmt.Errorf("nordvpn: countries: %w", err)
	}
	m := make(map[string]int, len(cs))
	for _, x := range cs {
		cc := strings.ToUpper(x.Code)
		if cc == "UK" {
			cc = "GB"
		}
		m[cc] = x.ID
	}
	c.mu.Lock()
	c.countries = m
	c.mu.Unlock()
	if id, ok := m[code]; ok {
		return id, nil
	}
	return 0, fmt.Errorf("nordvpn: unknown country %q", code)
}

// FetchLoads refreshes Load (and Score) of the servers of one country in
// place, from Nord's recommendations: much lighter than the full list.
func (c *Client) FetchLoads(ctx context.Context, list *proton.ServerList, country string) error {
	if list.Source != Source {
		return errors.New("nordvpn: loads only apply to a NordVPN list")
	}
	id, err := c.countryID(ctx, strings.ToUpper(country))
	if err != nil {
		return err
	}
	resp, err := c.get(ctx, recPath+strconv.Itoa(id), "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var rec []apiServer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&rec); err != nil {
		return fmt.Errorf("nordvpn: recommendations: %w", err)
	}
	byID := make(map[string]int, len(list.Servers))
	for i, s := range list.Servers {
		byID[s.ID] = i
	}
	for _, r := range rec {
		if i, ok := byID[strconv.Itoa(r.ID)]; ok {
			s := &list.Servers[i]
			s.Load, s.Score = r.Load, float64(r.Load)
		}
	}
	list.UpdatedAt = time.Now()
	return nil
}
