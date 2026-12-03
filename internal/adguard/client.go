package adguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// DefaultAPI is the AdGuard DNS public API.
const DefaultAPI = "https://api.adguard-dns.io"

// ErrUnauthorized means the API key was rejected.
var ErrUnauthorized = errors.New("adguard dns: api key rejected")

// Client talks to the AdGuard DNS API with an API key.
type Client struct {
	Base string // DefaultAPI when empty
	Key  string
	HTTP *http.Client // a 20 s client when nil
}

// Server is one private DNS server (a profile shared by its devices).
type Server struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Default bool   `json:"default"`
	Devices int    `json:"devices_count"`
}

// UserRules are a server's custom rules and their global switch.
type UserRules struct {
	Enabled bool     `json:"enabled"`
	Rules   []string `json:"rules"`
}

// Servers lists the account's DNS servers.
func (c *Client) Servers(ctx context.Context) ([]Server, error) {
	var out []Server
	err := c.do(ctx, http.MethodGet, "/oapi/v1/dns_servers", nil, &out)
	return out, err
}

// Rules reads a server's user rules.
func (c *Client) Rules(ctx context.Context, server string) (UserRules, error) {
	var out struct {
		Settings struct {
			UserRules UserRules `json:"user_rules_settings"`
		} `json:"settings"`
	}
	err := c.do(ctx, http.MethodGet, "/oapi/v1/dns_servers/"+url.PathEscape(server), nil, &out)
	return out.Settings.UserRules, err
}

// SetRules replaces a server's user rules; the other settings stay as they are.
func (c *Client) SetRules(ctx context.Context, server string, r UserRules) error {
	if r.Rules == nil {
		r.Rules = []string{}
	}
	body := map[string]UserRules{"user_rules_settings": r}
	return c.do(ctx, http.MethodPut, "/oapi/v1/dns_servers/"+url.PathEscape(server)+"/settings", body, nil)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	base := c.Base
	if base == "" {
		base = DefaultAPI
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "ApiKey "+c.Key)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return ErrUnauthorized
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		msg := string(bytes.TrimSpace(data))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("adguard dns: %s %s: %s %s", method, path, resp.Status, msg)
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("adguard dns: %s %s: %w", method, path, err)
	}
	return nil
}
