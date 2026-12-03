package adguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// AdGuard Home on the LAN: YTGate keeps the DNS rewrites (the "DNS rewrites"
// page, which applies to every client) pointing the YouTube names at its own
// address, so the whole house goes through it.

// KindAdGuardHome is the LAN AdGuard Home.
const KindAdGuardHome = "adguard-home"

// HomeConfigFile keeps the AdGuard Home settings (with the password), 0600.
const HomeConfigFile = "adguardhome.json"

// Texts shown in the UI.
const (
	MsgHomeNoURL     = "Escribe la dirección de AdGuard Home, por ejemplo http://192.168.0.3."
	MsgHomeBadURL    = "La dirección de AdGuard Home no es válida."
	MsgHomeNoLogin   = "Escribe el usuario y la contraseña de AdGuard Home."
	MsgHomeBadLogin  = "AdGuard Home rechaza el usuario o la contraseña."
	MsgHomeNoContact = "No se pudo contactar con AdGuard Home."
	MsgHomeFailed    = "AdGuard Home ha devuelto un error."
	MsgHomeBadIP     = "La IP de YTGate no es válida."
	MsgHomeNoIP      = "No se pudo averiguar la IP de YTGate en la LAN; escríbela."
)

var errHomeAuth = errors.New("adguard home: login rejected")

// Rewrite is one entry of AdGuard Home's DNS rewrites.
type Rewrite struct {
	Domain  string `json:"domain"`
	Answer  string `json:"answer"`
	Enabled *bool  `json:"enabled,omitempty"` // absent on versions without the switch
}

func (r Rewrite) on() bool { return r.Enabled == nil || *r.Enabled }

// HomeClient talks to the AdGuard Home control API with basic auth.
type HomeClient struct {
	URL, User, Password string
	HTTP                *http.Client
}

func (c *HomeClient) Rewrites(ctx context.Context) ([]Rewrite, error) {
	var out []Rewrite
	err := c.do(ctx, http.MethodGet, "/control/rewrite/list", nil, &out)
	return out, err
}

func (c *HomeClient) AddRewrite(ctx context.Context, r Rewrite) error {
	return c.do(ctx, http.MethodPost, "/control/rewrite/add", r, nil)
}

func (c *HomeClient) DeleteRewrite(ctx context.Context, r Rewrite) error {
	r.Enabled = nil
	return c.do(ctx, http.MethodPost, "/control/rewrite/delete", r, nil)
}

func (c *HomeClient) UpdateRewrite(ctx context.Context, from, to Rewrite) error {
	from.Enabled = nil
	return c.do(ctx, http.MethodPut, "/control/rewrite/update", map[string]Rewrite{"target": from, "update": to}, nil)
}

// RewritesOn reports the global rewrites switch; true on versions without it.
func (c *HomeClient) RewritesOn(ctx context.Context) (bool, error) {
	var out struct {
		Enabled bool `json:"enabled"`
	}
	err := c.do(ctx, http.MethodGet, "/control/rewrite/settings", nil, &out)
	var se statusErr
	if errors.As(err, &se) && se.code == http.StatusNotFound {
		return true, nil
	}
	return out.Enabled, err
}

func (c *HomeClient) TurnRewritesOn(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "/control/rewrite/settings/update", map[string]bool{"enabled": true}, nil)
}

type statusErr struct {
	code int
	msg  string
}

func (e statusErr) Error() string { return e.msg }

func (c *HomeClient) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.URL, "/")+path, body)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.User, c.Password)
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
		return errHomeAuth
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		msg := strings.TrimSpace(string(data))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return statusErr{resp.StatusCode, fmt.Sprintf("adguard home: %s %s: %s %s", method, path, resp.Status, msg)}
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("adguard home: %s %s: %w", method, path, err)
	}
	return nil
}

// HomeDomains returns the rewrite domains for the proxied suffixes: each one
// and its subdomains ("*.x" does not cover "x" itself).
func HomeDomains(suffixes []string) []string {
	out := make([]string, 0, 2*len(suffixes))
	for _, s := range suffixes {
		s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), ".")
		if s != "" {
			out = append(out, s, "*."+s)
		}
	}
	return out
}

// PlanRewrites compares the current rewrites with "every domain → ip" and
// returns what to add, update (from → to) and delete. Only entries for the
// given domains are touched; duplicates of a domain are reduced to one.
func PlanRewrites(cur []Rewrite, domains []string, ip string) (add []Rewrite, update [][2]Rewrite, del []Rewrite) {
	want := map[string]bool{}
	for _, d := range domains {
		want[d] = true
	}
	byDomain := map[string][]Rewrite{}
	for _, r := range cur {
		if want[strings.ToLower(r.Domain)] {
			d := strings.ToLower(r.Domain)
			byDomain[d] = append(byDomain[d], r)
		}
	}
	on := true
	for _, d := range domains {
		rs := byDomain[d]
		keep := -1
		for i, r := range rs {
			if r.Answer == ip && r.on() {
				keep = i
				break
			}
		}
		if keep < 0 && len(rs) > 0 {
			keep = 0
			update = append(update, [2]Rewrite{rs[0], {Domain: d, Answer: ip, Enabled: &on}})
		}
		if keep < 0 {
			add = append(add, Rewrite{Domain: d, Answer: ip, Enabled: &on})
			continue
		}
		for i, r := range rs {
			if i != keep {
				del = append(del, r)
			}
		}
	}
	return add, update, del
}

// HomeConfig is what the user set up for AdGuard Home.
type HomeConfig struct {
	Enabled  bool   `json:"enabled"`
	URL      string `json:"url"`
	User     string `json:"user"`
	Password string `json:"password"`
	IP       string `json:"ip"` // YTGate's LAN address the rewrites answer with
}

// HomeSyncer keeps AdGuard Home's rewrites pointing at YTGate. It runs on
// its own goroutine and touches nothing of the app.
type HomeSyncer struct {
	Store   Store
	Domains []string // rewrite domains (HomeDomains of the proxied suffixes)
	HTTP    *http.Client
	Poll    time.Duration // how often to re-check (0 = 5 min)

	kick chan struct{}

	mu       sync.Mutex
	cfg      HomeConfig
	cleanup  []HomeConfig // old setups whose rewrites must go
	synced   bool         // the current config was synced
	nextTry  time.Time
	fails    int
	lastSync time.Time
	st       Status
}

func (s *HomeSyncer) Load() error {
	var c HomeConfig
	if err := s.Store.Load(HomeConfigFile, &c); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = c
	s.mu.Unlock()
	return nil
}

// Status for the UI and /metrics: ServerName is the AdGuard Home address and
// Relay the IP the rewrites answer with. Never the password.
func (s *HomeSyncer) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	if s.cfg.Enabled {
		st.Kind = KindAdGuardHome
	}
	st.HasKey = s.cfg.Password != ""
	st.ServerID, st.ServerName = s.cfg.User, s.cfg.URL
	return st
}

// Config returns the settings without the password.
func (s *HomeSyncer) Config() HomeConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.cfg
	c.Password = ""
	return c
}

func (s *HomeSyncer) client(c HomeConfig) *HomeClient {
	return &HomeClient{URL: c.URL, User: c.User, Password: c.Password, HTTP: s.HTTP}
}

// SetConfig saves new settings after checking them against AdGuard Home. An
// empty password keeps the saved one; an empty IP is detected (the address
// YTGate uses to reach AdGuard Home). Turning it off, or pointing it
// elsewhere, removes the rewrites from the old setup.
func (s *HomeSyncer) SetConfig(ctx context.Context, enabled bool, rawURL, user, password, ip string) error {
	s.mu.Lock()
	old := s.cfg
	s.mu.Unlock()
	next := HomeConfig{Enabled: enabled, URL: strings.TrimSpace(rawURL), User: strings.TrimSpace(user), Password: password, IP: strings.TrimSpace(ip)}
	if next.Password == "" {
		next.Password = old.Password
	}
	if enabled {
		if next.URL == "" {
			return UserError{MsgHomeNoURL}
		}
		if !strings.Contains(next.URL, "://") {
			next.URL = "http://" + next.URL
		}
		u, err := url.Parse(next.URL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return UserError{MsgHomeBadURL}
		}
		next.URL = strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
		if next.User == "" || next.Password == "" {
			return UserError{MsgHomeNoLogin}
		}
		if next.IP == "" {
			if next.IP = localIPFor(u); next.IP == "" {
				return UserError{MsgHomeNoIP}
			}
		}
		if _, err := netip.ParseAddr(next.IP); err != nil {
			return UserError{MsgHomeBadIP}
		}
		if _, err := s.client(next).Rewrites(ctx); err != nil {
			return homeUserErr(err)
		}
	} else {
		next = old
		next.Enabled = false
	}
	if err := s.Store.Save(HomeConfigFile, next); err != nil {
		return err
	}
	s.mu.Lock()
	if old.Enabled && (!next.Enabled || old.URL != next.URL || old.IP != next.IP) {
		s.cleanup = append(s.cleanup, old)
	}
	s.cfg = next
	s.synced, s.nextTry, s.fails = false, time.Time{}, 0
	s.st = Status{Errors: s.st.Errors}
	s.mu.Unlock()
	s.Kick()
	return nil
}

// localIPFor is the source address YTGate would use to reach u's host.
func localIPFor(u *url.URL) string {
	host := u.Hostname()
	c, err := net.DialTimeout("udp", net.JoinHostPort(host, "53"), 3*time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.IP.String()
	}
	return ""
}

func (s *HomeSyncer) Kick() {
	s.mu.Lock()
	if s.kick == nil {
		s.kick = make(chan struct{}, 1)
	}
	k := s.kick
	s.mu.Unlock()
	select {
	case k <- struct{}{}:
	default:
	}
}

// Run syncs at start, after every change of settings and every Poll.
func (s *HomeSyncer) Run(ctx context.Context) {
	s.mu.Lock()
	if s.kick == nil {
		s.kick = make(chan struct{}, 1)
	}
	kick := s.kick
	s.mu.Unlock()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		s.Step(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
	}
}

// Step removes old setups, then checks the rewrites when due.
func (s *HomeSyncer) Step(ctx context.Context, now time.Time) {
	s.mu.Lock()
	if now.Before(s.nextTry) {
		s.mu.Unlock()
		return
	}
	cfg := s.cfg
	cleanup := append([]HomeConfig(nil), s.cleanup...)
	poll := s.Poll
	if poll <= 0 {
		poll = defaultRecheck
	}
	due := !s.synced || now.Sub(s.lastSync) >= poll
	s.mu.Unlock()

	for _, c := range cleanup {
		if err := s.remove(ctx, c); err != nil {
			s.failed(err, now)
			return
		}
		s.mu.Lock()
		s.cleanup = s.cleanup[1:]
		s.mu.Unlock()
	}
	if !cfg.Enabled || !due {
		return
	}
	wrote, err := s.apply(ctx, cfg)
	if err != nil {
		s.failed(err, now)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg != cfg {
		return
	}
	s.synced, s.lastSync, s.fails, s.nextTry = true, now, 0, time.Time{}
	s.st.OK, s.st.Err, s.st.Relay, s.st.LastSync = true, "", cfg.IP, now
	if wrote {
		s.st.LastWrite = now
	}
}

func (s *HomeSyncer) apply(ctx context.Context, c HomeConfig) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	cl := s.client(c)
	cur, err := cl.Rewrites(ctx)
	if err != nil {
		return false, err
	}
	add, upd, del := PlanRewrites(cur, s.Domains, c.IP)
	for _, u := range upd {
		if err := cl.UpdateRewrite(ctx, u[0], u[1]); err != nil {
			return false, err
		}
	}
	for _, r := range del {
		if err := cl.DeleteRewrite(ctx, r); err != nil {
			return false, err
		}
	}
	for _, r := range add {
		if err := cl.AddRewrite(ctx, r); err != nil {
			return false, err
		}
	}
	wrote := len(add)+len(upd)+len(del) > 0
	on, err := cl.RewritesOn(ctx)
	if err != nil {
		return wrote, err
	}
	if !on {
		if err := cl.TurnRewritesOn(ctx); err != nil {
			return wrote, err
		}
		wrote = true
	}
	if wrote {
		log.Printf("adguard home: rewrites point to %s (%d added, %d updated, %d removed)", c.IP, len(add), len(upd), len(del))
	}
	return wrote, nil
}

// remove deletes the rewrites an old setup wrote (its domains with its IP).
func (s *HomeSyncer) remove(ctx context.Context, c HomeConfig) error {
	if c.URL == "" || c.IP == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	cl := s.client(c)
	cur, err := cl.Rewrites(ctx)
	if err != nil {
		return err
	}
	ours := map[string]bool{}
	for _, d := range s.Domains {
		ours[d] = true
	}
	n := 0
	for _, r := range cur {
		if ours[strings.ToLower(r.Domain)] && r.Answer == c.IP {
			if err := cl.DeleteRewrite(ctx, r); err != nil {
				return err
			}
			n++
		}
	}
	if n > 0 {
		log.Printf("adguard home: %d rewrites to %s removed", n, c.IP)
	}
	return nil
}

func (s *HomeSyncer) failed(err error, now time.Time) {
	log.Printf("adguard home: sync: %v", err)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails++
	wait := retryMin << min(s.fails-1, 5)
	if wait > retryMax {
		wait = retryMax
	}
	s.nextTry = now.Add(wait)
	s.st.OK, s.st.Err = false, homeUserErr(err).Error()
	s.st.Errors++
}

func homeUserErr(err error) error {
	var ue UserError
	var se statusErr
	switch {
	case errors.As(err, &ue):
		return ue
	case errors.Is(err, errHomeAuth):
		return UserError{MsgHomeBadLogin}
	case errors.As(err, &se), strings.HasPrefix(err.Error(), "adguard home:"):
		return UserError{MsgHomeFailed}
	}
	return UserError{MsgHomeNoContact}
}
