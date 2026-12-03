package adguard

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Kinds of DNS server YTGate can keep in sync.
const (
	KindNone       = ""
	KindAdGuardDNS = "adguard-dns"
)

// ConfigFile is the file in DATA_DIR that keeps the settings (with the API key).
const ConfigFile = "dnsserver.json"

const (
	defaultPoll    = 5 * time.Second
	defaultRecheck = 5 * time.Minute
	retryMin       = 10 * time.Second
	retryMax       = 5 * time.Minute
	callTimeout    = 30 * time.Second
	// After a start the relay pool needs a few probes before any relay is
	// usable: an empty block written meanwhile would cut whatever the
	// devices away from home are watching. Wait this long for a relay first.
	defaultStartGrace = 2 * time.Minute
)

// Texts shown in the UI.
const (
	MsgNoKey       = "Pega una API key de AdGuard DNS."
	MsgNoServer    = "Elige el servidor DNS."
	MsgBadKey      = "AdGuard DNS rechaza la API key."
	MsgNoContact   = "No se pudo contactar con AdGuard DNS."
	MsgFailed      = "AdGuard DNS ha devuelto un error."
	MsgUnknownKind = "Ese tipo de servidor DNS todavía no está disponible."
	MsgGone        = "Ese servidor DNS ya no existe en tu cuenta de AdGuard DNS."
)

// Config is what the user set up; it is stored in ConfigFile (0600).
type Config struct {
	Kind       string `json:"kind"` // KindNone | KindAdGuardDNS
	APIKey     string `json:"apiKey"`
	ServerID   string `json:"serverId"`
	ServerName string `json:"serverName"`
}

// Status is what the UI and /metrics show. It never carries the API key.
type Status struct {
	Kind       string
	HasKey     bool
	ServerID   string
	ServerName string
	Relay      string    // relay in the rules after the last good sync ("" = empty block)
	OK         bool      // last attempt succeeded
	LastSync   time.Time // last good check or write
	LastWrite  time.Time // last time the rules were changed
	Err        string    // last error (UI text), "" after a good sync
	Errors     int       // failed attempts since start
}

// UserError is an error whose text is meant for the UI.
type UserError struct{ Msg string }

func (e UserError) Error() string { return e.Msg }

// Store is where the config lives (store.Store).
type Store interface {
	Load(name string, v any) error
	Save(name string, v any) error
}

type target struct{ key, server string }

// Syncer writes the active relay into the configured DNS server. It runs on
// its own goroutine and only reads Active: it never touches the app lock.
type Syncer struct {
	Active   func() string // relay in use, "" = none usable
	Store    Store
	Exact    []string // names the relays forward exactly
	Suffixes []string // and with their subdomains
	Base     string   // API base URL (tests)
	HTTP     *http.Client
	Poll     time.Duration // how often the active relay is looked at
	Recheck  time.Duration // how often the rules are read back to catch manual edits
	// StartGrace is how long after the first step an empty relay is not
	// written (0 = 2 min, negative = none).
	StartGrace time.Duration

	kick    chan struct{}
	started time.Time // first step

	mu        sync.Mutex
	cfg       Config
	cleanup   []target // servers whose block must be removed
	wrote     target   // where the last good sync went
	relay     string   // and the relay it left there
	lastCheck time.Time
	nextTry   time.Time
	fails     int
	st        Status
}

// Load reads the saved config. A missing file leaves the sync off.
func (s *Syncer) Load() error {
	var c Config
	if err := s.Store.Load(ConfigFile, &c); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = c
	s.mu.Unlock()
	return nil
}

// Status returns the current sync status.
func (s *Syncer) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	st.Kind, st.HasKey = s.cfg.Kind, s.cfg.APIKey != ""
	st.ServerID, st.ServerName = s.cfg.ServerID, s.cfg.ServerName
	return st
}

func (s *Syncer) client(key string) *Client {
	return &Client{Base: s.Base, Key: key, HTTP: s.HTTP}
}

// Servers lists the account's DNS servers with key, or with the saved key
// when key is empty.
func (s *Syncer) Servers(ctx context.Context, key string) ([]Server, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		s.mu.Lock()
		key = s.cfg.APIKey
		s.mu.Unlock()
	}
	if key == "" {
		return nil, UserError{MsgNoKey}
	}
	list, err := s.client(key).Servers(ctx)
	if err != nil {
		return nil, userErr(err)
	}
	return list, nil
}

// SetConfig turns the sync off (kind "") or points it at an AdGuard DNS
// server. An empty key keeps the saved one. The key and the server are
// checked against the API before anything is saved. Turning it off, or
// moving to another server, removes the block from the old one.
func (s *Syncer) SetConfig(ctx context.Context, kind, key, server string) error {
	s.mu.Lock()
	old := s.cfg
	s.mu.Unlock()

	next := Config{Kind: kind}
	switch kind {
	case KindNone:
	case KindAdGuardDNS:
		next.APIKey = strings.TrimSpace(key)
		if next.APIKey == "" {
			next.APIKey = old.APIKey
		}
		next.ServerID = strings.TrimSpace(server)
		if next.APIKey == "" {
			return UserError{MsgNoKey}
		}
		if next.ServerID == "" {
			return UserError{MsgNoServer}
		}
		list, err := s.client(next.APIKey).Servers(ctx)
		if err != nil {
			return userErr(err)
		}
		for _, sv := range list {
			if sv.ID == next.ServerID {
				next.ServerName = sv.Name
			}
		}
		if next.ServerName == "" {
			return UserError{MsgGone}
		}
	default:
		return UserError{MsgUnknownKind}
	}
	if kind == KindNone {
		next.APIKey = old.APIKey // remembered so turning it back on needs no new key
	}
	if err := s.Store.Save(ConfigFile, next); err != nil {
		return err
	}

	s.mu.Lock()
	oldT := target{old.APIKey, old.ServerID}
	if old.Kind != KindNone && (next.Kind == KindNone || oldT != (target{next.APIKey, next.ServerID})) {
		s.cleanup = append(s.cleanup, oldT)
	}
	s.cfg = next
	s.wrote, s.relay = target{}, ""
	s.nextTry, s.fails = time.Time{}, 0
	s.st = Status{Errors: s.st.Errors}
	s.mu.Unlock()
	s.Kick()
	return nil
}

// Kick asks the loop to sync now.
func (s *Syncer) Kick() {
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

// Run syncs until ctx ends: at start, whenever the active relay changes,
// and every Recheck to undo edits to the block. Failures are retried with a
// growing delay; nothing here blocks the proxy.
func (s *Syncer) Run(ctx context.Context) {
	poll := s.Poll
	if poll <= 0 {
		poll = defaultPoll
	}
	s.mu.Lock()
	if s.kick == nil {
		s.kick = make(chan struct{}, 1)
	}
	kick := s.kick
	s.mu.Unlock()
	t := time.NewTicker(poll)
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

// Step does one round of the loop: pending clean-ups, then the sync if the
// relay changed, the recheck is due or the last attempt failed.
func (s *Syncer) Step(ctx context.Context, now time.Time) {
	s.mu.Lock()
	if s.started.IsZero() {
		s.started = now
	}
	if now.Before(s.nextTry) {
		s.mu.Unlock()
		return
	}
	cfg := s.cfg
	cleanup := append([]target(nil), s.cleanup...)
	cur := target{cfg.APIKey, cfg.ServerID}
	recheck := s.Recheck
	if recheck <= 0 {
		recheck = defaultRecheck
	}
	fresh := s.wrote == cur && s.st.OK && now.Sub(s.lastCheck) < recheck
	lastRelay := s.relay
	s.mu.Unlock()

	for _, c := range cleanup {
		if err := s.removeBlock(ctx, c); err != nil {
			s.failed(err, now)
			return
		}
		s.mu.Lock()
		for i, x := range s.cleanup {
			if x == c {
				s.cleanup = append(s.cleanup[:i], s.cleanup[i+1:]...)
				break
			}
		}
		s.mu.Unlock()
	}
	if cfg.Kind != KindAdGuardDNS {
		return
	}
	relay := s.Active()
	if fresh && relay == lastRelay {
		return
	}
	if relay == "" && s.starting(now) {
		return // the pool may not have probed the relays yet
	}
	wrote, err := s.write(ctx, cur, relay)
	if err != nil {
		s.failed(err, now)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.APIKey != cur.key || s.cfg.ServerID != cur.server {
		return // the config changed meanwhile: the next step syncs the new one
	}
	s.wrote, s.relay, s.lastCheck = cur, relay, now
	s.fails, s.nextTry = 0, time.Time{}
	s.st.OK, s.st.Err, s.st.Relay, s.st.LastSync = true, "", relay, now
	if wrote {
		s.st.LastWrite = now
	}
}

// write puts the block for relay into the server's rules, reading them just
// before so manual edits elsewhere survive. It writes only if something
// changes, and switches the user rules on (the block does nothing otherwise).
func (s *Syncer) write(ctx context.Context, t target, relay string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	c := s.client(t.key)
	cur, err := c.Rules(ctx, t.server)
	if err != nil {
		return false, err
	}
	next := Merge(cur.Rules, Block(relay, s.Exact, s.Suffixes))
	if cur.Enabled && equal(next, cur.Rules) {
		return false, nil
	}
	if err := c.SetRules(ctx, t.server, UserRules{Enabled: true, Rules: next}); err != nil {
		return false, err
	}
	if relay == "" {
		log.Printf("dns server: no usable relay, block emptied")
	} else {
		log.Printf("dns server: rules point to relay %s", relay)
	}
	return true, nil
}

// removeBlock takes the block out of a server YTGate no longer syncs,
// leaving the user rules switch as it is.
func (s *Syncer) removeBlock(ctx context.Context, t target) error {
	if t.key == "" || t.server == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	c := s.client(t.key)
	cur, err := c.Rules(ctx, t.server)
	if err != nil {
		return err
	}
	next := Remove(cur.Rules)
	if equal(next, cur.Rules) {
		return nil
	}
	log.Printf("dns server: block removed")
	return c.SetRules(ctx, t.server, UserRules{Enabled: cur.Enabled, Rules: next})
}

// starting reports whether now is still within StartGrace of the first step.
func (s *Syncer) starting(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.StartGrace
	if g == 0 {
		g = defaultStartGrace
	}
	return g > 0 && now.Sub(s.started) < g
}

func (s *Syncer) failed(err error, now time.Time) {
	log.Printf("dns server: sync: %v", err)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails++
	wait := retryMin << min(s.fails-1, 5)
	if wait > retryMax {
		wait = retryMax
	}
	s.nextTry = now.Add(wait)
	s.st.OK, s.st.Err = false, userErr(err).Error()
	s.st.Errors++
}

// userErr turns an API or network error into a UI text.
func userErr(err error) error {
	var ue UserError
	switch {
	case errors.As(err, &ue):
		return ue
	case errors.Is(err, ErrUnauthorized):
		return UserError{MsgBadKey}
	case strings.HasPrefix(err.Error(), "adguard dns:"):
		return UserError{MsgFailed}
	}
	return UserError{MsgNoContact}
}
