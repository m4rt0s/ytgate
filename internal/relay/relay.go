// Package relay keeps a pool of third-party SNI relays: hosts that accept a
// TLS connection for a YouTube name on port 443 and forward it, unchanged,
// from their own country. One relay is active at a time for the whole house
// (googlevideo URLs are signed for the IP that fetched the page, so mixing
// relays mid-session breaks playback).
package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"ytgate/internal/store"
)

const (
	configFile      = "relays.json"
	probeHost       = "www.youtube.com"
	probeTimeout    = 5 * time.Second
	dialTimeout     = 3 * time.Second
	maxFails        = 2 // consecutive failed probes → down
	minOKs          = 3 // consecutive good probes, down → up
	defaultRelayTLS = "443"
)

// The relays are the front ends of a Smart DNS service whose resolver
// rewrites exactly these names; anything else they close without answering.
var (
	relayExact = []string{"youtube.com", "www.youtube.com", "m.youtube.com",
		"youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com"}
	relaySuffixes = []string{"googlevideo.com"}
)


// Config is the persisted relay setting. Relays are added by hand; the ones
// discovered through DoH are not stored.
type Config struct {
	Enabled bool
	Relays  []string // IP literals or host names, port 443 implied
}

// Status describes one relay for the UI and metrics.
type Status struct {
	Addr      string
	Source    string // "doh", "manual" or "doh+manual"
	Up        bool
	Known     bool // probed at least once
	Active    bool
	Usable    bool          // up, YouTube places it in an allowed country, no CAPTCHA
	Latency   time.Duration // last successful probe (TCP + TLS handshake)
	CheckedAt time.Time
	Err       string

	Speed      float64 // bytes/s, smoothed over measurements (0 = not measured)
	Country    string  // where YouTube places the relay ("" = not measured)
	Captcha    bool
	MeasuredAt time.Time
	MeasureErr string
}

type entry struct {
	addr        string
	manual, doh bool
	known       bool
	up          bool
	fails       int
	oks         int
	latency     time.Duration
	checked     time.Time
	err         string

	speed      float64
	country    string
	captcha    bool
	streak     int // consecutive rounds as clearly faster than the active one
	measured   time.Time
	measureErr string
}

func (e *entry) source() string {
	switch {
	case e.doh && e.manual:
		return "doh+manual"
	case e.doh:
		return "doh"
	}
	return "manual"
}

// Dialer opens a TCP connection to addr (host:port), outside any tunnel.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Pool is safe for concurrent use.
type Pool struct {
	st         store.Store
	dial       Dialer
	onChange   func() // active relay changed (called outside the lock)
	now        func() time.Time
	roots      *x509.CertPool // nil = system roots
	sni        string         // name probed (www.youtube.com)
	measureURL string

	mu         sync.Mutex
	cfg        Config
	discovered []string
	relays     []*entry
	active     string // "" = none
	countries  []string
	switches   int // rebalances to a faster relay since start
}

// DefaultCountries are the YouTube regions accepted for a relay: YouTube
// answers US for countries without a local version, such as Albania.
var DefaultCountries = []string{"US", "AL"}

// New loads relays.json. When it was never saved, relays are enabled with no
// manual entries: they are discovered through RELAY_DOH or added in the UI.
func New(st store.Store, dial Dialer, onChange func(), now func() time.Time) *Pool {
	p := &Pool{st: st, dial: dial, onChange: onChange, now: now, sni: probeHost, measureURL: measureURL, countries: DefaultCountries}
	var c Config
	if err := st.Load(configFile, &c); err != nil {
		log.Printf("relay: load config: %v (using defaults)", err)
		c = Config{}
	}
	if c.Relays == nil { // never saved
		c = Config{Enabled: true, Relays: []string{}}
	}
	p.cfg = c
	p.rebuildLocked()
	return p
}

// rebuildLocked merges the manual and discovered lists (manual first),
// keeping the health of relays that stay.
func (p *Pool) rebuildLocked() {
	old := map[string]*entry{}
	for _, e := range p.relays {
		old[e.addr] = e
	}
	p.relays = nil
	byAddr := map[string]*entry{}
	add := func(a string, manual bool) {
		a = strings.TrimSpace(a)
		if a == "" {
			return
		}
		e := byAddr[a]
		if e == nil {
			if e = old[a]; e == nil {
				e = &entry{addr: a}
			}
			e.manual, e.doh = false, false
			byAddr[a] = e
			p.relays = append(p.relays, e)
		}
		if manual {
			e.manual = true
		} else {
			e.doh = true
		}
	}
	for _, a := range p.cfg.Relays {
		add(a, true)
	}
	for _, a := range p.discovered {
		add(a, false)
	}
}

// SetCountries sets the YouTube regions accepted for a relay (ISO codes).
// Empty keeps DefaultCountries.
func (p *Pool) SetCountries(cc []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, c := range cc {
		if c = strings.ToUpper(strings.TrimSpace(c)); c != "" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		out = DefaultCountries
	}
	p.countries = out
	p.reselectLocked()
}

// Countries returns the accepted YouTube regions.
func (p *Pool) Countries() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.countries...)
}

// Switches counts moves to a faster relay since start.
func (p *Pool) Switches() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.switches
}

func (p *Pool) countryOK(c string) bool {
	for _, x := range p.countries {
		if x == c {
			return true
		}
	}
	return false
}

func (p *Pool) entryLocked(addr string) *entry {
	for _, e := range p.relays {
		if e.addr == addr {
			return e
		}
	}
	return nil
}

func (p *Pool) usableLocked(e *entry) bool {
	return e.up && !e.captcha && (e.country == "" || p.countryOK(e.country))
}

// bestLocked is the usable relay with the highest measured speed; unmeasured
// ones rank by latency after the measured ones.
func (p *Pool) bestLocked() *entry {
	var best *entry
	for _, e := range p.relays {
		if !p.usableLocked(e) {
			continue
		}
		if best == nil || e.speed > best.speed || e.speed == best.speed && e.latency < best.latency {
			best = e
		}
	}
	return best
}

// SetDiscovered replaces the relays found through DoH.
func (p *Pool) SetDiscovered(addrs []string) {
	p.mu.Lock()
	p.discovered = append([]string(nil), addrs...)
	p.rebuildLocked()
	changed := p.reselectLocked()
	p.mu.Unlock()
	if changed {
		p.onChange()
	}
}

// Config returns the persisted setting (manual relays only).
func (p *Pool) Config() Config {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Config{Enabled: p.cfg.Enabled, Relays: append([]string{}, p.cfg.Relays...)}
}

// SetConfig validates, stores and applies c.
func (p *Pool) SetConfig(c Config) error {
	if c.Relays == nil {
		c.Relays = []string{} // saved empty, not "never saved"
	}
	for _, a := range c.Relays {
		if err := validAddr(a); err != nil {
			return err
		}
	}
	if err := p.st.Save(configFile, c); err != nil {
		return err
	}
	p.mu.Lock()
	p.cfg = Config{Enabled: c.Enabled, Relays: append([]string{}, c.Relays...)}
	p.rebuildLocked()
	changed := p.reselectLocked()
	p.mu.Unlock()
	if changed {
		p.onChange()
	}
	return nil
}

func validAddr(a string) error {
	a = strings.TrimSpace(a)
	if a == "" || strings.ContainsAny(a, " /:@") && net.ParseIP(a) == nil {
		return fmt.Errorf("dirección de relay no válida: %q", a)
	}
	return nil
}

// Active returns the relay in use ("" when none is usable or relays are off).
func (p *Pool) Active() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active
}

// Statuses returns every relay in configured order.
func (p *Pool) Statuses() []Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Status, 0, len(p.relays))
	for _, e := range p.relays {
		out = append(out, Status{Addr: e.addr, Source: e.source(), Up: e.up, Known: e.known, Active: e.addr == p.active,
			Usable: p.usableLocked(e), Latency: e.latency, CheckedAt: e.checked, Err: e.err,
			Speed: e.speed, Country: e.country, Captcha: e.captcha, MeasuredAt: e.measured, MeasureErr: e.measureErr})
	}
	return out
}

// Forwarded returns the names the relays forward: exact hosts and domains
// whose subdomains also count.
func Forwarded() (exact, suffixes []string) {
	return append([]string(nil), relayExact...), append([]string(nil), relaySuffixes...)
}

// Supports reports whether host on port goes through a relay: only TLS
// (port 443) for the names the relays forward.
func Supports(host, port string) bool {
	if port != defaultRelayTLS {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range relayExact {
		if host == h {
			return true
		}
	}
	for _, s := range relaySuffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// Dial connects to the active relay on the port of addr; the host part of
// addr is ignored (the relay reads it from the ClientHello). A failed
// connect counts against the relay.
func (p *Pool) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	relay := p.Active()
	if relay == "" {
		return nil, errors.New("relay: none active")
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	c, err := p.dial(ctx, network, net.JoinHostPort(relay, port))
	if err != nil {
		p.record(relay, 0, err)
		return nil, fmt.Errorf("relay %s: %w", relay, err)
	}
	return c, nil
}

// Tick probes every relay in parallel and updates the active one.
func (p *Pool) Tick(ctx context.Context) {
	p.mu.Lock()
	addrs := make([]string, 0, len(p.relays))
	for _, e := range p.relays {
		addrs = append(addrs, e.addr)
	}
	p.mu.Unlock()

	var wg sync.WaitGroup
	for _, a := range addrs {
		wg.Add(1)
		go func(a string) {
			defer wg.Done()
			lat, err := p.probe(ctx, a)
			p.record(a, lat, err)
		}(a)
	}
	wg.Wait()
}

// record applies one probe or dial result and reselects.
func (p *Pool) record(addr string, lat time.Duration, err error) {
	p.mu.Lock()
	e := p.entryLocked(addr)
	if e == nil { // removed meanwhile
		p.mu.Unlock()
		return
	}
	e.checked = p.now()
	if err != nil {
		e.err = err.Error()
		e.oks = 0
		e.fails++
		if e.fails >= maxFails || !e.known {
			if e.up {
				log.Printf("relay: %s down: %v", addr, err)
			}
			e.up = false
		}
	} else {
		e.err = ""
		e.fails = 0
		e.oks++
		e.latency = lat
		// A relay never seen before is trusted on its first good probe.
		if !e.up && (!e.known || e.oks >= minOKs) {
			log.Printf("relay: %s up (%v)", addr, lat.Round(time.Millisecond))
			e.up = true
		}
	}
	e.known = true
	changed := p.reselectLocked()
	p.mu.Unlock()
	if changed {
		p.onChange()
	}
}

// reselectLocked keeps the active relay while it is usable; otherwise it
// picks the best usable one (fastest measured, else lowest latency). It
// reports a change.
func (p *Pool) reselectLocked() bool {
	prev := p.active
	next := ""
	if p.cfg.Enabled {
		if e := p.entryLocked(prev); e != nil && p.usableLocked(e) {
			next = prev
		} else if b := p.bestLocked(); b != nil {
			next = b.addr
		}
	}
	p.active = next
	if next != prev {
		log.Printf("relay: active %q → %q", prev, next)
	}
	return next != prev
}

// probe measures a full TCP + TLS handshake for www.youtube.com through the
// relay, verifying Google's certificate (so a relay cannot intercept).
func (p *Pool) probe(ctx context.Context, addr string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	start := p.now()
	raw, err := p.dial(ctx, "tcp", net.JoinHostPort(addr, defaultRelayTLS))
	if err != nil {
		return 0, err
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{ServerName: p.sni, RootCAs: p.roots, NextProtos: []string{"http/1.1"}})
	if err := c.HandshakeContext(ctx); err != nil {
		return 0, err
	}
	return p.now().Sub(start), nil
}
