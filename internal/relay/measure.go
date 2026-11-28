package relay

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"ytgate/internal/geo"
)

const (
	measureURL     = "https://www.youtube.com/?hl=en"
	measureTimeout = 30 * time.Second
	measureMaxBody = 4 << 20
	minMeasureBody = 100 << 10 // smaller pages say nothing about speed
	speedWeight    = 0.5       // EWMA weight of the newest sample
	switchFactor   = 1.3       // a relay must be this much faster to take over
	switchStreak   = 2         // ... in this many measurements in a row
)

// Measurement is one download of YouTube's home page through a relay.
type Measurement struct {
	Speed   float64 // body bytes/s after the first byte (0 = unknown)
	Country string  // INNERTUBE_CONTEXT_GL, "" = not found
	Captcha bool    // Google answered with its "unusual traffic" page
}

// measure downloads the home page through relay addr (port 443), without
// following redirects, and verifies Google's certificate.
func (p *Pool) measure(ctx context.Context, addr string) (Measurement, error) {
	ctx, cancel := context.WithTimeout(ctx, measureTimeout)
	defer cancel()
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return p.dial(ctx, network, net.JoinHostPort(addr, defaultRelayTLS))
		},
		TLSClientConfig:   &tls.Config{RootCAs: p.roots, ServerName: p.sni},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.measureURL, nil)
	if err != nil {
		return Measurement{}, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36")
	req.Header.Set("Cookie", "SOCS=CAI")
	resp, err := client.Do(req)
	if err != nil {
		return Measurement{}, err
	}
	defer resp.Body.Close()
	first := p.now()
	if isCaptcha(resp) {
		return Measurement{Captcha: true}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return Measurement{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, measureMaxBody))
	if err != nil {
		return Measurement{}, err
	}
	m := Measurement{Country: geo.ParseYouTubeGL(body)}
	if d := p.now().Sub(first); len(body) >= minMeasureBody && d > 0 {
		m.Speed = float64(len(body)) / d.Seconds()
	}
	return m, nil
}

func isCaptcha(resp *http.Response) bool {
	if resp.StatusCode == http.StatusTooManyRequests {
		return true
	}
	return resp.StatusCode/100 == 3 && strings.Contains(resp.Header.Get("Location"), "/sorry/")
}

// MeasureAll measures every relay that is up, one after another (so they do
// not compete for the line), then rebalances: when idle, a relay that was
// clearly faster in the last measurements takes over.
func (p *Pool) MeasureAll(ctx context.Context, idle bool) {
	p.mu.Lock()
	var addrs []string
	for _, e := range p.relays {
		if e.up {
			addrs = append(addrs, e.addr)
		}
	}
	p.mu.Unlock()
	for _, a := range addrs {
		if ctx.Err() != nil {
			return
		}
		m, err := p.measure(ctx, a)
		p.recordMeasurement(a, m, err)
	}
	p.mu.Lock()
	changed := p.rebalanceLocked(idle)
	p.mu.Unlock()
	if changed {
		p.onChange()
	}
}

func (p *Pool) recordMeasurement(addr string, m Measurement, err error) {
	p.mu.Lock()
	e := p.entryLocked(addr)
	if e == nil {
		p.mu.Unlock()
		return
	}
	e.measured = p.now()
	e.measureErr = ""
	if err != nil {
		e.measureErr = err.Error()
	} else {
		if m.Captcha && !e.captcha {
			log.Printf("relay: %s gets Google's CAPTCHA, not using it", addr)
		}
		e.captcha = m.Captcha
		if m.Country != "" {
			if m.Country != e.country && !p.countryOK(m.Country) {
				log.Printf("relay: YouTube places %s in %s, not using it", addr, m.Country)
			}
			e.country = m.Country
		}
		if m.Speed > 0 {
			if e.speed == 0 {
				e.speed = m.Speed
			} else {
				e.speed = speedWeight*m.Speed + (1-speedWeight)*e.speed
			}
		}
	}
	changed := p.reselectLocked()
	p.mu.Unlock()
	if changed {
		p.onChange()
	}
}

// rebalanceLocked moves to the fastest usable relay when it beat the active
// one by switchFactor in switchStreak consecutive rounds and nobody is
// watching. It reports a change.
func (p *Pool) rebalanceLocked(idle bool) bool {
	cur := p.entryLocked(p.active)
	best := p.bestLocked()
	if cur == nil || best == nil || best == cur || cur.speed == 0 || best.speed < cur.speed*switchFactor {
		for _, e := range p.relays {
			e.streak = 0
		}
		return false
	}
	for _, e := range p.relays {
		if e != best {
			e.streak = 0
		}
	}
	best.streak++
	if best.streak < switchStreak || !idle {
		return false
	}
	log.Printf("relay: %s is faster (%.1f vs %.1f MB/s), nobody watching: switching from %s", best.addr, best.speed/1e6, cur.speed/1e6, cur.addr)
	p.active = best.addr
	best.streak = 0
	p.switches++
	return true
}
