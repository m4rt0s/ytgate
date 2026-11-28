// Package stats keeps traffic statistics: live rate, per-client activity and
// per-day totals (by VPN server). Safe for concurrent use.
package stats

import (
	"sort"
	"sync"
	"time"
)

// Path is the route a connection took out of the container.
type Path string

const (
	PathTunnel Path = "tunnel"
	PathDirect Path = "direct"
	PathRelay  Path = "relay"
)

const (
	maxDays      = 90
	clientIdle   = 10 * time.Minute
	keepBuckets  = 130 // seconds of rate history kept (Quiet looks back 120 s)
	directServer = "direct"
	dateLayout   = "2006-01-02"
)

// Totals is a byte counter pair.
type Totals struct{ Rx, Tx int64 }

// Day holds the totals for one local calendar day.
type Day struct {
	Date     string // YYYY-MM-DD
	Rx, Tx   int64
	ByServer map[string]Totals // "direct" for PathDirect
}

// Client is a LAN client seen recently.
type Client struct {
	IP       string
	Rx, Tx   int64
	Conns    int
	LastSeen time.Time
}

// Snapshot is a point-in-time view for the web UI.
type Snapshot struct {
	RateRx, RateTx map[Path]float64 // bytes/s over the last complete second
	Total          map[Path]Totals  // bytes since start (not persisted)
	ActiveConns    int
	Clients        []Client
	Today          Day
}

type bucket struct{ rx, tx int64 }

type Stats struct {
	now     func() time.Time
	started time.Time

	mu       sync.Mutex
	buckets  map[Path]map[int64]bucket // path -> unix second -> bytes
	prunedAt int64                     // unix second of the last bucket prune
	total    map[Path]Totals           // bytes since start
	clients  map[string]*Client
	active   int
	days     map[string]*Day
}

func New(now func() time.Time) *Stats {
	return &Stats{
		now:     now,
		started: now(),
		buckets: map[Path]map[int64]bucket{},
		total:   map[Path]Totals{},
		clients: map[string]*Client{},
		days:    map[string]*Day{},
	}
}

func (s *Stats) client(ip string, t time.Time) *Client {
	c := s.clients[ip]
	if c == nil {
		c = &Client{IP: ip}
		s.clients[ip] = c
	}
	c.LastSeen = t
	return c
}

// ConnOpened registers a new connection from client; call the returned func
// once when it closes (extra calls are ignored).
func (s *Stats) ConnOpened(client string) func() {
	s.mu.Lock()
	s.client(client, s.now()).Conns++
	s.active++
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if c := s.clients[client]; c != nil {
				c.Conns--
				c.LastSeen = s.now()
			}
			s.active--
		})
	}
}

// Add records rx/tx bytes for client, via path and (for the tunnel) server.
func (s *Stats) Add(client string, path Path, server string, rx, tx int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.now()
	c := s.client(client, t)
	c.Rx += rx
	c.Tx += tx

	tot := s.total[path]
	tot.Rx += rx
	tot.Tx += tx
	s.total[path] = tot

	sec := t.Unix()
	pb := s.buckets[path]
	if pb == nil {
		pb = map[int64]bucket{}
		s.buckets[path] = pb
	}
	b := pb[sec]
	b.rx += rx
	b.tx += tx
	pb[sec] = b
	if sec != s.prunedAt { // once per second, not on every read
		s.prunedAt = sec
		for _, m := range s.buckets {
			for k := range m {
				if k < sec-keepBuckets {
					delete(m, k)
				}
			}
		}
	}

	if path == PathDirect {
		server = directServer
	}
	d := s.day(t.Format(dateLayout))
	d.Rx += rx
	d.Tx += tx
	tt := d.ByServer[server]
	tt.Rx += rx
	tt.Tx += tx
	d.ByServer[server] = tt
	s.capDays()
}

func (s *Stats) day(date string) *Day {
	d := s.days[date]
	if d == nil {
		d = &Day{Date: date, ByServer: map[string]Totals{}}
		s.days[date] = d
	}
	return d
}

// capDays drops the oldest days beyond maxDays. Caller holds s.mu.
func (s *Stats) capDays() {
	if len(s.days) <= maxDays {
		return
	}
	dates := s.sortedDates()
	for _, k := range dates[:len(dates)-maxDays] {
		delete(s.days, k)
	}
}

func (s *Stats) sortedDates() []string {
	dates := make([]string, 0, len(s.days))
	for k := range s.days {
		dates = append(dates, k)
	}
	sort.Strings(dates)
	return dates
}

func copyDay(d *Day) Day {
	out := *d
	out.ByServer = make(map[string]Totals, len(d.ByServer))
	for k, v := range d.ByServer {
		out.ByServer[k] = v
	}
	return out
}

// Snapshot returns the current view. The rate is the bytes of the last
// complete wall-clock second (floor(now)-1).
func (s *Stats) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.now()
	sec := t.Unix() - 1
	snap := Snapshot{
		RateRx:      map[Path]float64{PathTunnel: 0, PathDirect: 0, PathRelay: 0},
		RateTx:      map[Path]float64{PathTunnel: 0, PathDirect: 0, PathRelay: 0},
		Total:       map[Path]Totals{PathTunnel: s.total[PathTunnel], PathDirect: s.total[PathDirect], PathRelay: s.total[PathRelay]},
		ActiveConns: s.active,
		Clients:     []Client{},
	}
	for p, pb := range s.buckets {
		b := pb[sec]
		snap.RateRx[p] = float64(b.rx)
		snap.RateTx[p] = float64(b.tx)
	}
	for ip, c := range s.clients {
		if c.Conns <= 0 && t.Sub(c.LastSeen) > clientIdle {
			delete(s.clients, ip)
			continue
		}
		snap.Clients = append(snap.Clients, *c)
	}
	sort.Slice(snap.Clients, func(i, j int) bool { return snap.Clients[i].IP < snap.Clients[j].IP })
	date := t.Format(dateLayout)
	if d := s.days[date]; d != nil {
		snap.Today = copyDay(d)
	} else {
		snap.Today = Day{Date: date, ByServer: map[string]Totals{}}
	}
	return snap
}

// Quiet reports that nobody is using the proxy: no open connection and, in
// each second of the last window (the current one included), less than
// maxBytesPerSec of rx+tx over all paths. It is false while the history is
// shorter than window (just started, or window beyond what is kept).
func (s *Stats) Quiet(window time.Duration, maxBytesPerSec int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.now()
	n := int64(window / time.Second)
	if s.active > 0 || n > keepBuckets || t.Sub(s.started) < window {
		return false
	}
	now := t.Unix()
	for sec := now - n; sec <= now; sec++ {
		var sum int64
		for _, pb := range s.buckets {
			b := pb[sec]
			sum += b.rx + b.tx
		}
		if sum >= maxBytesPerSec {
			return false
		}
	}
	return true
}

// Days returns the per-day totals, oldest first (at most 90), as a deep copy.
func (s *Stats) Days() []Day {
	s.mu.Lock()
	defer s.mu.Unlock()
	dates := s.sortedDates()
	out := make([]Day, 0, len(dates))
	for _, k := range dates {
		out = append(out, copyDay(s.days[k]))
	}
	return out
}

// Export returns the data to persist.
func (s *Stats) Export() []Day { return s.Days() }

// Import replaces the per-day totals with days (as returned by Export).
func (s *Stats) Import(days []Day) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.days = map[string]*Day{}
	for _, d := range days {
		c := copyDay(&d)
		s.days[c.Date] = &c
	}
	s.capDays()
}
