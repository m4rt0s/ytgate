package stats

import (
	"reflect"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock(t *testing.T, s string) *fakeClock {
	t.Helper()
	tm, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeClock{t: tm}
}

func TestRate(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	c.advance(500 * time.Millisecond)
	s.Add("10.0.0.1", PathTunnel, "AL#49", 1000, 10)
	c.advance(time.Second) // t = 1.5 s
	snap := s.Snapshot()
	if snap.RateRx[PathTunnel] != 1000 || snap.RateTx[PathTunnel] != 10 {
		t.Fatalf("rate = %v/%v", snap.RateRx, snap.RateTx)
	}
	if snap.RateRx[PathDirect] != 0 {
		t.Fatalf("direct rate = %v", snap.RateRx[PathDirect])
	}
	c.advance(time.Second) // t = 2.5 s: second 1 had nothing
	if got := s.Snapshot().RateRx[PathTunnel]; got != 0 {
		t.Fatalf("stale rate = %v", got)
	}
}

func TestRateIgnoresCurrentSecond(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	s.Add("a", PathDirect, "", 500, 5)
	if got := s.Snapshot().RateRx[PathDirect]; got != 0 {
		t.Fatalf("incomplete second counted: %v", got)
	}
}

func TestDayRollover(t *testing.T) {
	c := newClock(t, "2026-11-27 23:59:00")
	s := New(c.now)
	s.Add("a", PathTunnel, "AL#49", 100, 1)
	c.set(c.now().Add(2 * time.Minute)) // 28th
	s.Add("a", PathTunnel, "AL#49", 200, 2)
	d := s.Days()
	if len(d) != 2 || d[0].Date != "2026-11-27" || d[1].Date != "2026-11-28" {
		t.Fatalf("days = %+v", d)
	}
	if d[0].Rx != 100 || d[0].Tx != 1 || d[1].Rx != 200 || d[1].Tx != 2 {
		t.Fatalf("totals = %+v", d)
	}
	if got := s.Snapshot().Today; got.Date != "2026-11-28" || got.Rx != 200 {
		t.Fatalf("today = %+v", got)
	}
}

func TestTodayEmpty(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	if got := s.Snapshot().Today; got.Rx != 0 || got.Tx != 0 {
		t.Fatalf("today = %+v", got)
	}
}

func TestByServer(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	s.Add("a", PathTunnel, "AL#49", 100, 1)
	s.Add("a", PathTunnel, "AL#49", 50, 2)
	s.Add("b", PathDirect, "", 7, 3)
	d := s.Days()[0]
	if d.Rx != 157 || d.Tx != 6 {
		t.Fatalf("day = %+v", d)
	}
	if d.ByServer["AL#49"] != (Totals{150, 3}) || d.ByServer["direct"] != (Totals{7, 3}) {
		t.Fatalf("by server = %+v", d.ByServer)
	}
}

func TestDaysReturnsCopy(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	s.Add("a", PathTunnel, "X", 1, 1)
	s.Days()[0].ByServer["X"] = Totals{999, 999}
	if s.Days()[0].ByServer["X"] != (Totals{1, 1}) {
		t.Fatal("Days leaked internal map")
	}
}

func TestDaysCap(t *testing.T) {
	c := newClock(t, "2026-01-01 12:00:00")
	s := New(c.now)
	for i := 0; i < 100; i++ {
		s.Add("a", PathDirect, "", 1, 1)
		c.advance(24 * time.Hour)
	}
	d := s.Days()
	if len(d) != 90 {
		t.Fatalf("len = %d", len(d))
	}
	if d[0].Date != "2026-01-11" || d[89].Date != "2026-04-10" {
		t.Fatalf("range %s..%s", d[0].Date, d[89].Date)
	}
}

func TestClientsExpire(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	s.Add("10.0.0.1", PathTunnel, "AL#49", 1, 1)
	c.advance(5 * time.Minute)
	s.Add("10.0.0.2", PathTunnel, "AL#49", 1, 1)
	c.advance(6 * time.Minute) // .1 idle 11 min, .2 idle 6 min
	cl := s.Snapshot().Clients
	if len(cl) != 1 || cl[0].IP != "10.0.0.2" {
		t.Fatalf("clients = %+v", cl)
	}
}

func TestClientWithOpenConnNotExpired(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	done := s.ConnOpened("10.0.0.1")
	c.advance(30 * time.Minute)
	snap := s.Snapshot()
	if len(snap.Clients) != 1 || snap.Clients[0].Conns != 1 || snap.ActiveConns != 1 {
		t.Fatalf("snap = %+v", snap)
	}
	done()
	done() // idempotent
	snap = s.Snapshot()
	if snap.ActiveConns != 0 || snap.Clients[0].Conns != 0 {
		t.Fatalf("after done: %+v", snap)
	}
	c.advance(11 * time.Minute)
	if n := len(s.Snapshot().Clients); n != 0 {
		t.Fatalf("clients = %d", n)
	}
}

func TestClientTotalsAndOrder(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	s.Add("b", PathTunnel, "X", 10, 1)
	s.Add("a", PathDirect, "", 20, 2)
	s.Add("a", PathTunnel, "X", 5, 1)
	cl := s.Snapshot().Clients
	if len(cl) != 2 || cl[0].IP != "a" || cl[0].Rx != 25 || cl[0].Tx != 3 || cl[1].IP != "b" {
		t.Fatalf("clients = %+v", cl)
	}
}

func TestExportImport(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	s.Add("a", PathTunnel, "AL#49", 100, 1)
	c.advance(24 * time.Hour)
	s.Add("a", PathDirect, "", 7, 3)
	exp := s.Export()

	s2 := New(c.now)
	s2.Import(exp)
	if !reflect.DeepEqual(s.Days(), s2.Days()) {
		t.Fatalf("%+v != %+v", s.Days(), s2.Days())
	}
	// continues accumulating on the restored day
	s2.Add("a", PathDirect, "", 1, 1)
	if d := s2.Days(); len(d) != 2 || d[1].Rx != 8 || d[1].ByServer["direct"] != (Totals{8, 4}) {
		t.Fatalf("days = %+v", d)
	}
	// export is a copy
	exp[0].ByServer["AL#49"] = Totals{}
	if s.Days()[0].ByServer["AL#49"].Rx != 100 {
		t.Fatal("Export leaked internal map")
	}
}

func TestImportNilByServerAndCap(t *testing.T) {
	c := newClock(t, "2026-11-27 12:00:00")
	s := New(c.now)
	in := []Day{{Date: "2026-11-27", Rx: 5}}
	s.Import(in)
	s.Add("a", PathTunnel, "X", 1, 1) // must not panic on nil map
	if d := s.Days(); d[0].Rx != 6 || d[0].ByServer["X"].Rx != 1 {
		t.Fatalf("days = %+v", d)
	}
	var many []Day
	for i := 0; i < 120; i++ {
		many = append(many, Day{Date: time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC).Format("2006-01-02")})
	}
	s.Import(many)
	if n := len(s.Days()); n != 90 {
		t.Fatalf("len = %d", n)
	}
}

func TestConcurrent(t *testing.T) {
	s := New(time.Now)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				done := s.ConnOpened("c")
				s.Add("c", PathTunnel, "X", 10, 1)
				done()
			}
		}()
	}
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				s.Snapshot()
				s.Export()
			}
		}
	}()
	wg.Wait()
	close(stop)
	if d := s.Days(); d[0].Rx != 8*500*10 {
		t.Fatalf("rx = %d", d[0].Rx)
	}
}

func TestQuiet(t *testing.T) {
	const window, limit = 120 * time.Second, 20_000
	start := func(t *testing.T) (*fakeClock, *Stats) {
		c := newClock(t, "2026-11-27 12:00:00")
		s := New(c.now)
		c.advance(10 * time.Minute) // history covers the window
		return c, s
	}

	t.Run("no traffic", func(t *testing.T) {
		_, s := start(t)
		if !s.Quiet(window, limit) {
			t.Fatal("want quiet")
		}
	})
	t.Run("heavy traffic before the window", func(t *testing.T) {
		c, s := start(t)
		s.Add("a", PathTunnel, "X", 5_000_000, 50_000)
		c.advance(125 * time.Second)
		if !s.Quiet(window, limit) {
			t.Fatal("traffic 125 s ago must not count")
		}
	})
	t.Run("one busy second inside the window", func(t *testing.T) {
		c, s := start(t)
		s.Add("a", PathTunnel, "X", 25_000, 0)
		c.advance(60 * time.Second)
		if s.Quiet(window, limit) {
			t.Fatal("25 KB in one second 60 s ago must count")
		}
	})
	t.Run("paths and directions add up", func(t *testing.T) {
		c, s := start(t)
		s.Add("a", PathTunnel, "X", 8_000, 2_000)
		s.Add("b", PathDirect, "", 9_000, 1_000)
		c.advance(30 * time.Second)
		if s.Quiet(window, limit) {
			t.Fatal("10 KB tunnel + 10 KB direct in one second must count")
		}
	})
	t.Run("trickle below the limit", func(t *testing.T) {
		c, s := start(t)
		for i := 0; i < 120; i++ {
			s.Add("a", PathTunnel, "X", 15_000, 1_000)
			c.advance(time.Second)
		}
		if !s.Quiet(window, limit) {
			t.Fatal("16 KB/s is below 20 KB/s")
		}
	})
	t.Run("current second counts", func(t *testing.T) {
		_, s := start(t)
		s.Add("a", PathDirect, "", 30_000, 0)
		if s.Quiet(window, limit) {
			t.Fatal("traffic in the current second must count")
		}
	})
	t.Run("open connection", func(t *testing.T) {
		_, s := start(t)
		done := s.ConnOpened("a")
		if s.Quiet(window, limit) {
			t.Fatal("open connection must not be quiet")
		}
		done()
		if !s.Quiet(window, limit) {
			t.Fatal("want quiet after close")
		}
	})
	t.Run("history shorter than the window", func(t *testing.T) {
		c := newClock(t, "2026-11-27 12:00:00")
		s := New(c.now)
		c.advance(60 * time.Second)
		if s.Quiet(window, limit) {
			t.Fatal("60 s after start the last 120 s are unknown")
		}
	})
	t.Run("window longer than retention", func(t *testing.T) {
		_, s := start(t)
		if s.Quiet(keepBuckets*time.Second+time.Second, limit) {
			t.Fatal("window beyond the kept history must fail safe")
		}
	})
}

func TestTotalSinceStart(t *testing.T) {
	c := newClock(t, "2026-11-27 23:59:59")
	s := New(c.now)
	s.Add("a", PathTunnel, "X", 100, 10)
	c.advance(time.Hour) // past midnight and the rate window: totals keep counting
	s.Add("b", PathTunnel, "Y", 5, 1)
	s.Add("a", PathDirect, "", 7, 3)
	tot := s.Snapshot().Total
	if tot[PathTunnel] != (Totals{105, 11}) || tot[PathDirect] != (Totals{7, 3}) {
		t.Fatalf("total = %+v", tot)
	}
	if New(c.now).Snapshot().Total[PathTunnel] != (Totals{}) {
		t.Fatal("fresh stats must report zero totals")
	}
}
