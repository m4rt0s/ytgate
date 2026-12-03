package main

import (
	"context"
	"log"
	"time"

	"ytgate/internal/geo"
	"ytgate/internal/router"
)

const (
	tickInterval    = 5 * time.Second
	statsInterval   = 60 * time.Second
	serversInterval = 3 * time.Hour
	loadsInterval   = 15 * time.Minute
	geoInterval     = 15 * time.Minute
	geoDelay        = 3 * time.Second
	fetchTimeout    = 60 * time.Second
	statsFile       = "stats.json"
)

// tickLoop is the only caller of Router.Tick. It also schedules an exit check
// when the state or the peer changes (connecting → connected happens here, so
// the exit hidden by State after a server change is measured again), and
// evaluates the automatic server switch, so that never overlaps a Tick.
func (a *app) tickLoop(ctx context.Context) {
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	var last router.Status
	lastEval := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if now := time.Now(); now.Sub(lastEval) >= autoSwitchCheck {
			lastEval = now
			a.autoSwitchTick(now)
		}
		a.rt.Tick(ctx)
		a.standbyTick(time.Now())
		s := a.rt.Status()
		if s.State != last.State || s.Peer.Name != last.Peer.Name {
			a.kickGeo()
		}
		last = s
	}
}

// statsLoop is the only writer of stats.json: every minute and once more
// when ctx ends. done is closed after the final save.
func (a *app) statsLoop(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	t := time.NewTicker(statsInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			a.saveStats()
		case <-ctx.Done():
			a.saveStats()
			return
		}
	}
}

func (a *app) saveStats() {
	if err := a.st.Save(statsFile, a.stats.Export()); err != nil {
		log.Printf("save stats: %v", err)
	}
}

// serversLoop owns the server list: bootstrap (list, restore of the desired
// server), full refresh every 3 h or after a NordVPN login, loads every
// 15 min. One goroutine, so a loads result never overwrites a newer list.
func (a *app) serversLoop(ctx context.Context) {
	c, cancel := context.WithTimeout(ctx, fetchTimeout)
	a.fetchServers(c)
	cancel()
	a.restore()

	full := time.NewTicker(serversInterval)
	defer full.Stop()
	loads := time.NewTicker(loadsInterval)
	defer loads.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.serversKick:
			c, cancel := context.WithTimeout(ctx, fetchTimeout)
			a.fetchServers(c)
			cancel()
			a.restore()
		case <-full.C:
			c, cancel := context.WithTimeout(ctx, fetchTimeout)
			a.fetchServers(c)
			cancel()
			a.restore()
		case <-loads.C:
			c, cancel := context.WithTimeout(ctx, fetchTimeout)
			a.fetchLoads(c)
			cancel()
		}
	}
}

// geoLoop checks the exit every 15 min and geoDelay after each kick (kicks
// within the delay are coalesced). The first check runs geoDelay after start.
func (a *app) geoLoop(ctx context.Context) {
	soon := time.NewTimer(geoDelay)
	defer soon.Stop()
	t := time.NewTicker(geoInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.geoKick:
			soon.Reset(geoDelay)
			continue
		case <-soon.C:
		case <-t.C:
		}
		rt := a.rt.Route()
		a.setExit(geo.Check(ctx, rt.Dial), rt)
	}
}
