package main

import (
	"fmt"
	"log"
	"time"

	"ytgate/internal/proton"
	"ytgate/internal/router"
)

// Automatic switch to a less loaded server while nobody uses YouTube.
const (
	autoSwitchFile      = "autoswitch.json"
	autoSwitchOverload  = 80                // current server Load (%) from which to look for another
	autoSwitchMargin    = 20                // the new one must be at least this many points lower
	autoSwitchIdle      = 120 * time.Second // no connections and little traffic for this long
	autoSwitchIdleBytes = 20_000            // bytes/s (rx+tx, all paths) that still count as idle
	autoSwitchCooldown  = 30 * time.Minute  // after an automatic switch, wait this long
	autoSwitchCheck     = time.Minute       // how often the main loop evaluates
)

type autoSwitchDoc struct{ Enabled bool }

// autoSwitchRecord is the last automatic switch, kept in memory only.
type autoSwitchRecord struct {
	From, To         string
	FromLoad, ToLoad int
	At               time.Time
}

// decideAutoSwitch returns the server to move to, or false to stay. cur is the
// current server as found in list (latest loads); last is the time of the
// previous automatic switch (zero = never). The caller checks that the router
// is connected and the setting is on.
func decideAutoSwitch(cur proton.Server, list proton.ServerList, idle bool, last, now time.Time) (proton.Server, bool) {
	if list.Source == "fallback" || cur.Load < autoSwitchOverload || !idle {
		return proton.Server{}, false
	}
	if !last.IsZero() && now.Sub(last) < autoSwitchCooldown {
		return proton.Server{}, false
	}
	cand, ok := proton.Fastest(list, cur.Country)
	switch {
	case !ok, cand.Name == cur.Name, cand.Load < 0,
		cand.SmartRouting && !cur.SmartRouting,
		cand.Load > cur.Load-autoSwitchMargin,
		cand.Load >= autoSwitchOverload:
		return proton.Server{}, false
	}
	return cand, true
}

// loadAutoSwitch reads the setting; it is on unless saved off.
func (a *app) loadAutoSwitch() {
	doc := autoSwitchDoc{Enabled: true}
	if err := a.st.Load(autoSwitchFile, &doc); err != nil {
		log.Printf("load auto switch setting (keeping it on): %v", err)
		doc.Enabled = true
	}
	a.autoSwitch = doc.Enabled
}

// SetAutoSwitch saves and applies the setting.
func (a *app) SetAutoSwitch(enabled bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.st.Save(autoSwitchFile, autoSwitchDoc{Enabled: enabled}); err != nil {
		return fmt.Errorf("save auto switch setting: %w", err)
	}
	a.autoSwitch = enabled
	log.Printf("auto switch: %s", map[bool]string{true: "on", false: "off"}[enabled])
	return nil
}

// autoSwitchTick runs one evaluation; the tick loop calls it every
// autoSwitchCheck. It switches the same way a user pick does (Connect, which
// also updates desired.json), and only if the server has not changed meanwhile.
func (a *app) autoSwitchTick(now time.Time) {
	st := a.rt.Status()
	if st.State != router.StateConnected {
		return
	}
	idle := a.stats.Quiet(autoSwitchIdle, autoSwitchIdleBytes)

	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.autoSwitch {
		return
	}
	cur, found := a.findLocked(st.Peer.Name)
	if !found {
		return
	}
	target, ok := decideAutoSwitch(cur, *a.listLocked(), idle, a.autoSwitchAt, now)
	if !ok {
		return
	}
	// A user action may have happened since the Status above.
	if s := a.rt.Status(); s.State != router.StateConnected || s.Peer.Name != cur.Name {
		return
	}
	a.autoSwitchAt = now // also after a failure: no retry every minute
	log.Printf("auto switch: %s (load %d%%) -> %s (load %d%%), nobody watching", cur.Name, cur.Load, target.Name, target.Load)
	if err := a.connectLocked(target.Name); err != nil {
		log.Printf("auto switch to %s: %v", target.Name, err)
		return
	}
	a.lastAutoSwitch = &autoSwitchRecord{From: cur.Name, To: target.Name, FromLoad: cur.Load, ToLoad: target.Load, At: now}
	a.autoSwitches++
}
