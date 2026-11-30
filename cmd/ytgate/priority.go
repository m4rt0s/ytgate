package main

import (
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"

	"ytgate/internal/router"
	"ytgate/internal/web"
)

// Exit priority: the order in which the SNI relay and the VPN providers are
// tried; going out directly from home is always the last resort. Whatever is
// ranked above the relay is used before it. Among the providers, the first
// one with credentials is preferred; when its tunnel stays down the next one
// takes over, and the preferred one comes back when the VPN rests or, while a
// backup carries traffic, every 30 minutes when nobody is watching.
const (
	priorityFile  = "priority.json"
	stepRelay     = "relay"
	failoverAfter = 2 * time.Minute  // tunnel down this long → next provider
	providerRetry = 30 * time.Minute // back to the preferred one, and how long a failed one is skipped
)

const msgBadPriority = "El orden debe incluir el relay, NordVPN y Proton una vez cada uno."

var allSteps = []string{stepRelay, providerNord, providerProton}

type priorityDoc struct{ Order []string }

// providerSwitchRecord is the last automatic provider change, for the UI.
type providerSwitchRecord struct {
	From, To, Reason string
	At               time.Time
}

// validPriority reports whether order has each step exactly once.
func validPriority(order []string) bool {
	if len(order) != len(allSteps) {
		return false
	}
	for _, s := range allSteps {
		if !slices.Contains(order, s) {
			return false
		}
	}
	return true
}

// defaultPriority is relay first, then the provider in use, then the other.
func defaultPriority(provider string) []string {
	if provider == providerNord {
		return []string{stepRelay, providerNord, providerProton}
	}
	return []string{stepRelay, providerProton, providerNord}
}

func (a *app) loadPriority() {
	var doc priorityDoc
	if err := a.st.Load(priorityFile, &doc); err != nil {
		log.Printf("load priority (using default): %v", err)
	}
	if !validPriority(doc.Order) {
		doc.Order = defaultPriority(a.provider)
	}
	a.priority = doc.Order
	a.syncVPNFirstLocked()
}

// SetPriority saves the new order. The next ticks apply it: a resting VPN
// moves to the new preferred provider at once, a busy one when idle.
func (a *app) SetPriority(order []string) error {
	if !validPriority(order) {
		return web.UserError(http.StatusBadRequest, msgBadPriority)
	}
	order = slices.Clone(order)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.st.Save(priorityFile, priorityDoc{Order: order}); err != nil {
		return fmt.Errorf("save priority: %w", err)
	}
	a.priority = order
	a.syncVPNFirstLocked()
	a.providerSwitchAt = time.Time{}
	a.providerFailedAt = nil
	log.Printf("priority: %v", order)
	return nil
}

// hasCredsLocked reports whether provider p could connect now.
func (a *app) hasCredsLocked(p string) bool {
	if p == providerNord {
		return a.nordKey != ""
	}
	return (a.protonKey != "" && a.pc.LoggedIn()) || a.manualKey != ""
}

// vpnOrderLocked is the providers with credentials, in priority order.
func (a *app) vpnOrderLocked() []string {
	var out []string
	for _, s := range a.priority {
		if s != stepRelay && a.hasCredsLocked(s) {
			out = append(out, s)
		}
	}
	return out
}

// vpnAboveRelayLocked reports whether the provider in use ranks above the relay.
func (a *app) vpnAboveRelayLocked() bool {
	return slices.Index(a.priority, a.provider) < slices.Index(a.priority, stepRelay)
}

// keepTunnelLocked: the tunnel stays up even while a relay works.
func (a *app) keepTunnelLocked() bool {
	return a.keepVPN || a.vpnAboveRelayLocked()
}

// PreferVPN tells egress to send YouTube through a connected tunnel rather
// than the relay. Lock-free: the router calls it (via onSwitch) while a.mu
// is held by connectLocked.
func (a *app) PreferVPN() bool { return a.vpnFirst.Load() }

// syncVPNFirstLocked refreshes vpnFirst after priority or provider change.
func (a *app) syncVPNFirstLocked() { a.vpnFirst.Store(a.vpnAboveRelayLocked()) }

type providerInput struct {
	state          router.State
	since, now     time.Time
	current        string
	order          []string // providers with credentials, by priority
	restorePending bool
	idle           bool
	lastSwitch     time.Time            // last provider change (any)
	failedAt       map[string]time.Time // when each provider's tunnel was given up
}

// decideProvider returns the provider to move to and why, or "" to stay.
func decideProvider(in providerInput) (to, reason string) {
	if len(in.order) == 0 {
		return "", ""
	}
	preferred := in.order[0]
	switch {
	case in.state == router.StateDisconnected && !in.restorePending:
		return "", "" // VPN off by the user
	case !slices.Contains(in.order, in.current):
		return preferred, "sin credenciales"
	case in.current == preferred:
	case in.state == router.StateStandby:
		return preferred, "en reserva"
	case in.state == router.StateConnected && in.idle && in.now.Sub(in.lastSwitch) >= providerRetry:
		return preferred, "vuelta al preferido"
	}
	if in.state == router.StateFallback && in.now.Sub(in.since) >= failoverAfter {
		for _, p := range in.order {
			if t := in.failedAt[p]; p != in.current && (t.IsZero() || in.now.Sub(t) >= providerRetry) {
				return p, "túnel caído"
			}
		}
	}
	return "", ""
}

// providerTick runs from the tick loop.
func (a *app) providerTick(now time.Time) {
	st := a.rt.Status()
	idle := a.stats.Quiet(autoSwitchIdle, autoSwitchIdleBytes)
	a.mu.Lock()
	in := providerInput{
		state: st.State, since: st.Since, now: now,
		current: a.provider, order: a.vpnOrderLocked(),
		restorePending: a.restorePending, idle: idle,
		lastSwitch: a.providerSwitchAt, failedAt: a.providerFailedAt,
	}
	to, reason := decideProvider(in)
	if to == "" || to == a.provider {
		a.mu.Unlock()
		return
	}
	from := a.provider
	if reason == "túnel caído" {
		if a.providerFailedAt == nil {
			a.providerFailedAt = map[string]time.Time{}
		}
		a.providerFailedAt[from] = now
	}
	a.providerSwitchAt = now
	a.mu.Unlock()

	log.Printf("priority: %s -> %s (%s)", from, to, reason)
	if err := a.switchProvider(to, ""); err != nil {
		log.Printf("priority: switch to %s: %v", to, err)
		return
	}
	a.mu.Lock()
	a.lastProviderSwitch = &providerSwitchRecord{From: from, To: to, Reason: reason, At: now}
	a.providerSwitches++
	a.mu.Unlock()
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}
