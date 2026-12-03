package main

import (
	"fmt"
	"log"
	"net/http"
	"slices"

	"ytgate/internal/web"
)

// Exit priority: whether the SNI relay or the VPN (NordVPN) is tried first;
// going out directly from home is always the last resort. With the VPN above
// the relay, a connected tunnel carries YouTube and never rests.
const (
	priorityFile = "priority.json"
	stepRelay    = "relay"
	stepVPN      = "nordvpn"
)

const msgBadPriority = "El orden debe incluir el relay y NordVPN una vez cada uno."

var allSteps = []string{stepRelay, stepVPN}

type priorityDoc struct{ Order []string }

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

// loadPriority reads the saved order. Steps that no longer exist (Proton)
// are dropped; anything still invalid falls back to the relay first.
func (a *app) loadPriority() {
	var doc priorityDoc
	if err := a.st.Load(priorityFile, &doc); err != nil {
		log.Printf("load priority (using default): %v", err)
	}
	order := slices.DeleteFunc(slices.Clone(doc.Order), func(s string) bool { return !slices.Contains(allSteps, s) })
	if !validPriority(order) {
		order = slices.Clone(allSteps)
	}
	a.priority = order
	a.syncVPNFirstLocked()
}

// SetPriority saves the new order; the next ticks apply it.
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
	log.Printf("priority: %v", order)
	return nil
}

// vpnAboveRelayLocked reports whether the VPN ranks above the relay.
func (a *app) vpnAboveRelayLocked() bool {
	return slices.Index(a.priority, stepVPN) < slices.Index(a.priority, stepRelay)
}

// keepTunnelLocked: the tunnel stays up even while a relay works.
func (a *app) keepTunnelLocked() bool {
	return a.keepVPN || a.vpnAboveRelayLocked()
}

// PreferVPN tells egress to send YouTube through a connected tunnel rather
// than the relay. Lock-free: the router calls it (via onSwitch) while a.mu
// is held by connectLocked.
func (a *app) PreferVPN() bool { return a.vpnFirst.Load() }

// syncVPNFirstLocked refreshes vpnFirst after a priority change.
func (a *app) syncVPNFirstLocked() { a.vpnFirst.Store(a.vpnAboveRelayLocked()) }
