package main

import (
	"fmt"
	"log"
	"time"

	"ytgate/internal/router"
)

// VPN in reserve: unless "keep the VPN connected" is on, the tunnel goes down
// while an SNI relay carries YouTube and comes back by itself when no relay is
// usable. The user's choice (connected to a server) is never changed.
const (
	keepVPNFile  = "keepvpn.json"
	standbyAfter = time.Minute // a relay must be usable this long before the VPN rests
)

type keepVPNDoc struct{ Enabled bool }

// loadKeepVPN reads the setting; it is off unless saved on.
func (a *app) loadKeepVPN() {
	var doc keepVPNDoc
	if err := a.st.Load(keepVPNFile, &doc); err != nil {
		log.Printf("load keep-vpn setting (keeping it off): %v", err)
	}
	a.keepVPN = doc.Enabled
}

// SetKeepVPN saves and applies the setting; the next tick acts on it.
func (a *app) SetKeepVPN(enabled bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.st.Save(keepVPNFile, keepVPNDoc{Enabled: enabled}); err != nil {
		return fmt.Errorf("save keep-vpn setting: %w", err)
	}
	a.keepVPN = enabled
	log.Printf("keep vpn connected: %v", enabled)
	return nil
}

// standbyAction decides what the reserve logic does now.
type standbyAction int

const (
	standbyNone standbyAction = iota
	standbyRest               // tunnel down, VPN in reserve
	standbyWake               // reconnect to the last server
)

// decideStandby: relayOKFor is how long a relay has been usable without
// interruption (0 = none usable now).
func decideStandby(state router.State, keep bool, relayOKFor time.Duration) standbyAction {
	switch {
	case state == router.StateStandby && (keep || relayOKFor == 0):
		return standbyWake
	case !keep && relayOKFor >= standbyAfter &&
		(state == router.StateConnected || state == router.StateConnecting || state == router.StateFallback):
		return standbyRest
	}
	return standbyNone
}

// standbyTick runs from the tick loop (the only caller, so relayOKSince
// needs no lock).
func (a *app) standbyTick(now time.Time) {
	if a.relays.Active() == "" {
		a.relayOKSince = time.Time{}
	} else if a.relayOKSince.IsZero() {
		a.relayOKSince = now
	}
	var okFor time.Duration
	if !a.relayOKSince.IsZero() {
		okFor = now.Sub(a.relayOKSince)
		if okFor == 0 {
			okFor = time.Nanosecond
		}
	}
	a.mu.Lock()
	keepVPN, above := a.keepVPN, a.vpnAboveRelayLocked()
	a.mu.Unlock()
	keep := keepVPN || above
	st := a.rt.Status()
	switch decideStandby(st.State, keep, okFor) {
	case standbyRest:
		log.Printf("vpn: relay %s working, VPN %s in reserve", a.relays.Active(), st.Peer.Name)
		a.rt.Standby()
		a.kickGeo()
	case standbyWake:
		why := "no relay usable"
		switch {
		case keepVPN:
			why = "keep-vpn on"
		case above:
			why = "provider ranked above the relay"
		}
		log.Printf("vpn: %s, reconnecting to %s", why, st.Peer.Name)
		if err := a.Connect(""); err != nil {
			log.Printf("vpn: reconnect: %v", err)
		}
	}
}
