package main

import (
	"testing"
	"time"

	"ytgate/internal/router"
)

func TestDecideStandby(t *testing.T) {
	cases := []struct {
		state router.State
		keep  bool
		okFor time.Duration
		want  standbyAction
	}{
		{router.StateConnected, false, 2 * time.Minute, standbyRest},
		{router.StateFallback, false, 2 * time.Minute, standbyRest},
		{router.StateConnected, false, 30 * time.Second, standbyNone}, // relay not stable yet
		{router.StateConnected, true, 2 * time.Minute, standbyNone},   // keep-vpn on
		{router.StateConnected, false, 0, standbyNone},
		{router.StateDisconnected, false, 2 * time.Minute, standbyNone}, // user turned the VPN off
		{router.StateStandby, false, 0, standbyWake},                    // relays gone
		{router.StateStandby, true, 2 * time.Minute, standbyWake},       // keep-vpn switched on
		{router.StateStandby, false, time.Second, standbyNone},
	}
	for _, c := range cases {
		if got := decideStandby(c.state, c.keep, c.okFor); got != c.want {
			t.Errorf("decideStandby(%s, keep=%v, %v) = %v, want %v", c.state, c.keep, c.okFor, got, c.want)
		}
	}
}
