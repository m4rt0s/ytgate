package main

import (
	"testing"
	"time"

	"ytgate/internal/proton"
)

func TestDecideAutoSwitch(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	srv := func(name string, load int, sr bool) proton.Server {
		return proton.Server{Name: name, Country: "AL", Load: load, Score: float64(load) / 100, SmartRouting: sr, Available: true}
	}
	list := func(s ...proton.Server) proton.ServerList { return proton.ServerList{Source: "proton", Servers: s} }
	cur := srv("AL#47", 85, false)

	tests := []struct {
		name string
		cur  proton.Server
		list proton.ServerList
		idle bool
		last time.Time
		want string // "" = stay
	}{
		{"not overloaded", srv("AL#47", 79, false), list(srv("AL#47", 79, false), srv("AL#52", 10, false)), true, time.Time{}, ""},
		{"overloaded but busy", cur, list(cur, srv("AL#52", 31, false)), false, time.Time{}, ""},
		{"overloaded and idle, good candidate", cur, list(cur, srv("AL#52", 31, false)), true, time.Time{}, "AL#52"},
		{"load exactly at threshold", srv("AL#47", 80, false), list(srv("AL#47", 80, false), srv("AL#52", 60, false)), true, time.Time{}, "AL#52"},
		{"candidate exactly margin lower", cur, list(cur, srv("AL#52", 65, false)), true, time.Time{}, "AL#52"},
		{"candidate not enough lower", cur, list(cur, srv("AL#52", 66, false)), true, time.Time{}, ""},
		{"candidate overloaded too", srv("AL#47", 100, false), list(srv("AL#47", 100, false), srv("AL#52", 80, false)), true, time.Time{}, ""},
		{"current is the fastest", cur, list(cur, srv("AL#52", 90, false)), true, time.Time{}, ""},
		{"smart routing candidate while current is not", cur, list(srv("AL#25", 5, true)), true, time.Time{}, ""},
		{"cooldown", cur, list(cur, srv("AL#52", 31, false)), true, now.Add(-29*time.Minute - 59*time.Second), ""},
		{"cooldown over", cur, list(cur, srv("AL#52", 31, false)), true, now.Add(-30 * time.Minute), "AL#52"},
		{"fallback list", proton.Server{Name: "AL#47", Country: "AL", Load: -1, Available: true},
			proton.ServerList{Source: "fallback", Servers: []proton.Server{{Name: "AL#47", Country: "AL", Load: -1, Available: true}, {Name: "AL#52", Country: "AL", Load: -1, Available: true}}},
			true, time.Time{}, ""},
		{"fallback source even with loads", cur, proton.ServerList{Source: "fallback", Servers: []proton.Server{cur, srv("AL#52", 31, false)}}, true, time.Time{}, ""},
		{"unknown current load", proton.Server{Name: "AL#47", Country: "AL", Load: -1}, list(srv("AL#52", 31, false)), true, time.Time{}, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := decideAutoSwitch(tc.cur, tc.list, tc.idle, tc.last, now)
			if tc.want == "" {
				if ok {
					t.Fatalf("switched to %s, want stay", got.Name)
				}
				return
			}
			if !ok || got.Name != tc.want {
				t.Fatalf("got %q %v, want %s", got.Name, ok, tc.want)
			}
		})
	}
}
