package serverlist

import "testing"

func TestFastest(t *testing.T) {
	list := List{Servers: []Server{
		{Name: "AL#1", Country: "AL", Score: 2, Load: 10, Available: true},
		{Name: "AL#2", Country: "AL", Score: 1, Load: 50, Available: true},
		{Name: "AL#3", Country: "AL", Score: 0.1, Load: 1, Available: false},
		{Name: "AL#4", Country: "AL", Score: 1, Load: 20, Available: true},
		{Name: "CH#1", Country: "CH", Score: 0.01, Available: true},
	}}
	if s, ok := Fastest(list, "al"); !ok || s.Name != "AL#4" {
		t.Fatalf("got %+v %v (lowest score, tie -> lowest load)", s, ok)
	}
	virt := List{Servers: []Server{
		{Name: "AL#25", Country: "AL", Score: 0.1, Load: 5, SmartRouting: true, Available: true},
		{Name: "AL#49", Country: "AL", Score: 3, Load: 60, Available: true},
	}}
	if s, ok := Fastest(virt, "AL"); !ok || s.Name != "AL#49" {
		t.Fatalf("got %+v: in-country server must beat a virtual location", s)
	}
	virt.Servers[1].Available = false
	if s, ok := Fastest(virt, "AL"); ok {
		t.Fatalf("got %+v: a virtual location must never be picked", s)
	}
	if _, ok := Fastest(list, "XX"); ok {
		t.Fatal("unknown country must not match")
	}
}
