package adguard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestHomeDomains(t *testing.T) {
	got := HomeDomains([]string{"youtube.com", " .googlevideo.com", ""})
	want := []string{"youtube.com", "*.youtube.com", "googlevideo.com", "*.googlevideo.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("HomeDomains = %v", got)
	}
}

func TestPlanRewrites(t *testing.T) {
	off := false
	cur := []Rewrite{
		{Domain: "youtube.com", Answer: "192.168.0.5"},                    // already right
		{Domain: "*.youtube.com", Answer: "192.168.0.9"},                  // old IP: update
		{Domain: "*.googlevideo.com", Answer: "192.168.0.5"},              // right
		{Domain: "*.googlevideo.com", Answer: "192.168.0.9"},              // duplicate: delete
		{Domain: "googlevideo.com", Answer: "192.168.0.5", Enabled: &off}, // disabled: update
		{Domain: "nas.lan", Answer: "192.168.0.200"},                      // not ours
	}
	domains := []string{"youtube.com", "*.youtube.com", "googlevideo.com", "*.googlevideo.com", "ytimg.com"}
	add, upd, del := PlanRewrites(cur, domains, "192.168.0.5")
	if len(add) != 1 || add[0].Domain != "ytimg.com" || add[0].Answer != "192.168.0.5" {
		t.Fatalf("add = %+v", add)
	}
	if len(upd) != 2 || upd[0][0].Domain != "*.youtube.com" || upd[1][0].Domain != "googlevideo.com" || upd[1][1].Answer != "192.168.0.5" || !upd[1][1].on() {
		t.Fatalf("update = %+v", upd)
	}
	if len(del) != 1 || del[0].Answer != "192.168.0.9" || del[0].Domain != "*.googlevideo.com" {
		t.Fatalf("delete = %+v", del)
	}
	if a, u, d := PlanRewrites([]Rewrite{{Domain: "YouTube.com", Answer: "192.168.0.5"}}, []string{"youtube.com"}, "192.168.0.5"); len(a)+len(u)+len(d) != 0 {
		t.Fatalf("case-insensitive match: %v %v %v", a, u, d)
	}
}

// fakeHome is an AdGuard Home with user "admin" / "pw".
type fakeHome struct {
	mu       sync.Mutex
	rewrites []Rewrite
	on       bool
	noSwitch bool // older version without /rewrite/settings
	writes   int
	fail     bool
}

func (f *fakeHome) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "pw" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if f.fail {
		http.Error(w, "boom", http.StatusInternalServerError)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /control/rewrite/list":
		json.NewEncoder(w).Encode(f.rewrites)
	case "POST /control/rewrite/add":
		var x Rewrite
		json.NewDecoder(r.Body).Decode(&x)
		f.rewrites = append(f.rewrites, x)
		f.writes++
	case "POST /control/rewrite/delete":
		var x Rewrite
		json.NewDecoder(r.Body).Decode(&x)
		for i, y := range f.rewrites {
			if y.Domain == x.Domain && y.Answer == x.Answer {
				f.rewrites = append(f.rewrites[:i], f.rewrites[i+1:]...)
				break
			}
		}
		f.writes++
	case "PUT /control/rewrite/update":
		var x map[string]Rewrite
		json.NewDecoder(r.Body).Decode(&x)
		for i, y := range f.rewrites {
			if y.Domain == x["target"].Domain && y.Answer == x["target"].Answer {
				f.rewrites[i] = x["update"]
				break
			}
		}
		f.writes++
	case "GET /control/rewrite/settings":
		if f.noSwitch {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]bool{"enabled": f.on})
	case "PUT /control/rewrite/settings/update":
		f.on = true
		f.writes++
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeHome) answers() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	for _, r := range f.rewrites {
		out[r.Domain] = r.Answer
	}
	return out
}

func (f *fakeHome) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.writes }

func newHome(t *testing.T, f *fakeHome) (*HomeSyncer, string) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &HomeSyncer{Store: &memStore{}, Domains: HomeDomains([]string{"youtube.com", "googlevideo.com"}), HTTP: srv.Client()}, srv.URL
}

func TestHomeSyncWritesRewritesAndKeepsOthers(t *testing.T) {
	f := &fakeHome{rewrites: []Rewrite{{Domain: "nas.lan", Answer: "192.168.0.200"}, {Domain: "*.youtube.com", Answer: "192.168.0.9"}}}
	s, u := newHome(t, f)
	ctx := context.Background()
	if err := s.SetConfig(ctx, true, u, "admin", "pw", "192.168.0.5"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.Step(ctx, now)
	want := map[string]string{"nas.lan": "192.168.0.200", "youtube.com": "192.168.0.5", "*.youtube.com": "192.168.0.5",
		"googlevideo.com": "192.168.0.5", "*.googlevideo.com": "192.168.0.5"}
	if got := f.answers(); !reflect.DeepEqual(got, want) {
		t.Fatalf("rewrites = %v", got)
	}
	if !f.on {
		t.Fatal("rewrites switched off globally were not turned on")
	}
	st := s.Status()
	if !st.OK || st.Relay != "192.168.0.5" || st.Kind != KindAdGuardHome || !st.HasKey || st.LastWrite.IsZero() {
		t.Fatalf("status = %+v", st)
	}
	if c := s.Config(); c.Password != "" {
		t.Fatal("Config leaks the password")
	}

	// Nothing changed: the next check writes nothing.
	n := f.count()
	s.Step(ctx, now.Add(10*time.Minute))
	if f.count() != n {
		t.Fatal("rewrote unchanged rewrites")
	}

	// Someone edits one by hand: the next check puts it back.
	f.mu.Lock()
	for i := range f.rewrites {
		if f.rewrites[i].Domain == "youtube.com" {
			f.rewrites[i].Answer = "1.2.3.4"
		}
	}
	f.mu.Unlock()
	s.Step(ctx, now.Add(20*time.Minute))
	if got := f.answers()["youtube.com"]; got != "192.168.0.5" {
		t.Fatalf("youtube.com = %s", got)
	}
}

func TestHomeSyncOlderVersionAndTurningOff(t *testing.T) {
	f := &fakeHome{noSwitch: true, rewrites: []Rewrite{{Domain: "nas.lan", Answer: "192.168.0.200"}}}
	s, u := newHome(t, f)
	ctx := context.Background()
	if err := s.SetConfig(ctx, true, u, "admin", "pw", "192.168.0.5"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.Step(ctx, now)
	if len(f.answers()) != 5 || !s.Status().OK {
		t.Fatalf("rewrites = %v status %+v", f.answers(), s.Status())
	}
	if err := s.SetConfig(ctx, false, "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	s.Step(ctx, now.Add(time.Second))
	if got := f.answers(); !reflect.DeepEqual(got, map[string]string{"nas.lan": "192.168.0.200"}) {
		t.Fatalf("after turning off = %v", got)
	}
	if st := s.Status(); st.Kind != "" || !st.HasKey {
		t.Fatalf("status after off = %+v (the password stays saved)", st)
	}
}

func TestHomeSetConfigChecks(t *testing.T) {
	f := &fakeHome{}
	s, u := newHome(t, f)
	ctx := context.Background()
	for _, tc := range []struct {
		url, user, pw, ip, want string
	}{
		{"", "admin", "pw", "192.168.0.5", MsgHomeNoURL},
		{"ftp://x", "admin", "pw", "192.168.0.5", MsgHomeBadURL},
		{u, "", "pw", "192.168.0.5", MsgHomeNoLogin},
		{u, "admin", "pw", "not-an-ip", MsgHomeBadIP},
		{u, "admin", "wrong", "192.168.0.5", MsgHomeBadLogin},
	} {
		var ue UserError
		if err := s.SetConfig(ctx, true, tc.url, tc.user, tc.pw, tc.ip); !errors.As(err, &ue) || ue.Msg != tc.want {
			t.Errorf("%+v: err = %v", tc, err)
		}
	}
	// Without an IP it uses the address that reaches AdGuard Home (loopback here).
	if err := s.SetConfig(ctx, true, u, "admin", "pw", ""); err != nil {
		t.Fatal(err)
	}
	if ip := s.Config().IP; ip != "127.0.0.1" {
		t.Fatalf("detected IP %q", ip)
	}
	// An empty password keeps the saved one.
	if err := s.SetConfig(ctx, true, u, "admin", "", "192.168.0.5"); err != nil {
		t.Fatalf("keep saved password: %v", err)
	}
}

func TestHomeRetriesAfterAnError(t *testing.T) {
	f := &fakeHome{}
	s, u := newHome(t, f)
	ctx := context.Background()
	s.SetConfig(ctx, true, u, "admin", "pw", "192.168.0.5")
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	now := time.Now()
	s.Step(ctx, now)
	if st := s.Status(); st.OK || st.Err != MsgHomeFailed || st.Errors != 1 {
		t.Fatalf("status = %+v", st)
	}
	f.mu.Lock()
	f.fail = false
	f.mu.Unlock()
	s.Step(ctx, now.Add(retryMin))
	if !s.Status().OK {
		t.Fatal("no retry")
	}
	got := []string{}
	for d := range f.answers() {
		got = append(got, d)
	}
	sort.Strings(got)
	if len(got) != 4 {
		t.Fatalf("rewrites %v", got)
	}
}
