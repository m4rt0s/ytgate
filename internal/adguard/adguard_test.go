package adguard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"ytgate/internal/relay"
)

func TestBlock(t *testing.T) {
	exact, suffixes := relay.Forwarded()
	got := Block("203.0.113.12", exact, suffixes)
	want := []string{
		"|youtube.com^$dnsrewrite=203.0.113.12",
		"|www.youtube.com^$dnsrewrite=203.0.113.12",
		"|m.youtube.com^$dnsrewrite=203.0.113.12",
		"|youtubei.googleapis.com^$dnsrewrite=203.0.113.12",
		"|youtube.googleapis.com^$dnsrewrite=203.0.113.12",
		"|www.youtube-nocookie.com^$dnsrewrite=203.0.113.12",
		"||googlevideo.com^$dnsrewrite=203.0.113.12",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Block =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := Block("", exact, suffixes); len(got) != 0 {
		t.Fatalf("Block without relay = %v, want none", got)
	}
	if got := Block("relay.example.net", []string{"www.youtube.com"}, nil); got[0] != "|www.youtube.com^$dnsrewrite=NOERROR;CNAME;relay.example.net" {
		t.Fatalf("Block with a host name = %v", got)
	}
	if got := Block("2001:db8::1", []string{"www.youtube.com"}, nil); got[0] != "|www.youtube.com^$dnsrewrite=2001:db8::1" {
		t.Fatalf("Block with IPv6 = %v", got)
	}
}

func TestMergeReplacesOnlyTheBlock(t *testing.T) {
	rules := []string{"||ads.example^", BeginMarker, "|www.youtube.com^$dnsrewrite=203.0.113.1", EndMarker, "@@||ok.example^"}
	got := Merge(rules, []string{"|www.youtube.com^$dnsrewrite=203.0.113.2"})
	want := []string{"||ads.example^", BeginMarker, "|www.youtube.com^$dnsrewrite=203.0.113.2", EndMarker, "@@||ok.example^"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Merge = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(rules[2], "|www.youtube.com^$dnsrewrite=203.0.113.1") {
		t.Fatal("Merge modified its input")
	}
}

func TestMergeAddsMarkersAtTheEnd(t *testing.T) {
	got := Merge([]string{"||ads.example^"}, []string{"||googlevideo.com^$dnsrewrite=203.0.113.2"})
	want := []string{"||ads.example^", BeginMarker, "||googlevideo.com^$dnsrewrite=203.0.113.2", EndMarker}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Merge = %v, want %v", got, want)
	}
	if got := Merge(nil, nil); !reflect.DeepEqual(got, []string{BeginMarker, EndMarker}) {
		t.Fatalf("Merge of nothing = %v", got)
	}
}

func TestMergeDropsAStrayMarker(t *testing.T) {
	got := Merge([]string{EndMarker, "||ads.example^", BeginMarker}, nil)
	want := []string{"||ads.example^", BeginMarker, EndMarker}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Merge = %v, want %v", got, want)
	}
}

func TestRemoveAndRelay(t *testing.T) {
	rules := Merge([]string{"||a^", "||b^"}, Block("203.0.113.7", []string{"www.youtube.com"}, []string{"googlevideo.com"}))
	if got := Relay(rules); got != "203.0.113.7" {
		t.Fatalf("Relay = %q", got)
	}
	if got := Remove(rules); !reflect.DeepEqual(got, []string{"||a^", "||b^"}) {
		t.Fatalf("Remove = %v", got)
	}
	if got := Relay(Merge(nil, nil)); got != "" {
		t.Fatalf("Relay of an empty block = %q", got)
	}
}

// fakeAPI is an AdGuard DNS API with one account.
type fakeAPI struct {
	mu      sync.Mutex
	key     string
	servers []Server
	rules   map[string]*UserRules
	puts    int
	fail    bool
	putBody []map[string]json.RawMessage
}

func newFake() *fakeAPI {
	return &fakeAPI{key: "k1",
		servers: []Server{{ID: "s1", Name: "DNS", Default: true, Devices: 5}, {ID: "s2", Name: "Otro"}},
		rules: map[string]*UserRules{
			"s1": {Enabled: false, Rules: []string{"||ads.example^", "|dns-tunnel-check.googlezip.net^$dnsrewrite=NXDOMAIN"}},
			"s2": {Enabled: true, Rules: []string{"||b^"}},
		}}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "ApiKey "+f.key {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if f.fail {
		http.Error(w, "boom", http.StatusInternalServerError)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/oapi/v1/dns_servers")
	switch {
	case r.Method == http.MethodGet && p == "":
		json.NewEncoder(w).Encode(f.servers)
	case r.Method == http.MethodGet:
		ur, ok := f.rules[strings.TrimPrefix(p, "/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": p[1:], "settings": map[string]any{
			"user_rules_settings": map[string]any{"enabled": ur.Enabled, "rules": ur.Rules, "rules_count": len(ur.Rules)},
			"block_ttl_seconds":   10}})
	case r.Method == http.MethodPut && strings.HasSuffix(p, "/settings"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/"), "/settings")
		var body map[string]json.RawMessage
		json.NewDecoder(r.Body).Decode(&body)
		f.putBody = append(f.putBody, body)
		var ur UserRules
		json.Unmarshal(body["user_rules_settings"], &ur)
		f.rules[id] = &ur
		f.puts++
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeAPI) get(id string) UserRules {
	f.mu.Lock()
	defer f.mu.Unlock()
	return *f.rules[id]
}

type memStore struct {
	mu   sync.Mutex
	docs map[string][]byte
}

func (m *memStore) Load(name string, v any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, ok := m.docs[name]; ok {
		return json.Unmarshal(b, v)
	}
	return nil
}

func (m *memStore) Save(name string, v any) error {
	b, err := json.Marshal(v)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.docs == nil {
		m.docs = map[string][]byte{}
	}
	m.docs[name] = b
	return err
}

func newSyncer(t *testing.T, f *fakeAPI, active *string) *Syncer {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	var mu sync.Mutex
	return &Syncer{
		Active:     func() string { mu.Lock(); defer mu.Unlock(); return *active },
		StartGrace: -1,
		Store:      &memStore{}, Exact: []string{"www.youtube.com"}, Suffixes: []string{"googlevideo.com"},
		Base: srv.URL, HTTP: srv.Client(),
	}
}

func TestSyncWritesTheActiveRelayAndKeepsTheRest(t *testing.T) {
	f := newFake()
	active := "203.0.113.10"
	s := newSyncer(t, f, &active)
	ctx := context.Background()
	if err := s.SetConfig(ctx, KindAdGuardDNS, "k1", "s1"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.Step(ctx, now)
	got := f.get("s1")
	want := []string{"||ads.example^", "|dns-tunnel-check.googlezip.net^$dnsrewrite=NXDOMAIN", BeginMarker,
		"|www.youtube.com^$dnsrewrite=203.0.113.10", "||googlevideo.com^$dnsrewrite=203.0.113.10", EndMarker}
	if !got.Enabled || !reflect.DeepEqual(got.Rules, want) {
		t.Fatalf("rules = %+v, want enabled %v", got, want)
	}
	if body := f.putBody[0]; len(body) != 1 {
		t.Fatalf("PUT touched other settings: %v", body)
	}
	st := s.Status()
	if !st.OK || st.Relay != "203.0.113.10" || st.ServerName != "DNS" || !st.HasKey || st.LastWrite.IsZero() {
		t.Fatalf("status = %+v", st)
	}

	// Same relay, recheck not due: no API call at all.
	f.setFail(true)
	s.Step(ctx, now.Add(time.Second))
	if s.Status().Errors != 0 {
		t.Fatal("synced again without a change")
	}
	f.setFail(false)

	// The relay changes: the rule follows.
	active = "203.0.113.11"
	s.Step(ctx, now.Add(2*time.Second))
	if r := Relay(f.get("s1").Rules); r != "203.0.113.11" {
		t.Fatalf("relay in rules = %q", r)
	}
	if f.count() != 2 {
		t.Fatalf("puts = %d, want 2", f.count())
	}
}

func TestSyncEmptiesTheBlockWithoutARelay(t *testing.T) {
	f := newFake()
	active := ""
	s := newSyncer(t, f, &active)
	ctx := context.Background()
	if err := s.SetConfig(ctx, KindAdGuardDNS, "k1", "s2"); err != nil {
		t.Fatal(err)
	}
	s.Step(ctx, time.Now())
	if got := f.get("s2").Rules; !reflect.DeepEqual(got, []string{"||b^", BeginMarker, EndMarker}) {
		t.Fatalf("rules = %v", got)
	}
}

func TestSyncRecheckRestoresAnEditedBlockAndSkipsWhenUnchanged(t *testing.T) {
	f := newFake()
	active := "203.0.113.10"
	s := newSyncer(t, f, &active)
	s.Recheck = time.Minute
	ctx := context.Background()
	s.SetConfig(ctx, KindAdGuardDNS, "k1", "s1")
	now := time.Now()
	s.Step(ctx, now)

	// The user adds a rule outside the block and breaks the one inside.
	f.mu.Lock()
	r := f.rules["s1"]
	r.Rules = append([]string{"||new.example^"}, r.Rules...)
	for i, x := range r.Rules {
		if strings.HasPrefix(x, "|www.") {
			r.Rules[i] = "|www.youtube.com^$dnsrewrite=198.51.100.1"
		}
	}
	f.mu.Unlock()

	s.Step(ctx, now.Add(2*time.Minute))
	got := f.get("s1").Rules
	if got[0] != "||new.example^" || Relay(got) != "203.0.113.10" {
		t.Fatalf("rules after recheck = %v", got)
	}
	puts := f.count()
	s.Step(ctx, now.Add(4*time.Minute)) // recheck again, nothing to change
	if f.count() != puts {
		t.Fatal("wrote unchanged rules")
	}
}

func TestSyncRetriesAfterAnError(t *testing.T) {
	f := newFake()
	active := "203.0.113.10"
	s := newSyncer(t, f, &active)
	ctx := context.Background()
	s.SetConfig(ctx, KindAdGuardDNS, "k1", "s1")
	f.setFail(true)
	now := time.Now()
	s.Step(ctx, now)
	st := s.Status()
	if st.OK || st.Err != MsgFailed || st.Errors != 1 {
		t.Fatalf("status = %+v", st)
	}
	f.setFail(false)
	s.Step(ctx, now.Add(time.Second)) // still waiting
	if s.Status().OK {
		t.Fatal("retried before the delay")
	}
	s.Step(ctx, now.Add(retryMin))
	if st := s.Status(); !st.OK || st.Err != "" {
		t.Fatalf("status after retry = %+v", st)
	}
}

func TestSetConfigChecksTheKeyAndServer(t *testing.T) {
	f := newFake()
	active := ""
	s := newSyncer(t, f, &active)
	ctx := context.Background()
	var ue UserError
	if err := s.SetConfig(ctx, KindAdGuardDNS, "bad", "s1"); !errors.As(err, &ue) || ue.Msg != MsgBadKey {
		t.Fatalf("bad key: %v", err)
	}
	if err := s.SetConfig(ctx, KindAdGuardDNS, "k1", "nope"); !errors.As(err, &ue) || ue.Msg != MsgGone {
		t.Fatalf("unknown server: %v", err)
	}
	if err := s.SetConfig(ctx, KindAdGuardDNS, "", "s1"); !errors.As(err, &ue) || ue.Msg != MsgNoKey {
		t.Fatalf("no key: %v", err)
	}
	if err := s.SetConfig(ctx, "adguard-home", "k1", "s1"); !errors.As(err, &ue) || ue.Msg != MsgUnknownKind {
		t.Fatalf("adguard home: %v", err)
	}
	if err := s.SetConfig(ctx, KindAdGuardDNS, "k1", "s1"); err != nil {
		t.Fatal(err)
	}
	// An empty key keeps the saved one.
	if err := s.SetConfig(ctx, KindAdGuardDNS, "", "s2"); err != nil {
		t.Fatalf("keep saved key: %v", err)
	}
	if list, err := s.Servers(ctx, ""); err != nil || len(list) != 2 {
		t.Fatalf("Servers = %v, %v", list, err)
	}
}

func TestTurningOffOrMovingRemovesTheOldBlock(t *testing.T) {
	f := newFake()
	active := "203.0.113.10"
	s := newSyncer(t, f, &active)
	ctx := context.Background()
	s.SetConfig(ctx, KindAdGuardDNS, "k1", "s1")
	now := time.Now()
	s.Step(ctx, now)

	s.SetConfig(ctx, KindAdGuardDNS, "", "s2")
	s.Step(ctx, now.Add(time.Second))
	if got := f.get("s1"); !reflect.DeepEqual(got.Rules, []string{"||ads.example^", "|dns-tunnel-check.googlezip.net^$dnsrewrite=NXDOMAIN"}) || !got.Enabled {
		t.Fatalf("old server = %+v", got)
	}
	if Relay(f.get("s2").Rules) != "203.0.113.10" {
		t.Fatalf("new server = %v", f.get("s2").Rules)
	}

	s.SetConfig(ctx, KindNone, "", "")
	s.Step(ctx, now.Add(2*time.Second))
	if got := f.get("s2").Rules; !reflect.DeepEqual(got, []string{"||b^"}) {
		t.Fatalf("after turning off = %v", got)
	}
	if st := s.Status(); st.Kind != KindNone || !st.HasKey {
		t.Fatalf("status after off = %+v (the key stays saved)", st)
	}
}

func TestLoadRestoresTheConfig(t *testing.T) {
	f := newFake()
	active := "203.0.113.10"
	s := newSyncer(t, f, &active)
	ctx := context.Background()
	s.SetConfig(ctx, KindAdGuardDNS, "k1", "s1")
	s2 := newSyncer(t, f, &active)
	s2.Store = s.Store
	if err := s2.Load(); err != nil {
		t.Fatal(err)
	}
	if st := s2.Status(); st.Kind != KindAdGuardDNS || st.ServerName != "DNS" {
		t.Fatalf("loaded status = %+v", st)
	}
}

func (f *fakeAPI) setFail(v bool) { f.mu.Lock(); f.fail = v; f.mu.Unlock() }

func (f *fakeAPI) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.puts }

// After a restart no relay is usable until the pool has probed them: the
// block written before must stay, or devices away from home lose YouTube.
func TestStartGraceKeepsTheBlockUntilARelayIsUsable(t *testing.T) {
	f := newFake()
	f.rules["s1"] = &UserRules{Enabled: true, Rules: Merge([]string{"||a^"}, Block("203.0.113.10", []string{"www.youtube.com"}, nil))}
	active := ""
	s := newSyncer(t, f, &active)
	s.StartGrace = 2 * time.Minute
	ctx := context.Background()
	s.SetConfig(ctx, KindAdGuardDNS, "k1", "s1")
	now := time.Now()
	s.Step(ctx, now)
	s.Step(ctx, now.Add(time.Minute))
	if f.count() != 0 || Relay(f.get("s1").Rules) != "203.0.113.10" {
		t.Fatalf("emptied the block during the start grace: %v", f.get("s1").Rules)
	}
	active = "203.0.113.11" // a relay comes up: written at once
	s.Step(ctx, now.Add(90*time.Second))
	if Relay(f.get("s1").Rules) != "203.0.113.11" {
		t.Fatalf("relay not written: %v", f.get("s1").Rules)
	}
	active = "" // after the grace, no relay empties the block
	s.Step(ctx, now.Add(3*time.Minute))
	if Relay(f.get("s1").Rules) != "" {
		t.Fatalf("block not emptied: %v", f.get("s1").Rules)
	}
}
