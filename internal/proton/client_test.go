package proton

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	srp "github.com/ProtonMail/go-srp"

	"ytgate/internal/store"
)

// Fake credentials and tokens only. Nothing here talks to Proton or GitHub.

// testModulusClearSign is the public SRP test vector from go-srp (signed by
// Proton's modulus key, so NewAuth accepts it).
const testModulusClearSign = `-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==
-----BEGIN PGP SIGNATURE-----
Version: ProtonMail
Comment: https://protonmail.com

wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa
GO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N
kvNM7qIK
=q6vu
-----END PGP SIGNATURE-----`

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func newClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	return &Client{
		BaseURL:    srv.URL,
		AppVersion: "linux-vpn-gtk@4.19.1",
		GitHubAPI:  "http://127.0.0.1:1", // unreachable unless a test overrides it
		HTTP:       srv.Client(),
		Store:      store.Store{Dir: t.TempDir()},
	}
}

func withSession(t *testing.T, c *Client, s Session) {
	t.Helper()
	if err := c.Store.Save(sessionFile, s); err != nil {
		t.Fatal(err)
	}
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
}

func loadSession(t *testing.T, c *Client) (Session, bool) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(c.Store.Dir, sessionFile)); errors.Is(err, os.ErrNotExist) {
		return Session{}, false
	}
	var s Session
	if err := c.Store.Load(sessionFile, &s); err != nil {
		t.Fatal(err)
	}
	return s, true
}

func TestDoSendsHeaders(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		writeJSON(w, 200, map[string]any{"Code": 1000, "Value": "ok"})
	}))
	defer srv.Close()
	c := newClient(t, srv)
	withSession(t, c, Session{UID: "uid-1", AccessToken: "access-1", RefreshToken: "refresh-1", Username: "fake"})

	var out struct{ Value string }
	if err := c.Do(context.Background(), "GET", "/vpn/v1/logicals", nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.Value != "ok" {
		t.Fatalf("out = %+v", out)
	}
	if v := got.Get("x-pm-appversion"); v != "linux-vpn-gtk@4.19.1" {
		t.Errorf("x-pm-appversion = %q", v)
	}
	if v := got.Get("x-pm-uid"); v != "uid-1" {
		t.Errorf("x-pm-uid = %q", v)
	}
	if v := got.Get("Authorization"); v != "Bearer access-1" {
		t.Errorf("Authorization = %q", v)
	}
	if v := got.Get("User-Agent"); v != "ProtonVPN/4.19.1 (Linux; ytgate)" {
		t.Errorf("User-Agent = %q", v)
	}
}

func TestRefreshOn401(t *testing.T) {
	var refreshBody map[string]any
	var calls, refreshes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/v4/refresh":
			refreshes.Add(1)
			json.NewDecoder(r.Body).Decode(&refreshBody)
			if r.Header.Get("x-pm-uid") != "uid-1" {
				t.Errorf("refresh x-pm-uid = %q", r.Header.Get("x-pm-uid"))
			}
			writeJSON(w, 200, map[string]any{"Code": 1000, "UID": "uid-1", "AccessToken": "access-2", "RefreshToken": "refresh-2"})
		case "/vpn/v1/certificate":
			calls.Add(1)
			var in map[string]any
			json.NewDecoder(r.Body).Decode(&in)
			if in["Duration"] != "10080 min" {
				t.Errorf("body lost on attempt %d: %v", calls.Load(), in)
			}
			if r.Header.Get("Authorization") != "Bearer access-2" {
				writeJSON(w, 401, map[string]any{"Code": 401, "Error": "Invalid access token"})
				return
			}
			writeJSON(w, 200, map[string]any{"Code": 1000})
		}
	}))
	defer srv.Close()
	c := newClient(t, srv)
	withSession(t, c, Session{UID: "uid-1", AccessToken: "access-1", RefreshToken: "refresh-1", Username: "fake"})

	if err := c.Do(context.Background(), "POST", "/vpn/v1/certificate", map[string]any{"Duration": "10080 min"}, nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || refreshes.Load() != 1 {
		t.Fatalf("calls=%d refreshes=%d", calls.Load(), refreshes.Load())
	}
	want := map[string]any{"UID": "uid-1", "RefreshToken": "refresh-1", "ResponseType": "token", "GrantType": "refresh_token", "RedirectURI": "https://protonmail.com"}
	for k, v := range want {
		if refreshBody[k] != v {
			t.Errorf("refresh %s = %v, want %v", k, refreshBody[k], v)
		}
	}
	s, ok := loadSession(t, c)
	if !ok || s.AccessToken != "access-2" || s.RefreshToken != "refresh-2" || s.UID != "uid-1" || s.Username != "fake" {
		t.Fatalf("persisted session = %+v (exists=%v)", s, ok)
	}
	if !c.LoggedIn() {
		t.Fatal("LoggedIn() = false after refresh")
	}
}

func TestConcurrent401SingleRefresh(t *testing.T) {
	var refreshes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/v4/refresh" {
			refreshes.Add(1)
			writeJSON(w, 200, map[string]any{"Code": 1000, "AccessToken": "access-2", "RefreshToken": "refresh-2"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer access-2" {
			writeJSON(w, 401, map[string]any{"Code": 401})
			return
		}
		writeJSON(w, 200, map[string]any{"Code": 1000})
	}))
	defer srv.Close()
	c := newClient(t, srv)
	withSession(t, c, Session{UID: "uid-1", AccessToken: "access-1", RefreshToken: "refresh-1"})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.Do(context.Background(), "GET", "/vpn/v1/loads", nil, nil); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := refreshes.Load(); n != 1 {
		t.Fatalf("refreshes = %d, want 1", n)
	}
}

func TestRefreshFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/v4/refresh" {
			writeJSON(w, 422, map[string]any{"Code": 10013, "Error": "Invalid refresh token"})
			return
		}
		writeJSON(w, 401, map[string]any{"Code": 401})
	}))
	defer srv.Close()
	c := newClient(t, srv)
	withSession(t, c, Session{UID: "uid-1", AccessToken: "access-1", RefreshToken: "refresh-1"})

	err := c.Do(context.Background(), "GET", "/vpn/v1/loads", nil, nil)
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("err = %v, want ErrSessionExpired", err)
	}
	if _, ok := loadSession(t, c); ok {
		t.Fatal("session.json still exists")
	}
	if c.LoggedIn() {
		t.Fatal("LoggedIn() = true after expiry")
	}
}

func TestRefreshNetworkErrorKeepsSession(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/v4/refresh" {
			// Simulate a dropped connection.
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			conn.Close()
			return
		}
		writeJSON(w, 401, map[string]any{"Code": 401})
	}))
	defer srv.Close()
	c := newClient(t, srv)
	withSession(t, c, Session{UID: "uid-1", AccessToken: "access-1", RefreshToken: "refresh-1"})

	err := c.Do(context.Background(), "GET", "/vpn/v1/loads", nil, nil)
	if err == nil || errors.Is(err, ErrSessionExpired) {
		t.Fatalf("err = %v, want network error", err)
	}
	if s, ok := loadSession(t, c); !ok || s.RefreshToken != "refresh-1" {
		t.Fatalf("session lost: %+v %v", s, ok)
	}
	if !c.LoggedIn() {
		t.Fatal("LoggedIn() = false after transient refresh failure")
	}
}

func TestAppVersion5003(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/ProtonVPN/proton-vpn-gtk-app/tags" {
			t.Errorf("github path = %s", r.URL.Path)
		}
		writeJSON(w, 200, []map[string]any{{"name": "v4.20.0"}, {"name": "v4.19.1"}})
	}))
	defer gh.Close()
	var versions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.Header.Get("x-pm-appversion")
		versions = append(versions, v)
		if v != "linux-vpn-gtk@4.20.0" {
			writeJSON(w, 400, map[string]any{"Code": 5003, "Error": "This version of the app is no longer supported"})
			return
		}
		writeJSON(w, 200, map[string]any{"Code": 1000})
	}))
	defer srv.Close()
	c := newClient(t, srv)
	c.GitHubAPI = gh.URL
	withSession(t, c, Session{UID: "uid-1", AccessToken: "access-1", RefreshToken: "refresh-1"})

	if err := c.Do(context.Background(), "GET", "/vpn/v1/logicals", nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[1] != "linux-vpn-gtk@4.20.0" {
		t.Fatalf("versions sent = %v", versions)
	}

	// The new version survives a restart and wins over the config default.
	c2 := &Client{BaseURL: srv.URL, AppVersion: "linux-vpn-gtk@4.19.1", Store: c.Store}
	if err := c2.Init(); err != nil {
		t.Fatal(err)
	}
	if v := c2.CurrentAppVersion(); v != "linux-vpn-gtk@4.20.0" {
		t.Fatalf("after restart AppVersion = %q", v)
	}
	fi, err := os.Stat(filepath.Join(c.Store.Dir, appVersionFile))
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("appversion.json: %v %v", fi, err)
	}
}

func TestAPIErrorEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 422, map[string]any{"Code": 2011, "Error": "Invalid input"})
	}))
	defer srv.Close()
	c := newClient(t, srv)
	err := c.Do(context.Background(), "GET", "/x", nil, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != 2011 || apiErr.Message != "Invalid input" {
		t.Fatalf("err = %#v", err)
	}
}

// fakeSRP is a minimal Proton auth server backed by go-srp's server side.
type fakeSRP struct {
	t        *testing.T
	salt     []byte
	verifier []byte
	server   *srp.Server
	twoFA    int
	badProof bool
	authCode int // if non-zero, /auth/v4 answers with this Code
	got2FA   string
	extra    http.HandlerFunc // serves /auth/v4/refresh and /vpn/* when set
}

func checkUnauthHeaders(t *testing.T, r *http.Request) {
	t.Helper()
	if r.Header.Get("x-pm-uid") != "anon-uid" || r.Header.Get("Authorization") != "Bearer anon-access" {
		t.Errorf("%s without unauthenticated session headers: uid=%q auth=%q", r.URL.Path, r.Header.Get("x-pm-uid"), r.Header.Get("Authorization"))
	}
}

func newFakeSRP(t *testing.T, password string) *fakeSRP {
	t.Helper()
	salt := []byte("0123456789")
	va, err := srp.NewAuthForVerifier([]byte(password), testModulusClearSign, salt)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := va.GenerateVerifier(2048)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeSRP{t: t, salt: salt, verifier: verifier}
}

func (f *fakeSRP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := f.t
	if f.extra != nil && (r.URL.Path == "/auth/v4/refresh" || strings.HasPrefix(r.URL.Path, "/vpn/")) {
		f.extra(w, r)
		return
	}
	switch {
	case r.URL.Path == "/auth/v4/sessions":
		if r.Method != "POST" || r.Header.Get("Authorization") != "" || r.Header.Get("x-pm-uid") != "" {
			t.Errorf("sessions request: %s %v", r.Method, r.Header)
		}
		writeJSON(w, 200, map[string]any{"Code": 1000, "UID": "anon-uid", "AccessToken": "anon-access", "RefreshToken": "anon-refresh", "TokenType": "Bearer", "Scopes": []string{}})
	case r.URL.Path == "/auth/v4/info":
		checkUnauthHeaders(t, r)
		srv, err := srp.NewServerFromSigned(testModulusClearSign, f.verifier, 2048)
		if err != nil {
			t.Fatal(err)
		}
		f.server = srv
		challenge, err := srv.GenerateChallenge()
		if err != nil {
			t.Fatal(err)
		}
		writeJSON(w, 200, map[string]any{
			"Code": 1000, "Version": 4, "Modulus": testModulusClearSign,
			"ServerEphemeral": base64.StdEncoding.EncodeToString(challenge),
			"Salt":            base64.StdEncoding.EncodeToString(f.salt),
			"SRPSession":      "srp-session-1",
		})
	case r.URL.Path == "/auth/v4" && r.Method == "POST":
		checkUnauthHeaders(t, r)
		if f.authCode != 0 {
			writeJSON(w, 422, map[string]any{"Code": f.authCode, "Error": "Human verification required"})
			return
		}
		var in struct{ Username, ClientEphemeral, ClientProof, SRPSession string }
		json.NewDecoder(r.Body).Decode(&in)
		if in.SRPSession != "srp-session-1" || in.Username != "fakeuser" {
			t.Errorf("auth body = %+v", in)
		}
		ce, _ := base64.StdEncoding.DecodeString(in.ClientEphemeral)
		cp, _ := base64.StdEncoding.DecodeString(in.ClientProof)
		proof, err := f.server.VerifyProofs(ce, cp)
		if err != nil {
			writeJSON(w, 422, map[string]any{"Code": 8002, "Error": "Incorrect login credentials"})
			return
		}
		if f.badProof {
			proof[0] ^= 0xff
		}
		writeJSON(w, 200, map[string]any{
			"Code": 1000, "UID": "uid-1", "AccessToken": "access-1", "RefreshToken": "refresh-1",
			"ServerProof": base64.StdEncoding.EncodeToString(proof),
			"2FA":         map[string]any{"Enabled": f.twoFA},
		})
	case r.URL.Path == "/auth/v4/2fa":
		if r.Header.Get("Authorization") != "Bearer access-1" || r.Header.Get("x-pm-uid") != "uid-1" {
			t.Errorf("2fa headers: %v", r.Header)
		}
		var in struct{ TwoFactorCode string }
		json.NewDecoder(r.Body).Decode(&in)
		f.got2FA = in.TwoFactorCode
		writeJSON(w, 200, map[string]any{"Code": 1000, "Scopes": []string{"vpn"}})
	case r.URL.Path == "/auth/v4" && r.Method == "DELETE":
		writeJSON(w, 200, map[string]any{"Code": 1000})
	default:
		t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
	}
}

func TestLoginSuccess(t *testing.T) {
	f := newFakeSRP(t, "fake-password")
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := newClient(t, srv)

	if err := c.Login(context.Background(), "fakeuser", "fake-password"); err != nil {
		t.Fatal(err)
	}
	if !c.LoggedIn() {
		t.Fatal("LoggedIn() = false")
	}
	s, ok := loadSession(t, c)
	if !ok || s.UID != "uid-1" || s.AccessToken != "access-1" || s.RefreshToken != "refresh-1" || s.Username != "fakeuser" || s.TwoFactorPending {
		t.Fatalf("session = %+v", s)
	}
	raw, _ := os.ReadFile(filepath.Join(c.Store.Dir, sessionFile))
	if strings.Contains(string(raw), "fake-password") {
		t.Fatal("password persisted")
	}

	if err := c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadSession(t, c); ok || c.LoggedIn() {
		t.Fatal("session survives logout")
	}
}

func TestLogin2FA(t *testing.T) {
	f := newFakeSRP(t, "fake-password")
	f.twoFA = 1
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := newClient(t, srv)

	err := c.Login(context.Background(), "fakeuser", "fake-password")
	if !errors.Is(err, Err2FARequired) {
		t.Fatalf("err = %v, want Err2FARequired", err)
	}
	if c.LoggedIn() {
		t.Fatal("LoggedIn() = true before 2FA")
	}
	if s, ok := loadSession(t, c); !ok || !s.TwoFactorPending {
		t.Fatalf("partial session = %+v %v", s, ok)
	}
	if err := c.Submit2FA(context.Background(), "123456"); err != nil {
		t.Fatal(err)
	}
	if f.got2FA != "123456" || !c.LoggedIn() {
		t.Fatalf("got2FA=%q LoggedIn=%v", f.got2FA, c.LoggedIn())
	}
	if s, _ := loadSession(t, c); s.TwoFactorPending {
		t.Fatal("persisted session still pending")
	}
}

func TestLoginWrongPassword(t *testing.T) {
	f := newFakeSRP(t, "fake-password")
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := newClient(t, srv)
	err := c.Login(context.Background(), "fakeuser", "other-password")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != 8002 {
		t.Fatalf("err = %v", err)
	}
	if _, ok := loadSession(t, c); ok {
		t.Fatal("session persisted")
	}
}

func TestLoginBadServerProof(t *testing.T) {
	f := newFakeSRP(t, "fake-password")
	f.badProof = true
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := newClient(t, srv)
	if err := c.Login(context.Background(), "fakeuser", "fake-password"); err == nil {
		t.Fatal("expected error on bad server proof")
	}
	if _, ok := loadSession(t, c); ok || c.LoggedIn() {
		t.Fatal("session persisted despite bad server proof")
	}
}

func TestLogin9001(t *testing.T) {
	f := newFakeSRP(t, "fake-password")
	f.authCode = 9001
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := newClient(t, srv)
	err := c.Login(context.Background(), "fakeuser", "fake-password")
	if !errors.Is(err, ErrHumanVerification) {
		t.Fatalf("err = %v, want ErrHumanVerification", err)
	}
	if c.LoggedIn() {
		t.Fatal("LoggedIn() = true")
	}
}

// A refresh that is still in flight when the user logs in again must not
// overwrite (on success) or delete (on failure) the new login's session.
func TestSlowRefreshKeepsNewerLogin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   map[string]any
	}{
		{"refresh succeeds", 200, map[string]any{"Code": 1000, "AccessToken": "old-access-2", "RefreshToken": "old-refresh-2"}},
		{"refresh fails", 422, map[string]any{"Code": 10013, "Error": "Invalid refresh token"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeSRP(t, "fake-password")
			inRefresh, release := make(chan struct{}), make(chan struct{})
			f.extra = func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/auth/v4/refresh" {
					close(inRefresh)
					<-release
					writeJSON(w, tc.status, tc.body)
					return
				}
				if r.Header.Get("Authorization") == "Bearer access-1" {
					writeJSON(w, 200, map[string]any{"Code": 1000})
					return
				}
				writeJSON(w, 401, map[string]any{"Code": 401})
			}
			srv := httptest.NewServer(f)
			defer srv.Close()
			c := newClient(t, srv)
			withSession(t, c, Session{UID: "old-uid", AccessToken: "old-access", RefreshToken: "old-refresh", Username: "fakeuser"})

			done := make(chan error, 1)
			go func() { done <- c.Do(context.Background(), "GET", "/vpn/v1/loads", nil, nil) }()
			<-inRefresh
			if err := c.Login(context.Background(), "fakeuser", "fake-password"); err != nil {
				t.Fatal(err)
			}
			close(release)
			// The stale refresh is discarded and the request retried with the new session.
			if err := <-done; err != nil {
				t.Fatalf("Do: %v", err)
			}

			if s := c.currentSession(); s == nil || s.UID != "uid-1" || s.AccessToken != "access-1" {
				t.Fatalf("memory session = %+v", s)
			}
			if s, ok := loadSession(t, c); !ok || s.UID != "uid-1" || s.AccessToken != "access-1" || s.RefreshToken != "refresh-1" {
				t.Fatalf("disk session = %+v (exists=%v)", s, ok)
			}
			if !c.LoggedIn() {
				t.Fatal("LoggedIn() = false")
			}
		})
	}
}

func TestAppVersionPicksHighestStableTag(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, []map[string]any{{"name": "v4.9.7"}, {"name": "v4.19.1"}, {"name": "v4.20.0-rc1"}, {"name": "v4.18.8"}, {"name": "latest"}})
	}))
	defer gh.Close()
	c := &Client{AppVersion: "linux-vpn-gtk@4.10.0", GitHubAPI: gh.URL, HTTP: gh.Client(), Store: store.Store{Dir: t.TempDir()}}
	if err := c.upgradeAppVersion(context.Background(), "linux-vpn-gtk@4.10.0"); err != nil {
		t.Fatal(err)
	}
	if v := c.CurrentAppVersion(); v != "linux-vpn-gtk@4.19.1" {
		t.Fatalf("AppVersion = %q, want linux-vpn-gtk@4.19.1", v)
	}
}

func TestDefaultHTTPClientHasTimeout(t *testing.T) {
	c := &Client{}
	if hc := c.httpClient(); hc == http.DefaultClient || hc.Timeout != 30*time.Second {
		t.Fatalf("default client timeout = %v", hc.Timeout)
	}
}
