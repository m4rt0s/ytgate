// Package proton talks to the Proton VPN API: session handling, token refresh
// and app-version upgrades. Login lives in auth.go.
package proton

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ytgate/internal/store"
)

const (
	DefaultBaseURL   = "https://vpn-api.proton.me"
	DefaultGitHubAPI = "https://api.github.com"

	sessionFile    = "session.json"
	appVersionFile = "appversion.json"

	codeOK            = 1000
	codeOKMulti       = 1001
	codeAppVersionBad = 5003
	codeHumanVerify   = 9001
)

var (
	ErrSessionExpired    = errors.New("proton: session expired")
	ErrHumanVerification = errors.New("proton: human verification required")
	Err2FARequired       = errors.New("proton: two-factor code required")
)

// APIError is a non-success Proton response. Code is the API code from the
// JSON envelope, or the HTTP status when the body carried none.
type APIError struct {
	Code    int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("proton: api error %d: %s", e.Code, e.Message)
}

// Session holds the API tokens. It is persisted in session.json; the password
// is never part of it.
type Session struct {
	UID, AccessToken, RefreshToken, Username string
	// TwoFactorPending marks a partial session from /auth/v4 that still needs
	// Submit2FA before it can be used.
	TwoFactorPending bool `json:",omitempty"`
}

// Client is safe for concurrent use. Set the exported fields before the first
// call, then call Init.
type Client struct {
	BaseURL    string // default DefaultBaseURL
	AppVersion string // x-pm-appversion, e.g. linux-vpn-gtk@4.19.1
	GitHubAPI  string // default DefaultGitHubAPI
	HTTP       *http.Client
	Store      store.Store

	mu      sync.RWMutex // guards session and AppVersion after Init
	session *Session

	refreshMu sync.Mutex // serializes token refreshes
	versionMu sync.Mutex // serializes app-version upgrades
	keysMu    sync.Mutex // serializes keys.json load/generate/renew (keys.go)
}

type appVersionDoc struct{ AppVersion string }

// Init loads the persisted session and app version. A stored app version
// (discovered after a 5003) takes precedence over the configured default.
func (c *Client) Init() error {
	var s Session
	if err := c.Store.Load(sessionFile, &s); err != nil {
		return err
	}
	var av appVersionDoc
	if err := c.Store.Load(appVersionFile, &av); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.AccessToken != "" {
		c.session = &s
	} else {
		c.session = nil
	}
	if av.AppVersion != "" {
		c.AppVersion = av.AppVersion
	}
	return nil
}

// LoggedIn reports whether there is a usable (fully authenticated) session.
func (c *Client) LoggedIn() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.session != nil && c.session.AccessToken != "" && !c.session.TwoFactorPending
}

// CurrentAppVersion returns the x-pm-appversion value in use.
func (c *Client) CurrentAppVersion() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.AppVersion
}

// Do performs an authenticated API call. in (if non-nil) is sent as JSON and
// the response is decoded into out (if non-nil). A 401 triggers one token
// refresh and retry; Code 5003 triggers one app-version upgrade and retry.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	return c.do(ctx, method, path, in, out, nil)
}

// errUnauthorized marks an HTTP 401 inside the package.
var errUnauthorized = errors.New("proton: unauthorized")

// noAuth makes do send no x-pm-uid/Authorization headers.
var noAuth = &Session{}

// do sends a request. With fixed == nil it uses the current session and
// refreshes it on 401; otherwise it uses fixed as-is (noAuth for none) and a
// 401 is returned as an APIError. Both modes upgrade the app version on 5003.
func (c *Client) do(ctx context.Context, method, path string, in, out any, fixed *Session) error {
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = b
	}
	refreshed, upgraded := false, false
	for {
		auth := fixed == nil
		sess := fixed
		if auth {
			sess = c.currentSession()
		}
		usedVersion := c.CurrentAppVersion()
		_, err := c.send(ctx, method, path, body, out, sess)
		switch {
		case errors.Is(err, errUnauthorized) && auth && !refreshed:
			if sess == nil {
				return ErrSessionExpired
			}
			if err := c.refresh(ctx, sess); err != nil {
				return err
			}
			refreshed = true
		case errors.Is(err, errUnauthorized) && auth:
			return ErrSessionExpired
		case errors.Is(err, errUnauthorized):
			return &APIError{Code: http.StatusUnauthorized, Message: http.StatusText(http.StatusUnauthorized)}
		case isCode(err, codeAppVersionBad) && !upgraded:
			if uerr := c.upgradeAppVersion(ctx, usedVersion); uerr != nil {
				return fmt.Errorf("%w (app version upgrade failed: %v)", err, uerr)
			}
			upgraded = true
		default:
			return err
		}
	}
}

func (c *Client) currentSession() *Session {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.session == nil {
		return nil
	}
	s := *c.session
	return &s
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return defaultHTTP
}

var defaultHTTP = &http.Client{Timeout: 30 * time.Second}

func (c *Client) baseURL() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return DefaultBaseURL
}

func userAgent(appVersion string) string {
	v := appVersion
	if i := strings.LastIndexByte(v, '@'); i >= 0 {
		v = v[i+1:]
	}
	return "ProtonVPN/" + v + " (Linux; ytgate)"
}

// send performs one HTTP round trip. sess (may be nil) supplies x-pm-uid and,
// if it has an access token, the Authorization header. It returns the HTTP
// status (0 on transport errors).
func (c *Client) send(ctx context.Context, method, path string, body []byte, out any, sess *Session) (int, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL()+path, rd)
	if err != nil {
		return 0, err
	}
	av := c.CurrentAppVersion()
	req.Header.Set("x-pm-appversion", av)
	req.Header.Set("User-Agent", userAgent(av))
	req.Header.Set("Accept", "application/vnd.protonmail.v1+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if sess != nil {
		if sess.UID != "" {
			req.Header.Set("x-pm-uid", sess.UID)
		}
		if sess.AccessToken != "" {
			req.Header.Set("Authorization", "Bearer "+sess.AccessToken)
		}
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return resp.StatusCode, errUnauthorized
	}

	var env struct {
		Code  int
		Error string
	}
	jsonErr := json.Unmarshal(raw, &env)
	if jsonErr != nil || env.Code == 0 {
		if resp.StatusCode/100 != 2 {
			return resp.StatusCode, &APIError{Code: resp.StatusCode, Message: http.StatusText(resp.StatusCode)}
		}
		if jsonErr != nil && out != nil {
			return resp.StatusCode, fmt.Errorf("proton: decode %s: %w", path, jsonErr)
		}
	} else if env.Code != codeOK && env.Code != codeOKMulti {
		if env.Code == codeHumanVerify {
			return resp.StatusCode, ErrHumanVerification
		}
		return resp.StatusCode, &APIError{Code: env.Code, Message: env.Error}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("proton: decode %s: %w", path, err)
		}
	}
	return resp.StatusCode, nil
}

func isCode(err error, code int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Code == code
}

// refresh renews the tokens of the session a request failed with (used). If
// the current session is no longer used (another goroutine refreshed, or the
// user logged in or out meanwhile), nothing is sent and the caller retries with
// whatever is current. Results are applied with a compare-and-swap, so a slow
// refresh never overwrites or deletes a newer session.
func (c *Client) refresh(ctx context.Context, used *Session) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	sess := c.currentSession()
	if sess == nil {
		return ErrSessionExpired
	}
	if !sameSession(sess, used) {
		return nil
	}
	in := map[string]string{
		"UID":          sess.UID,
		"RefreshToken": sess.RefreshToken,
		"ResponseType": "token",
		"GrantType":    "refresh_token",
		"RedirectURI":  "https://protonmail.com",
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	var out struct{ UID, AccessToken, RefreshToken string }
	// Only x-pm-uid is sent: the access token is the thing being replaced.
	status, err := c.send(ctx, "POST", "/auth/v4/refresh", body, &out, &Session{UID: sess.UID})
	if err != nil {
		if isCode(err, codeAppVersionBad) {
			return fmt.Errorf("proton: refresh: %w", err)
		}
		if status == 400 || status == 401 || status == 422 || isCode(err, 10013) || isCode(err, 10002) {
			ok, rerr := c.replaceSession(sess, nil)
			if !ok {
				return nil // replaced meanwhile; retry with the new session
			}
			if rerr != nil {
				return fmt.Errorf("%w (removing session: %v)", ErrSessionExpired, rerr)
			}
			return ErrSessionExpired
		}
		return fmt.Errorf("proton: refresh: %w", err)
	}
	if out.AccessToken == "" || out.RefreshToken == "" {
		return errors.New("proton: refresh: response without tokens")
	}
	next := *sess
	next.AccessToken, next.RefreshToken = out.AccessToken, out.RefreshToken
	if out.UID != "" {
		next.UID = out.UID
	}
	_, err = c.replaceSession(sess, &next)
	return err
}

func sameSession(a, b *Session) bool {
	return a != nil && b != nil && a.UID == b.UID && a.AccessToken == b.AccessToken
}

// setSession makes s current and persists it. Memory and disk are updated
// under the same lock so concurrent writers land on disk in memory order. On a
// store error the in-memory session is still updated.
func (c *Client) setSession(s *Session) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storeLocked(s)
}

// clearSession forgets the session in memory and on disk.
func (c *Client) clearSession() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storeLocked(nil)
}

// replaceSession sets next (nil clears) only if the current session is still
// expect (same UID and access token). ok reports whether the swap happened.
func (c *Client) replaceSession(expect, next *Session) (ok bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameSession(c.session, expect) {
		return false, nil
	}
	return true, c.storeLocked(next)
}

func (c *Client) storeLocked(s *Session) error {
	c.session = s
	if s != nil {
		return c.Store.Save(sessionFile, s)
	}
	err := os.Remove(filepath.Join(c.Store.Dir, sessionFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// upgradeAppVersion asks GitHub for the highest stable proton-vpn-gtk-app tag,
// adopts it as x-pm-appversion and persists it. used is the version the
// rejected request carried; if another goroutine already moved past it,
// nothing is done.
func (c *Client) upgradeAppVersion(ctx context.Context, used string) error {
	c.versionMu.Lock()
	defer c.versionMu.Unlock()
	if c.CurrentAppVersion() != used {
		return nil
	}

	base := c.GitHubAPI
	if base == "" {
		base = DefaultGitHubAPI
	}
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(base, "/")+"/repos/ProtonVPN/proton-vpn-gtk-app/tags?per_page=100", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ytgate")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("github tags: HTTP %d", resp.StatusCode)
	}
	var tags []struct{ Name string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tags); err != nil {
		return fmt.Errorf("github tags: %w", err)
	}
	var best []int
	ver := ""
	for _, t := range tags {
		if v, ok := parseStableVersion(t.Name); ok && newer(v, best) {
			best, ver = v, strings.TrimPrefix(t.Name, "v")
		}
	}
	if ver == "" {
		return errors.New("github tags: no stable version found")
	}

	c.mu.Lock()
	prefix := "linux-vpn-gtk"
	if i := strings.LastIndexByte(c.AppVersion, '@'); i > 0 {
		prefix = c.AppVersion[:i]
	}
	c.AppVersion = prefix + "@" + ver
	av := c.AppVersion
	c.mu.Unlock()
	return c.Store.Save(appVersionFile, appVersionDoc{AppVersion: av})
}

// parseStableVersion accepts "vX.Y.Z" or "X.Y.Z" with numeric parts only, so
// pre-releases such as 4.20.0-rc1 are rejected.
func parseStableVersion(tag string) ([]int, bool) {
	parts := strings.Split(strings.TrimPrefix(tag, "v"), ".")
	if len(parts) != 3 {
		return nil, false
	}
	v := make([]int, 3)
	for i, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return nil, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		v[i] = n
	}
	return v, true
}

func newer(a, b []int) bool {
	if b == nil {
		return true
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}
