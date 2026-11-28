package proton

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"

	srp "github.com/ProtonMail/go-srp"
)

const srpBits = 2048

// Login authenticates with SRP. The password is only used in memory to
// compute the proofs. If the account has 2FA, a partial session is saved and
// Err2FARequired is returned; finish with Submit2FA. The SRP exchange runs
// inside a fresh unauthenticated session (POST /auth/v4/sessions), as current
// Proton clients do. Any previous session stays in place until login succeeds.
func (c *Client) Login(ctx context.Context, username, password string) error {
	var anon struct{ UID, AccessToken, RefreshToken string }
	if err := c.do(ctx, "POST", "/auth/v4/sessions", struct{}{}, &anon, noAuth); err != nil {
		return err
	}
	if anon.UID == "" || anon.AccessToken == "" {
		return errors.New("proton: unauthenticated session without tokens")
	}
	unauth := &Session{UID: anon.UID, AccessToken: anon.AccessToken}

	var info struct {
		Version                                    int
		Modulus, ServerEphemeral, Salt, SRPSession string
	}
	if err := c.do(ctx, "POST", "/auth/v4/info", map[string]string{"Username": username}, &info, unauth); err != nil {
		return err
	}

	auth, err := srp.NewAuth(info.Version, username, []byte(password), info.Salt, info.Modulus, info.ServerEphemeral)
	if err != nil {
		return fmt.Errorf("proton: srp: %w", err)
	}
	proofs, err := auth.GenerateProofs(srpBits)
	if err != nil {
		return fmt.Errorf("proton: srp proofs: %w", err)
	}

	var res struct {
		UID, AccessToken, RefreshToken, ServerProof string
		TwoFA                                       struct{ Enabled int } `json:"2FA"`
	}
	in := map[string]string{
		"Username":        username,
		"ClientEphemeral": base64.StdEncoding.EncodeToString(proofs.ClientEphemeral),
		"ClientProof":     base64.StdEncoding.EncodeToString(proofs.ClientProof),
		"SRPSession":      info.SRPSession,
	}
	if err := c.do(ctx, "POST", "/auth/v4", in, &res, unauth); err != nil {
		return err
	}

	serverProof, err := base64.StdEncoding.DecodeString(res.ServerProof)
	if err != nil || len(serverProof) == 0 || subtle.ConstantTimeCompare(serverProof, proofs.ExpectedServerProof) != 1 {
		return errors.New("proton: invalid server proof")
	}
	if res.UID == "" || res.AccessToken == "" || res.RefreshToken == "" {
		return errors.New("proton: login response without tokens")
	}

	sess := &Session{
		UID:              res.UID,
		AccessToken:      res.AccessToken,
		RefreshToken:     res.RefreshToken,
		Username:         username,
		TwoFactorPending: res.TwoFA.Enabled != 0,
	}
	if err := c.setSession(sess); err != nil {
		return err
	}
	if sess.TwoFactorPending {
		return Err2FARequired
	}
	return nil
}

// Submit2FA completes a login that returned Err2FARequired.
func (c *Client) Submit2FA(ctx context.Context, code string) error {
	sess := c.currentSession()
	if sess == nil {
		return ErrSessionExpired
	}
	if !sess.TwoFactorPending {
		return errors.New("proton: no two-factor login pending")
	}
	if err := c.Do(ctx, "POST", "/auth/v4/2fa", map[string]string{"TwoFactorCode": code}, nil); err != nil {
		return err
	}
	// Re-read: a refresh during the call may have replaced the tokens (same
	// UID). A different UID means a new login replaced this one meanwhile.
	cur := c.currentSession()
	if cur == nil || cur.UID != sess.UID || !cur.TwoFactorPending {
		return errSessionReplaced
	}
	next := *cur
	next.TwoFactorPending = false
	ok, err := c.replaceSession(cur, &next)
	if !ok {
		return errSessionReplaced
	}
	return err
}

var errSessionReplaced = errors.New("proton: session changed during the request")

// Logout revokes the session on the server and always forgets it locally,
// even when the server call fails (the error is still returned).
// A session that replaced this one during the call (a new login) is kept.
func (c *Client) Logout(ctx context.Context) error {
	sess := c.currentSession()
	if sess == nil {
		return c.clearSession()
	}
	remoteErr := c.Do(ctx, "DELETE", "/auth/v4", nil, nil)
	if errors.Is(remoteErr, ErrSessionExpired) {
		remoteErr = nil
	}
	// Forget the session we revoked, or its refreshed successor (same UID).
	cur := c.currentSession()
	if cur != nil && cur.UID == sess.UID {
		if _, err := c.replaceSession(cur, nil); err != nil {
			return err
		}
	}
	return remoteErr
}
