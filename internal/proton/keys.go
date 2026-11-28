package proton

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"time"
)

const (
	keysFile      = "keys.json"
	certDuration  = "10080 min"
	certRenewWhen = 24 * time.Hour
)

// Keys is the client identity: an Ed25519 key (registered with Proton through
// a certificate) from which the WireGuard private key is derived.
type Keys struct {
	Ed25519     ed25519.PrivateKey
	Certificate string // PEM returned by Proton; empty until first issued
	CertExpires time.Time
}

// keysDoc is the keys.json layout.
type keysDoc struct {
	Seed           string // base64 Ed25519 seed
	Certificate    string
	ExpirationTime int64 // unix seconds
}

// WGPrivateKey returns the base64 X25519 private key derived from the Ed25519
// seed: clamp(sha512(seed)[:32]), as crypto_sign_ed25519_sk_to_curve25519.
func (k Keys) WGPrivateKey() string {
	h := sha512.Sum512(k.Ed25519.Seed())
	sk := h[:32]
	sk[0] &= 248
	sk[31] &= 127
	sk[31] |= 64
	return base64.StdEncoding.EncodeToString(sk)
}

// PublicPEM returns the Ed25519 public key as a PEM SubjectPublicKeyInfo.
func (k Keys) PublicPEM() string {
	der, err := x509.MarshalPKIXPublicKey(k.Ed25519.Public())
	if err != nil { // cannot happen for an ed25519 key
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// certFeatures is the exact Features object Proton expects (no extras).
type certFeatures struct {
	NetShieldLevel int
	SplitTCP       bool
	RandomNAT      bool
	PortForwarding bool
}

type certRequest struct {
	ClientPublicKey string
	Duration        string
	Features        certFeatures
}

type certResponse struct {
	Certificate    string
	ExpirationTime int64
}

// EnsureCert loads (or generates, only if none exists) the key from keys.json
// and requests a new certificate when there is none or less than 24 h remain.
// If the request fails the existing keys are still returned together with the
// error; callers can check CertExpires to see whether the old certificate is
// still usable.
func (c *Client) EnsureCert(ctx context.Context) (Keys, error) {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()

	var doc keysDoc
	if err := c.Store.Load(keysFile, &doc); err != nil {
		return Keys{}, err
	}
	var k Keys
	seed, derr := base64.StdEncoding.DecodeString(doc.Seed)
	if doc.Seed == "" || derr != nil || len(seed) != ed25519.SeedSize {
		var err error
		if _, k.Ed25519, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return Keys{}, err
		}
		doc = keysDoc{Seed: base64.StdEncoding.EncodeToString(k.Ed25519.Seed())}
		if err := c.Store.Save(keysFile, doc); err != nil {
			return Keys{}, err
		}
	} else {
		k.Ed25519 = ed25519.NewKeyFromSeed(seed)
		k.Certificate = doc.Certificate
		if doc.ExpirationTime > 0 {
			k.CertExpires = time.Unix(doc.ExpirationTime, 0)
		}
	}

	if k.Certificate != "" && time.Until(k.CertExpires) >= certRenewWhen {
		return k, nil
	}
	var resp certResponse
	req := certRequest{ClientPublicKey: k.PublicPEM(), Duration: certDuration}
	if err := c.Do(ctx, "POST", "/vpn/v1/certificate", req, &resp); err != nil {
		return k, fmt.Errorf("proton: certificate: %w", err)
	}
	if resp.Certificate == "" || resp.ExpirationTime == 0 {
		return k, fmt.Errorf("proton: certificate: incomplete response")
	}
	k.Certificate, k.CertExpires = resp.Certificate, time.Unix(resp.ExpirationTime, 0)
	doc.Certificate, doc.ExpirationTime = k.Certificate, resp.ExpirationTime
	if err := c.Store.Save(keysFile, doc); err != nil {
		return k, err
	}
	return k, nil
}
