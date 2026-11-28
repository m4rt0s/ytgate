package proton

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// Vector computed offline with Python (cryptography): clamp(sha512(seed)[:32])
// for seed 0x01..0x20, cross-checked by deriving the X25519 public key from
// that scalar and comparing it with the Montgomery form (1+y)/(1-y) of the
// Ed25519 public key.
func TestX25519MatchesNaCl(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	k := Keys{Ed25519: ed25519.NewKeyFromSeed(seed)}
	const want = "cHiPGgzqABomMdrl0F29BiAI1bMPULnim+sqeCIokEQ="
	if got := k.WGPrivateKey(); got != want {
		t.Fatalf("WGPrivateKey = %s, want %s", got, want)
	}
}

func TestPublicPEM(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	blk, _ := pem.Decode([]byte(Keys{Ed25519: priv}.PublicPEM()))
	if blk == nil || blk.Type != "PUBLIC KEY" {
		t.Fatalf("bad PEM: %v", blk)
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil || !bytes.Equal(pub.(ed25519.PublicKey), priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("PEM does not hold the public key: %v", err)
	}
}

func TestEnsureCertRenews(t *testing.T) {
	var bodies []map[string]any
	var expires int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/vpn/v1/certificate" || r.Method != "POST" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		writeJSON(w, 200, map[string]any{"Code": 1000, "Certificate": "CERT-PEM", "ExpirationTime": expires})
	}))
	defer srv.Close()
	c := newClient(t, srv)
	ctx := context.Background()

	// First call: no key, no cert -> generates and requests.
	expires = time.Now().Add(7 * 24 * time.Hour).Unix()
	k1, err := c.EnsureCert(ctx)
	if err != nil || len(bodies) != 1 || k1.Certificate != "CERT-PEM" {
		t.Fatalf("first: err=%v requests=%d cert=%q", err, len(bodies), k1.Certificate)
	}
	b := bodies[0]
	if b["Duration"] != "10080 min" || b["ClientPublicKey"] != k1.PublicPEM() {
		t.Fatalf("bad request: %v", b)
	}
	wantFeat := map[string]any{"NetShieldLevel": float64(0), "SplitTCP": false, "RandomNAT": false, "PortForwarding": false}
	if !reflect.DeepEqual(b["Features"], wantFeat) {
		t.Fatalf("Features = %v", b["Features"])
	}

	// 48 h left -> no request, same key.
	saveExp := func(d time.Duration) {
		var doc keysDoc
		c.Store.Load(keysFile, &doc)
		doc.ExpirationTime = time.Now().Add(d).Unix()
		c.Store.Save(keysFile, doc)
	}
	saveExp(48 * time.Hour)
	k2, err := c.EnsureCert(ctx)
	if err != nil || len(bodies) != 1 || !bytes.Equal(k2.Ed25519, k1.Ed25519) {
		t.Fatalf("48h: err=%v requests=%d", err, len(bodies))
	}

	// 23 h left -> renews, key unchanged, new expiry persisted.
	saveExp(23 * time.Hour)
	expires = time.Now().Add(7 * 24 * time.Hour).Unix()
	k3, err := c.EnsureCert(ctx)
	if err != nil || len(bodies) != 2 || !bytes.Equal(k3.Ed25519, k1.Ed25519) {
		t.Fatalf("23h: err=%v requests=%d", err, len(bodies))
	}
	if k3.CertExpires.Unix() != expires {
		t.Fatalf("CertExpires = %v", k3.CertExpires)
	}
	if fi, err := os.Stat(filepath.Join(c.Store.Dir, keysFile)); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("keys.json perms: %v %v", fi, err)
	}
}

func TestEnsureCertFailureKeepsKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"Code": 2000, "Error": "nope"})
	}))
	defer srv.Close()
	c := newClient(t, srv)
	k, err := c.EnsureCert(context.Background())
	if err == nil || len(k.Ed25519) == 0 {
		t.Fatalf("want error with key, got %v / %d", err, len(k.Ed25519))
	}
	// the generated key is persisted, so a restart reuses it
	var doc keysDoc
	c.Store.Load(keysFile, &doc)
	if doc.Seed == "" {
		t.Fatal("seed not persisted")
	}
}
