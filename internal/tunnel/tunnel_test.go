package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

// genKey returns a base64 private key and its base64 public key.
func genKey(t *testing.T) (priv, pub string) {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k[:]), base64.StdEncoding.EncodeToString(p)
}

// freeUDPPort finds a UDP port that is currently free on loopback.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return port
}

// pair builds server A (10.9.0.1, listening on a loopback UDP port, serving
// "hola" on TCP 80 inside the tunnel) and client B (10.9.0.2) peered to A.
func pair(t *testing.T) (a, b *Tunnel, aPub string) {
	t.Helper()
	aPriv, aPub := genKey(t)
	bPriv, bPub := genKey(t)
	dns := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9")}

	a, err := New(aPriv, netip.MustParseAddr("10.9.0.1"), dns)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	port := freeUDPPort(t)
	if err := a.SetListenPort(port); err != nil {
		t.Fatal(err)
	}
	// A has no endpoint for B: it learns it from B's handshake.
	if err := a.SetPeer(Peer{PublicKey: bPub, Name: "b"}); err != nil {
		t.Fatal(err)
	}

	b, err = New(bPriv, netip.MustParseAddr("10.9.0.2"), dns)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	// Checked before SetPeer: Up() sends a keepalive that starts a handshake.
	if !b.LastHandshake().IsZero() {
		t.Fatal("LastHandshake should be zero before any peer is set")
	}
	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	if err := b.SetPeer(Peer{PublicKey: aPub, Endpoint: ep, Name: "a"}); err != nil {
		t.Fatal(err)
	}

	ln, err := a.tnet.ListenTCP(&net.TCPAddr{IP: net.IPv4(10, 9, 0, 1), Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hola"))
			c.Close()
		}
	}()
	return a, b, aPub
}

func TestTunnelLoopback(t *testing.T) {
	_, b, _ := pair(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := b.DialContext(ctx, "tcp", "10.9.0.1:80")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "hola" {
		t.Fatalf("got %q, want %q", got, "hola")
	}
	if b.LastHandshake().IsZero() {
		t.Fatal("LastHandshake is zero after traffic")
	}
	rx, tx := b.Bytes()
	if rx <= 0 || tx <= 0 {
		t.Fatalf("Bytes() = rx %d tx %d, want both > 0", rx, tx)
	}
}

func TestSetPeerReplaces(t *testing.T) {
	_, b, aPub := pair(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := b.DialContext(ctx, "tcp", "10.9.0.1:80")
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	c.Close()

	// Same key, endpoint where nobody listens: if the old peer state survived,
	// the session would still work; with replace_peers it must not.
	dead := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freeUDPPort(t)))
	if err := b.SetPeer(Peer{PublicKey: aPub, Endpoint: dead, Name: "dead"}); err != nil {
		t.Fatal(err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	start := time.Now()
	c2, err := b.DialContext(ctx2, "tcp", "10.9.0.1:80")
	if err == nil {
		c2.Close()
		t.Fatal("dial through replaced peer succeeded; old peer still in use")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("dial took %v, want <= 5s", time.Since(start))
	}
}

func TestDownStopsTraffic(t *testing.T) {
	_, b, _ := pair(t)
	if err := b.Down(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	if c, err := b.DialContext(ctx, "tcp", "10.9.0.1:80"); err == nil {
		c.Close()
		t.Fatal("dial succeeded with tunnel down")
	}
}

func TestBadKey(t *testing.T) {
	if _, err := New("not-base64", netip.MustParseAddr("10.2.0.2"), []netip.Addr{netip.MustParseAddr("1.1.1.1")}); err == nil {
		t.Fatal("New accepted an invalid key")
	}
	priv, _ := genKey(t)
	tun, err := New(priv, netip.MustParseAddr("10.2.0.2"), []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if err := tun.SetPeer(Peer{PublicKey: "short"}); err == nil {
		t.Fatal("SetPeer accepted an invalid public key")
	}
	if err := tun.SetPrivateKey("AAAA"); err == nil {
		t.Fatal("SetPrivateKey accepted a short key")
	}
}
