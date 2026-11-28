package sni

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// captureHello runs a TLS client handshake over a pipe and returns the bytes
// of the first flight (the ClientHello record).
func captureHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		_ = tls.Client(c, cfg).Handshake()
		c.Close()
	}()
	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(s, hdr); err != nil {
		t.Fatal(err)
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	body := make([]byte, n)
	if _, err := io.ReadFull(s, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

func helloCfg(name string, curves ...tls.CurveID) *tls.Config {
	return &tls.Config{ServerName: name, CurvePreferences: curves, InsecureSkipVerify: true}
}

func TestReadServerNameRealHello(t *testing.T) {
	hello := captureHello(t, helloCfg("www.youtube.com"))
	// Trailing bytes must remain unread by the parser only if beyond the record.
	name, consumed, err := ReadServerName(bytes.NewReader(hello))
	if err != nil {
		t.Fatal(err)
	}
	if name != "www.youtube.com" {
		t.Fatalf("name = %q", name)
	}
	if len(consumed) < 2 || consumed[0] != 0x16 || consumed[1] != 0x03 {
		t.Fatalf("consumed prefix = % x", consumed[:2])
	}
	if !bytes.Equal(consumed, hello) {
		t.Fatal("consumed differs from bytes sent")
	}
}

func TestReadServerNameSplit(t *testing.T) {
	hello := captureHello(t, helloCfg("www.youtube.com"))
	name, consumed, err := ReadServerName(iotest.OneByteReader(bytes.NewReader(hello)))
	if err != nil || name != "www.youtube.com" || !bytes.Equal(consumed, hello) {
		t.Fatalf("name=%q err=%v equal=%v", name, err, bytes.Equal(consumed, hello))
	}
}

func TestReadServerNameLarge(t *testing.T) {
	hello := captureHello(t, helloCfg("rr1---sn-x.googlevideo.com", tls.X25519MLKEM768))
	if len(hello) < 1200 {
		t.Fatalf("hello only %d bytes, expected post-quantum size", len(hello))
	}
	for _, r := range []io.Reader{bytes.NewReader(hello), iotest.OneByteReader(bytes.NewReader(hello))} {
		name, consumed, err := ReadServerName(r)
		if err != nil || name != "rr1---sn-x.googlevideo.com" || !bytes.Equal(consumed, hello) {
			t.Fatalf("name=%q err=%v", name, err)
		}
	}
}

func TestReadServerNameDoesNotOverread(t *testing.T) {
	hello := captureHello(t, helloCfg("youtube.com"))
	r := bytes.NewReader(append(append([]byte{}, hello...), "EXTRA"...))
	_, consumed, err := ReadServerName(r)
	if err != nil || len(consumed) != len(hello) {
		t.Fatalf("err=%v consumed=%d want %d", err, len(consumed), len(hello))
	}
}

func TestReadServerNameNotTLS(t *testing.T) {
	_, consumed, err := ReadServerName(strings.NewReader("GET / HTTP/1.1\r\n\r\n"))
	if err == nil {
		t.Fatal("expected error")
	}
	if len(consumed) == 0 {
		t.Fatal("consumed bytes must still be returned on error")
	}
}

func TestReadServerNameNoSNI(t *testing.T) {
	hello := captureHello(t, &tls.Config{InsecureSkipVerify: true}) // no ServerName
	if _, _, err := ReadServerName(bytes.NewReader(hello)); err == nil {
		t.Fatal("expected error for hello without SNI")
	}
}

func TestReadServerNameTruncated(t *testing.T) {
	hello := captureHello(t, helloCfg("youtube.com"))
	if _, _, err := ReadServerName(bytes.NewReader(hello[:len(hello)/2])); err == nil {
		t.Fatal("expected error")
	}
}

func TestReadHost(t *testing.T) {
	host, consumed, err := ReadHost(strings.NewReader("GET / HTTP/1.1\r\nHost: youtube.com:80\r\n\r\n"))
	if err != nil || host != "youtube.com" {
		t.Fatalf("host=%q err=%v", host, err)
	}
	if string(consumed) != "GET / HTTP/1.1\r\nHost: youtube.com:80\r\n\r\n" {
		t.Fatalf("consumed=%q", consumed)
	}
}

func TestReadHostCaseAndNoPort(t *testing.T) {
	host, _, err := ReadHost(iotest.OneByteReader(strings.NewReader("GET / HTTP/1.1\r\nuser-agent: x\r\nHOST: www.YouTube.com\r\n\r\n")))
	if err != nil || host != "www.YouTube.com" {
		t.Fatalf("host=%q err=%v", host, err)
	}
}

func TestReadHostErrors(t *testing.T) {
	if _, _, err := ReadHost(strings.NewReader("GET / HTTP/1.1\r\nX: y\r\n\r\n")); err == nil {
		t.Fatal("expected error: no Host")
	}
	big := "GET / HTTP/1.1\r\nX: " + strings.Repeat("a", 9000)
	if _, _, err := ReadHost(strings.NewReader(big)); err == nil {
		t.Fatal("expected error: too large")
	}
	if _, _, err := ReadHost(strings.NewReader("GET / HTTP/1.1\r\nHost: a")); err == nil {
		t.Fatal("expected error: EOF before end of headers")
	}
}

func TestAllowed(t *testing.T) {
	suf := []string{"youtube.com", "googlevideo.com", "ytimg.com"}
	for h, want := range map[string]bool{
		"youtube.com":                true,
		"WWW.YouTube.com":            true,
		"m.youtube.com":              true,
		"rr1---sn-x.googlevideo.com": true,
		"notyoutube.com":             false,
		"youtube.com.evil.net":       false,
		"google.com":                 false,
		"":                           false,
	} {
		if got := Allowed(h, suf); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", h, got, want)
		}
	}
}
