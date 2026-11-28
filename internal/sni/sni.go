// Package sni extracts the destination hostname from the first bytes of a
// client connection (TLS SNI or HTTP Host) so the proxy can decide where to
// send it. Every function returns all bytes it consumed so the caller can
// replay them upstream unchanged.
package sni

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
)

const (
	maxRecord  = 16384 // max TLS record plaintext length
	maxHeaders = 8192  // max HTTP request head we are willing to buffer
)

var (
	errNotTLS    = errors.New("sni: not a TLS handshake record")
	errMalformed = errors.New("sni: malformed ClientHello")
	errNoSNI     = errors.New("sni: no server_name in ClientHello")
)

// ReadServerName reads one TLS record (header plus exactly its declared
// length) and returns the SNI of the ClientHello it contains. consumed holds
// every byte read from r, also on error. A ClientHello fragmented over
// several TLS records is rejected.
func ReadServerName(r io.Reader) (name string, consumed []byte, err error) {
	hdr := make([]byte, 5)
	n, err := io.ReadFull(r, hdr)
	consumed = hdr[:n]
	if err != nil {
		return "", consumed, err
	}
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		return "", consumed, errNotTLS
	}
	length := int(hdr[3])<<8 | int(hdr[4])
	if length == 0 || length > maxRecord {
		return "", consumed, errMalformed
	}
	buf := make([]byte, 5+length)
	copy(buf, hdr)
	m, err := io.ReadFull(r, buf[5:])
	consumed = buf[:5+m]
	if err != nil {
		return "", consumed, err
	}
	name, err = parseClientHello(buf[5:])
	return name, consumed, err
}

// reader is a bounds-checked cursor; any over-read sets bad.
type reader struct {
	b   []byte
	bad bool
}

func (c *reader) take(n int) []byte {
	if c.bad || n < 0 || n > len(c.b) {
		c.bad = true
		return nil
	}
	out := c.b[:n]
	c.b = c.b[n:]
	return out
}

func (c *reader) u8() int {
	b := c.take(1)
	if b == nil {
		return 0
	}
	return int(b[0])
}

func (c *reader) u16() int {
	b := c.take(2)
	if b == nil {
		return 0
	}
	return int(b[0])<<8 | int(b[1])
}

func (c *reader) u24() int {
	b := c.take(3)
	if b == nil {
		return 0
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}

func parseClientHello(rec []byte) (string, error) {
	c := &reader{b: rec}
	if c.u8() != 1 { // handshake type client_hello
		return "", errMalformed
	}
	hl := c.u24()
	body := c.take(hl)
	if c.bad {
		return "", errMalformed // hello spans several records
	}
	c = &reader{b: body}
	c.take(2 + 32)  // legacy_version + random
	c.take(c.u8())  // session_id
	c.take(c.u16()) // cipher_suites
	c.take(c.u8())  // compression_methods
	if c.bad {
		return "", errMalformed
	}
	if len(c.b) == 0 {
		return "", errNoSNI
	}
	exts := &reader{b: c.take(c.u16())}
	if c.bad {
		return "", errMalformed
	}
	for len(exts.b) > 0 {
		typ := exts.u16()
		data := exts.take(exts.u16())
		if exts.bad {
			return "", errMalformed
		}
		if typ != 0 { // server_name
			continue
		}
		l := &reader{b: data}
		list := &reader{b: l.take(l.u16())}
		for len(list.b) > 0 {
			nameType := list.u8()
			host := list.take(list.u16())
			if list.bad {
				return "", errMalformed
			}
			if nameType == 0 && len(host) > 0 {
				return string(host), nil
			}
		}
		return "", errNoSNI
	}
	return "", errNoSNI
}

// ReadHost reads an HTTP request head up to the blank line (max 8 KB) and
// returns the Host header without port. consumed holds every byte read, also
// on error, and may extend slightly past the blank line.
func ReadHost(r io.Reader) (host string, consumed []byte, err error) {
	buf := make([]byte, 0, 1024)
	chunk := make([]byte, 1024)
	for {
		if len(buf) >= maxHeaders {
			return "", buf, errors.New("sni: HTTP headers too large")
		}
		want := min(len(chunk), maxHeaders-len(buf))
		n, rerr := r.Read(chunk[:want])
		buf = append(buf, chunk[:n]...)
		if end := bytes.Index(buf, []byte("\r\n\r\n")); end >= 0 {
			host, err = hostFromHead(string(buf[:end]))
			return host, buf, err
		}
		if rerr != nil {
			if rerr == io.EOF {
				rerr = io.ErrUnexpectedEOF
			}
			return "", buf, rerr
		}
	}
}

func hostFromHead(head string) (string, error) {
	lines := strings.Split(head, "\r\n")
	for _, ln := range lines[1:] {
		k, v, ok := strings.Cut(ln, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "host") {
			continue
		}
		v = strings.TrimSpace(v)
		if h, _, err := net.SplitHostPort(v); err == nil {
			v = h
		}
		if v == "" {
			break
		}
		return v, nil
	}
	return "", errors.New("sni: no Host header")
}

// Allowed reports whether host equals one of suffixes or is a subdomain of it
// (dot-separated, so notyoutube.com does not match youtube.com), ignoring case.
func Allowed(host string, suffixes []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	for _, s := range suffixes {
		s = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "."))
		if s == "" {
			continue
		}
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}
