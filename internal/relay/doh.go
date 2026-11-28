package relay

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DiscoverName does not exist in real DNS. A Smart DNS resolver answers every
// googlevideo.com name with its relays, so any address returned for it is a
// relay; a resolver that stopped rewriting returns nothing (never Google IPs
// that would send YouTube out directly while looking like a relay).
const DiscoverName = "rr1---sn-ytgate.googlevideo.com."

const dohTimeout = 10 * time.Second

// Discover asks the DoH resolver at dohURL (RFC 8484, GET) for the A records
// of DiscoverName and returns them sorted as answered.
func Discover(ctx context.Context, client *http.Client, dohURL string) ([]string, error) {
	name, err := dnsmessage.NewName(DiscoverName)
	if err != nil {
		return nil, err
	}
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	sep := "?"
	if strings.Contains(dohURL, "?") {
		sep = "&"
	}
	u := dohURL + sep + "dns=" + base64.RawURLEncoding.EncodeToString(wire)

	ctx, cancel := context.WithTimeout(ctx, dohTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return parseA(body)
}

func parseA(body []byte) ([]string, error) {
	var m dnsmessage.Message
	if err := m.Unpack(body); err != nil {
		return nil, fmt.Errorf("doh: %w", err)
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range m.Answers {
		r, ok := a.Body.(*dnsmessage.AResource)
		if !ok {
			continue
		}
		ip := netip.AddrFrom4(r.A)
		if !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		if s := ip.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("doh: no relay addresses (is the Smart DNS profile still rewriting YouTube?)")
	}
	return out, nil
}
