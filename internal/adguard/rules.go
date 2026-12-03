// Package adguard keeps the active relay in the user rules of a private
// AdGuard DNS server, so the devices that use that server away from home
// reach YouTube through the same relay as the house.
package adguard

import (
	"net"
	"strings"
)

// The block YTGate owns inside the user rules. Everything outside it is the
// user's and is never touched.
const (
	BeginMarker = "! ytgate:begin"
	EndMarker   = "! ytgate:end"
)

// Block returns the rules that go between the markers: every name the relays
// forward, rewritten to relay. Exact names match only themselves; suffixes
// also match their subdomains. An empty relay gives no rules, so the devices
// resolve the real addresses and leave directly.
func Block(relay string, exact, suffixes []string) []string {
	relay = strings.TrimSpace(relay)
	if relay == "" {
		return nil
	}
	value := relay
	if net.ParseIP(relay) == nil {
		value = "NOERROR;CNAME;" + relay
	}
	out := make([]string, 0, len(exact)+len(suffixes))
	for _, h := range exact {
		out = append(out, "|"+h+"^$dnsrewrite="+value)
	}
	for _, s := range suffixes {
		out = append(out, "||"+s+"^$dnsrewrite="+value)
	}
	return out
}

// Merge returns rules with the YTGate block replaced by block, keeping every
// other rule in place. Without a well-formed block the markers are added at
// the end.
func Merge(rules, block []string) []string {
	rest, at := cut(rules)
	out := make([]string, 0, len(rest)+len(block)+2)
	out = append(out, rest[:at]...)
	out = append(out, BeginMarker)
	out = append(out, block...)
	out = append(out, EndMarker)
	return append(out, rest[at:]...)
}

// Remove returns rules without the YTGate block, markers included.
func Remove(rules []string) []string {
	rest, _ := cut(rules)
	return rest
}

// Relay returns the relay the block in rules points to ("" = empty block or
// no block).
func Relay(rules []string) string {
	b, e := markers(rules)
	if b < 0 {
		return ""
	}
	for _, r := range rules[b+1 : e] {
		if _, v, ok := strings.Cut(r, "$dnsrewrite="); ok {
			return strings.TrimPrefix(v, "NOERROR;CNAME;")
		}
	}
	return ""
}

// cut removes the block and returns the remaining rules and where the block
// was (len(rest) when there was none). A stray marker without its pair is
// dropped on its own, leaving the rules around it alone.
func cut(rules []string) (rest []string, at int) {
	b, e := markers(rules)
	if b >= 0 {
		rest = append(append([]string(nil), rules[:b]...), rules[e+1:]...)
		return rest, b
	}
	for _, r := range rules {
		if t := strings.TrimSpace(r); t != BeginMarker && t != EndMarker {
			rest = append(rest, r)
		}
	}
	return rest, len(rest)
}

// markers returns the indexes of the first begin marker and the end marker
// after it, or -1, -1.
func markers(rules []string) (begin, end int) {
	begin = -1
	for i, r := range rules {
		switch strings.TrimSpace(r) {
		case BeginMarker:
			if begin < 0 {
				begin = i
			}
		case EndMarker:
			if begin >= 0 {
				return begin, i
			}
		}
	}
	return -1, -1
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
