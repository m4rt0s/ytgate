// Package tunnel runs a userspace WireGuard client (wireguard-go on top of a
// gVisor netstack) so upstream connections leave only through the VPN, with no
// OS tun device and no NET_ADMIN.
package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// MTU used for the tunnel interface.
const MTU = 1420

// Peer is the remote WireGuard server.
type Peer struct {
	PublicKey string         // base64, as the provider publishes it
	Endpoint  netip.AddrPort // zero value: no endpoint (learned from handshakes)
	Name      string
}

// Tunnel is a WireGuard device whose only network is an in-process netstack.
type Tunnel struct {
	dev  *device.Device
	tnet *netstack.Net
}

// New creates the netstack and the device with the given private key and
// tunnel address; dns are the resolvers used for hostnames (port 53). The
// device stays down and has no peer until SetPeer.
func New(privateKey string, address netip.Addr, dns []netip.Addr) (*Tunnel, error) {
	keyHex, err := keyToHex(privateKey)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{address}, dns, MTU)
	if err != nil {
		return nil, fmt.Errorf("netstack: %w", err)
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet("private_key=" + keyHex + "\n"); err != nil {
		dev.Close()
		return nil, fmt.Errorf("set private key: %w", err)
	}
	return &Tunnel{dev: dev, tnet: tnet}, nil
}

// SetPrivateKey replaces the device's private key.
func (t *Tunnel) SetPrivateKey(key string) error {
	keyHex, err := keyToHex(key)
	if err != nil {
		return fmt.Errorf("private key: %w", err)
	}
	return t.dev.IpcSet("private_key=" + keyHex + "\n")
}

// SetListenPort fixes the local UDP port (default: ephemeral).
func (t *Tunnel) SetListenPort(port int) error {
	return t.dev.IpcSet("listen_port=" + strconv.Itoa(port) + "\n")
}

// SetPeer replaces any existing peer with p and brings the device up.
func (t *Tunnel) SetPeer(p Peer) error {
	pubHex, err := keyToHex(p.PublicKey)
	if err != nil {
		return fmt.Errorf("peer %q public key: %w", p.Name, err)
	}
	var b strings.Builder
	b.WriteString("replace_peers=true\n")
	b.WriteString("public_key=" + pubHex + "\n")
	if p.Endpoint.IsValid() {
		b.WriteString("endpoint=" + p.Endpoint.String() + "\n")
	}
	b.WriteString("persistent_keepalive_interval=25\n")
	b.WriteString("replace_allowed_ips=true\n")
	b.WriteString("allowed_ip=0.0.0.0/0\n")
	if err := t.dev.IpcSet(b.String()); err != nil {
		return fmt.Errorf("configure peer %q: %w", p.Name, err)
	}
	return t.dev.Up()
}

// Down stops the device. The peer config may remain; the next SetPeer
// replaces it and brings the device back up.
func (t *Tunnel) Down() error {
	return t.dev.Down()
}

// DialContext connects through the tunnel. Hostnames are resolved with the
// tunnel DNS; IP literals are dialed directly. Only TCP over IPv4 is used.
func (t *Tunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4":
	default:
		return nil, fmt.Errorf("tunnel: unsupported network %q", network)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("tunnel: bad port %q", portStr)
	}

	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else {
		names, err := t.tnet.LookupContextHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("tunnel: resolve %s: %w", host, err)
		}
		for _, n := range names {
			if ip, err := netip.ParseAddr(n); err == nil && ip.Unmap().Is4() {
				ips = append(ips, ip.Unmap())
			}
		}
	}
	if len(ips) == 0 || !ips[0].Is4() { // the tunnel has no IPv6
		return nil, fmt.Errorf("tunnel: no IPv4 address for %s", host)
	}

	var errs []error
	for _, ip := range ips {
		c, err := t.tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip, uint16(port)))
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("tunnel: dial %s: %w", addr, errors.Join(errs...))
}

// LastHandshake returns the time of the latest handshake, or zero if none.
func (t *Tunnel) LastHandshake() time.Time {
	var sec, nsec int64
	t.ipcGet(func(k string, v int64) {
		switch k {
		case "last_handshake_time_sec":
			sec = v
		case "last_handshake_time_nsec":
			nsec = v
		}
	})
	if sec == 0 && nsec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

// Bytes returns the bytes received and sent through the tunnel.
func (t *Tunnel) Bytes() (rx, tx int64) {
	t.ipcGet(func(k string, v int64) {
		switch k {
		case "rx_bytes":
			rx += v
		case "tx_bytes":
			tx += v
		}
	})
	return rx, tx
}

// Close tears down the device and the netstack.
func (t *Tunnel) Close() {
	t.dev.Close()
}

// ipcGet calls fn for every numeric key=value line of the device state.
func (t *Tunnel) ipcGet(fn func(key string, v int64)) {
	s, err := t.dev.IpcGet()
	if err != nil {
		return
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			fn(k, n)
		}
	}
}

// keyToHex converts a base64 WireGuard key to the hex form the UAPI expects.
func keyToHex(key string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("key is %d bytes, want 32", len(raw))
	}
	return hex.EncodeToString(raw), nil
}
