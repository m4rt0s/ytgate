// Package router decides, per new proxied connection, whether it leaves
// through the WireGuard tunnel or directly, and falls back to direct when the
// tunnel is unhealthy.
package router

import (
	"context"
	"log"
	"net"
	"sync"
	"time"

	"ytgate/internal/proxy"
	"ytgate/internal/stats"
	"ytgate/internal/store"
	"ytgate/internal/tunnel"
)

const (
	connectTimeout    = 15 * time.Second      // connecting without a healthy tunnel → fallback
	handshakeMaxAge   = 180 * time.Second     // older handshake → tunnel considered down
	retryInterval     = 30 * time.Second      // SetPeer retry period while in fallback
	probeTimeout      = 8 * time.Second       // netstack DNS waits 5 s per try
	probeAddr         = "www.youtube.com:443" // exercises tunnel DNS and TCP to YouTube
	maxProbeFailures  = 2
	minProbeSuccesses = 3 // consecutive, fallback → connected (each switch kills all streams)
	directDialTimeout = 10 * time.Second
	desiredFile       = "desired.json"
)

type TunnelLike interface {
	SetPeer(tunnel.Peer) error
	Down() error
	DialContext(context.Context, string, string) (net.Conn, error)
	LastHandshake() time.Time
}

type State string

const (
	StateConnected    State = "connected"
	StateConnecting   State = "connecting"
	StateFallback     State = "fallback"     // tunnel down, egress direct
	StateDisconnected State = "disconnected" // direct by user choice
	StateStandby      State = "standby"      // tunnel down while a relay carries YouTube; still wanted
)

type Status struct {
	State         State
	Peer          tunnel.Peer
	Since         time.Time // last state change
	LastHandshake time.Time
}

// Desired is the user's chosen mode, restored at startup.
type Desired struct {
	On     bool
	Server string
}

type Router struct {
	t        TunnelLike
	direct   func(ctx context.Context, network, addr string) (net.Conn, error)
	onSwitch func()
	now      func() time.Time
	st       store.Store

	mu          sync.Mutex
	state       State
	peer        tunnel.Peer
	since       time.Time
	connectedAt time.Time // last Connect
	setPeerAt   time.Time // last SetPeer (Connect or fallback retry)
	probeFails  int
	probeOKs    int    // consecutive probe successes while in fallback
	gen         uint64 // bumped on every SetPeer/Down; stale probe results are dropped
}

// New returns a disconnected router. onSwitch is called (outside the lock,
// after the change) whenever the egress path changes between tunnel and direct.
func New(t TunnelLike, direct func(ctx context.Context, network, addr string) (net.Conn, error), onSwitch func(), now func() time.Time, st store.Store) *Router {
	return &Router{t: t, direct: direct, onSwitch: onSwitch, now: now, st: st, state: StateDisconnected, since: now()}
}

// LoadDesired returns the persisted mode (zero value if never saved).
func (r *Router) LoadDesired() (Desired, error) {
	var d Desired
	err := r.st.Load(desiredFile, &d)
	return d, err
}

// Connect points the tunnel at p and starts health checking. If SetPeer fails
// the router goes to fallback (retrying every 30 s) and returns the error.
func (r *Router) Connect(p tunnel.Peer) error {
	r.mu.Lock()
	wasTunnel := r.state == StateConnected
	err := r.t.SetPeer(p)
	now := r.now()
	r.peer = p
	r.connectedAt, r.setPeerAt = now, now
	r.probeFails, r.probeOKs = 0, 0
	r.gen++
	if err != nil {
		r.setState(StateFallback, now)
	} else {
		r.setState(StateConnecting, now)
	}
	r.save(Desired{On: true, Server: p.Name})
	r.mu.Unlock()
	if wasTunnel {
		r.onSwitch()
	}
	return err
}

// Disconnect brings the tunnel down and routes everything direct.
func (r *Router) Disconnect() {
	r.mu.Lock()
	wasTunnel := r.state == StateConnected
	if err := r.t.Down(); err != nil {
		log.Printf("router: tunnel down: %v", err)
	}
	r.gen++
	r.probeFails, r.probeOKs = 0, 0
	r.setState(StateDisconnected, r.now())
	r.save(Desired{On: false, Server: r.peer.Name})
	r.mu.Unlock()
	if wasTunnel {
		r.onSwitch()
	}
}

// Standby brings the tunnel down without changing the user's choice
// (desired.json keeps On): an SNI relay carries YouTube and the VPN waits in
// reserve. Route is direct meanwhile; Connect brings it back.
func (r *Router) Standby() {
	r.mu.Lock()
	if r.state == StateDisconnected || r.state == StateStandby {
		r.mu.Unlock()
		return
	}
	wasTunnel := r.state == StateConnected
	if err := r.t.Down(); err != nil {
		log.Printf("router: tunnel down: %v", err)
	}
	r.gen++
	r.probeFails, r.probeOKs = 0, 0
	r.setState(StateStandby, r.now())
	r.mu.Unlock()
	if wasTunnel {
		r.onSwitch()
	}
}

// SetTunnel replaces the tunnel (another VPN provider needs another tunnel
// address). The old one is brought down; the router ends disconnected and
// the caller connects again. desired.json is left as it is.
func (r *Router) SetTunnel(t TunnelLike) {
	r.mu.Lock()
	wasTunnel := r.state == StateConnected
	if err := r.t.Down(); err != nil {
		log.Printf("router: old tunnel down: %v", err)
	}
	r.t = t
	r.gen++
	r.probeFails, r.probeOKs = 0, 0
	r.setState(StateDisconnected, r.now())
	r.mu.Unlock()
	if wasTunnel {
		r.onSwitch()
	}
}

// Reserve starts in standby for p without bringing the tunnel up: used at
// startup when the user's choice is "connected" but a relay already carries
// YouTube. Only from disconnected; desired.json is left as it is.
func (r *Router) Reserve(p tunnel.Peer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != StateDisconnected {
		return
	}
	r.peer = p
	r.gen++
	r.setState(StateStandby, r.now())
	r.save(Desired{On: true, Server: p.Name})
}

// Route returns how a new connection should reach its upstream.
func (r *Router) Route() proxy.Route {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == StateConnected {
		return proxy.Route{Dial: r.t.DialContext, Path: stats.PathTunnel, Server: r.peer.Name}
	}
	return proxy.Route{Dial: r.direct, Path: stats.PathDirect, Server: "direct"}
}

func (r *Router) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Status{State: r.state, Peer: r.peer, Since: r.since, LastHandshake: r.t.LastHandshake()}
}

// Tick runs one health check; an external loop calls it every 5 s. The probe
// runs without holding the lock.
func (r *Router) Tick(ctx context.Context) {
	r.mu.Lock()
	state, gen := r.state, r.gen
	if state == StateDisconnected || state == StateStandby {
		r.mu.Unlock()
		return
	}
	now := r.now()
	fresh := r.freshLocked(now)
	switch state {
	case StateConnecting:
		if !fresh {
			if now.Sub(r.connectedAt) >= connectTimeout {
				r.setState(StateFallback, now)
			}
			r.mu.Unlock()
			return
		}
	case StateConnected:
		if !fresh {
			r.fallbackFromTunnelLocked(now)
			return
		}
	case StateFallback:
		if !fresh {
			r.probeOKs = 0
			r.retryIfDueLocked(now)
			r.mu.Unlock()
			return
		}
	}
	r.mu.Unlock()

	ok := r.probe(ctx)

	r.mu.Lock()
	if r.gen != gen || r.state != state {
		r.mu.Unlock() // a user action or retry happened meanwhile
		return
	}
	now = r.now()
	switch {
	case ok && state == StateFallback && r.probeOKs+1 < minProbeSuccesses:
		// Not trusted yet; no retry either (it would reset the handshake).
		r.probeOKs++
		r.mu.Unlock()
	case ok && state != StateConnected:
		r.probeFails, r.probeOKs = 0, 0
		r.setState(StateConnected, now)
		r.mu.Unlock()
		r.onSwitch()
	case ok:
		r.probeFails = 0
		r.mu.Unlock()
	case state == StateConnected:
		r.probeFails++
		if r.probeFails >= maxProbeFailures {
			r.fallbackFromTunnelLocked(now)
			return
		}
		r.mu.Unlock()
	case state == StateConnecting && now.Sub(r.connectedAt) >= connectTimeout:
		r.setState(StateFallback, now)
		r.mu.Unlock()
	case state == StateFallback:
		// Handshakes work (keepalive keeps them fresh) but data doesn't.
		r.probeOKs = 0
		r.retryIfDueLocked(now)
		r.mu.Unlock()
	default:
		r.mu.Unlock()
	}
}

// retryIfDueLocked re-applies the same peer if 30 s passed since the last SetPeer.
func (r *Router) retryIfDueLocked(now time.Time) {
	if now.Sub(r.setPeerAt) < retryInterval {
		return
	}
	if err := r.t.SetPeer(r.peer); err != nil {
		log.Printf("router: retry %s: %v", r.peer.Name, err)
	}
	r.setPeerAt = now
	r.probeOKs = 0
	r.gen++
}

// fallbackFromTunnelLocked moves connected → fallback, releases the lock and
// calls onSwitch.
func (r *Router) fallbackFromTunnelLocked(now time.Time) {
	r.probeFails, r.probeOKs = 0, 0
	r.setState(StateFallback, now)
	r.mu.Unlock()
	r.onSwitch()
}

// freshLocked reports a handshake made with the current SetPeer and recent
// enough. Down() keeps the old handshake, so age alone is never enough.
func (r *Router) freshLocked(now time.Time) bool {
	hs := r.t.LastHandshake()
	return !hs.IsZero() && hs.After(r.setPeerAt) && now.Sub(hs) < handshakeMaxAge
}

func (r *Router) probe(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	c, err := r.t.DialContext(ctx, "tcp", probeAddr)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func (r *Router) setState(s State, now time.Time) {
	if r.state != s {
		r.state, r.since = s, now
	}
}

func (r *Router) save(d Desired) {
	if err := r.st.Save(desiredFile, d); err != nil {
		log.Printf("router: save desired: %v", err)
	}
}

// DirectDialer dials without the tunnel, resolving names only through dnsAddr
// (never the system resolver, which may rewrite YouTube back to us).
func DirectDialer(dnsAddr string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: directDialTimeout,
		Resolver: &net.Resolver{
			PreferGo: true,
			// network is "udp", or "tcp" when retrying a truncated answer.
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var dd net.Dialer
				return dd.DialContext(ctx, network, dnsAddr)
			},
		},
	}
	return d.DialContext
}
