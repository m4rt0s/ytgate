package router

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ytgate/internal/stats"
	"ytgate/internal/store"
	"ytgate/internal/tunnel"
)

var peerA = tunnel.Peer{PublicKey: "pkA", Endpoint: netip.MustParseAddrPort("1.2.3.4:51820"), Name: "AL#49"}
var peerB = tunnel.Peer{PublicKey: "pkB", Endpoint: netip.MustParseAddrPort("5.6.7.8:51820"), Name: "AL#50"}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeTunnel struct {
	mu        sync.Mutex
	hs        time.Time
	probeErr  error
	block     chan struct{} // if non-nil, DialContext waits on it
	entered   chan struct{} // if non-nil, signalled when DialContext starts
	setPeers  []tunnel.Peer
	setErr    error
	downs     int
	probes    int
	probeAddr string
}

func (f *fakeTunnel) SetPeer(p tunnel.Peer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setPeers = append(f.setPeers, p)
	f.hs = time.Time{} // a new peer resets handshake state
	return f.setErr
}

func (f *fakeTunnel) Down() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.downs++
	return nil
}

func (f *fakeTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.probes++
	f.probeAddr = network + " " + addr
	block, entered, err := f.block, f.entered, f.probeErr
	f.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	if block != nil {
		<-block
	}
	if err != nil {
		return nil, err
	}
	a, b := net.Pipe()
	b.Close()
	return a, nil
}

func (f *fakeTunnel) LastHandshake() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hs
}

func (f *fakeTunnel) setHandshake(t time.Time) { f.mu.Lock(); f.hs = t; f.mu.Unlock() }
func (f *fakeTunnel) setProbeErr(err error)    { f.mu.Lock(); f.probeErr = err; f.mu.Unlock() }
func (f *fakeTunnel) setPeerCount() int        { f.mu.Lock(); defer f.mu.Unlock(); return len(f.setPeers) }
func (f *fakeTunnel) downCount() int           { f.mu.Lock(); defer f.mu.Unlock(); return f.downs }

type harness struct {
	r        *Router
	tun      *fakeTunnel
	clk      *fakeClock
	st       store.Store
	switches atomic.Int32
}

func newHarness(t *testing.T) *harness {
	h := &harness{
		tun: &fakeTunnel{},
		clk: &fakeClock{t: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)},
		st:  store.Store{Dir: t.TempDir()},
	}
	direct := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("direct")
	}
	h.r = New(h.tun, direct, func() { h.switches.Add(1) }, h.clk.Now, h.st)
	return h
}

// handshakeNow simulates a completed handshake one second after the current instant.
func (h *harness) handshakeNow() {
	h.clk.Advance(time.Second)
	h.tun.setHandshake(h.clk.Now())
}

func (h *harness) connected(t *testing.T) {
	t.Helper()
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	h.handshakeNow()
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateConnected {
		t.Fatalf("state = %s, want connected", s)
	}
}

func TestInitialDisconnectedDirect(t *testing.T) {
	h := newHarness(t)
	if s := h.r.Status().State; s != StateDisconnected {
		t.Fatalf("state = %s", s)
	}
	rt := h.r.Route()
	if rt.Path != stats.PathDirect || rt.Server != "direct" {
		t.Fatalf("route = %+v", rt)
	}
	if _, err := rt.Dial(context.Background(), "tcp", "x:443"); err == nil || err.Error() != "direct" {
		t.Fatalf("route did not use direct dialer: %v", err)
	}
	h.r.Tick(context.Background())
	if h.tun.setPeerCount() != 0 || h.tun.probes != 0 {
		t.Fatal("tick touched the tunnel while disconnected")
	}
}

func TestConnectHandshakeOK(t *testing.T) {
	h := newHarness(t)
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	if s := h.r.Status().State; s != StateConnecting {
		t.Fatalf("state = %s, want connecting", s)
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect || rt.Server != "direct" {
		t.Fatalf("connecting route = %+v", rt)
	}
	h.handshakeNow()
	h.r.Tick(context.Background())
	st := h.r.Status()
	if st.State != StateConnected {
		t.Fatalf("state = %s, want connected", st.State)
	}
	if st.Peer != peerA || !st.Since.Equal(h.clk.Now()) || !st.LastHandshake.Equal(h.clk.Now()) {
		t.Fatalf("status = %+v", st)
	}
	rt := h.r.Route()
	if rt.Path != stats.PathTunnel || rt.Server != "AL#49" {
		t.Fatalf("route = %+v", rt)
	}
	if h.tun.probeAddr != "tcp www.youtube.com:443" {
		t.Fatalf("probe = %q", h.tun.probeAddr)
	}
	if n := h.switches.Load(); n != 1 {
		t.Fatalf("onSwitch calls = %d, want 1", n)
	}
}

func TestStaleHandshakeFromOldPeerIsNotFresh(t *testing.T) {
	h := newHarness(t)
	old := h.clk.Now()
	h.clk.Advance(time.Second)
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	h.tun.setHandshake(old) // e.g. Down() kept the previous handshake
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateConnecting {
		t.Fatalf("state = %s, want connecting", s)
	}
}

func TestNoHandshakeFallsBack(t *testing.T) {
	h := newHarness(t)
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{5, 5, 4} { // t+14s
		h.clk.Advance(d * time.Second)
		h.r.Tick(context.Background())
	}
	if s := h.r.Status().State; s != StateConnecting {
		t.Fatalf("at t+14s: state = %s, want connecting", s)
	}
	h.clk.Advance(2 * time.Second) // t+16s
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateFallback {
		t.Fatalf("state = %s, want fallback", s)
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect || rt.Server != "direct" {
		t.Fatalf("route = %+v", rt)
	}
	// connecting → fallback keeps the direct path: no onSwitch.
	if n := h.switches.Load(); n != 0 {
		t.Fatalf("onSwitch calls = %d, want 0", n)
	}
}

func TestNoHandshakeAfterConnectedFallsBack(t *testing.T) {
	h := newHarness(t)
	h.connected(t)
	h.clk.Advance(181 * time.Second) // handshake now older than 180 s
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateFallback {
		t.Fatalf("state = %s, want fallback", s)
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect {
		t.Fatalf("route = %+v", rt)
	}
	if n := h.switches.Load(); n != 2 {
		t.Fatalf("onSwitch calls = %d, want 2", n)
	}
}

func TestTwoProbeFailuresFallBack(t *testing.T) {
	h := newHarness(t)
	h.connected(t)
	h.tun.setProbeErr(errors.New("probe"))
	h.clk.Advance(5 * time.Second)
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateConnected {
		t.Fatalf("after 1 failure: state = %s", s)
	}
	h.tun.setProbeErr(nil) // a success resets the count
	h.clk.Advance(5 * time.Second)
	h.r.Tick(context.Background())
	h.tun.setProbeErr(errors.New("probe"))
	h.clk.Advance(5 * time.Second)
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateConnected {
		t.Fatalf("non-consecutive failures: state = %s", s)
	}
	h.clk.Advance(5 * time.Second)
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateFallback {
		t.Fatalf("after 2 failures: state = %s, want fallback", s)
	}
	if n := h.switches.Load(); n != 2 {
		t.Fatalf("onSwitch calls = %d, want 2", n)
	}
}

func TestProbeFailingWhileConnectingFallsBack(t *testing.T) {
	h := newHarness(t)
	h.tun.setProbeErr(errors.New("probe"))
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	h.handshakeNow()
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateConnecting {
		t.Fatalf("state = %s, want connecting", s)
	}
	h.clk.Advance(15 * time.Second)
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateFallback {
		t.Fatalf("state = %s, want fallback", s)
	}
}

func TestRecoversFromFallback(t *testing.T) {
	h := newHarness(t)
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	h.clk.Advance(16 * time.Second)
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateFallback {
		t.Fatalf("state = %s, want fallback", s)
	}
	// Retry SetPeer with the same peer every 30 s since the last SetPeer.
	h.clk.Advance(13 * time.Second) // t+29s
	h.r.Tick(context.Background())
	if n := h.tun.setPeerCount(); n != 1 {
		t.Fatalf("SetPeer calls = %d, want 1", n)
	}
	h.clk.Advance(time.Second) // t+30s
	h.r.Tick(context.Background())
	if n := h.tun.setPeerCount(); n != 2 || h.tun.setPeers[1] != peerA {
		t.Fatalf("SetPeer calls = %v, want retry with peerA", h.tun.setPeers)
	}
	if s := h.r.Status().State; s != StateFallback {
		t.Fatalf("state = %s, want fallback", s)
	}
	for i := 0; i < 3; i++ { // fallback → connected needs 3 successes
		h.handshakeNow()
		h.r.Tick(context.Background())
	}
	if s := h.r.Status().State; s != StateConnected {
		t.Fatalf("state = %s, want connected", s)
	}
	if rt := h.r.Route(); rt.Path != stats.PathTunnel || rt.Server != "AL#49" {
		t.Fatalf("route = %+v", rt)
	}
	if n := h.switches.Load(); n != 1 {
		t.Fatalf("onSwitch calls = %d, want 1", n)
	}
	// Flip back down and up again: each tunnel↔direct change calls onSwitch.
	h.clk.Advance(181 * time.Second)
	h.r.Tick(context.Background())
	for i := 0; i < 3; i++ {
		h.handshakeNow()
		h.r.Tick(context.Background())
	}
	if s := h.r.Status().State; s != StateConnected {
		t.Fatalf("state = %s, want connected", s)
	}
	if n := h.switches.Load(); n != 3 {
		t.Fatalf("onSwitch calls = %d, want 3", n)
	}
}

// Handshakes keep succeeding (persistent keepalive) but no data flows: the
// fallback must still re-apply the peer every 30 s.
func TestFallbackRetriesWithFreshHandshakeAndFailingProbe(t *testing.T) {
	h := newHarness(t)
	h.tun.setProbeErr(errors.New("probe"))
	t0 := h.clk.Now()
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	for h.r.Status().State != StateFallback {
		if h.clk.Now().Sub(t0) > 20*time.Second {
			t.Fatal("never reached fallback")
		}
		h.handshakeNow()
		h.r.Tick(context.Background())
	}
	for h.clk.Now().Sub(t0) < 29*time.Second {
		h.handshakeNow()
		h.r.Tick(context.Background())
	}
	if n := h.tun.setPeerCount(); n != 1 {
		t.Fatalf("SetPeer calls before 30 s = %d, want 1", n)
	}
	h.handshakeNow() // t0+30s, handshake still fresh
	h.r.Tick(context.Background())
	if n := h.tun.setPeerCount(); n != 2 || h.tun.setPeers[1] != peerA {
		t.Fatalf("SetPeer calls = %v, want retry with peerA at 30 s", h.tun.setPeers)
	}
	if s := h.r.Status().State; s != StateFallback {
		t.Fatalf("state = %s, want fallback", s)
	}
	// Probe ok wins over a due retry, for all 3 successes needed.
	h.tun.setProbeErr(nil)
	for i := 0; i < 3; i++ {
		h.clk.Advance(30 * time.Second)
		h.tun.setHandshake(h.clk.Now())
		h.r.Tick(context.Background())
	}
	if s := h.r.Status().State; s != StateConnected || h.tun.setPeerCount() != 2 {
		t.Fatalf("state = %s, SetPeer calls = %d; want connected, 2", s, h.tun.setPeerCount())
	}
}

func TestConnectDuringProbeFromConnectedDiscardsResult(t *testing.T) {
	h := newHarness(t)
	h.connected(t)
	block := make(chan struct{})
	entered := make(chan struct{}, 1)
	h.tun.mu.Lock()
	h.tun.block, h.tun.entered = block, entered
	h.tun.mu.Unlock()
	h.clk.Advance(5 * time.Second)

	done := make(chan struct{})
	go func() { h.r.Tick(context.Background()); close(done) }()
	<-entered
	if err := h.r.Connect(peerB); err != nil {
		t.Fatal(err)
	}
	close(block) // probe succeeds, but for the old peer
	<-done
	st := h.r.Status()
	if st.State != StateConnecting || st.Peer != peerB {
		t.Fatalf("status = %+v, want connecting with peerB", st)
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect {
		t.Fatalf("route = %+v", rt)
	}
}

func TestDisconnectGoesDirect(t *testing.T) {
	h := newHarness(t)
	h.connected(t)
	h.r.Disconnect()
	st := h.r.Status()
	if st.State != StateDisconnected {
		t.Fatalf("state = %s", st.State)
	}
	if h.tun.downCount() != 1 {
		t.Fatalf("Down calls = %d", h.tun.downCount())
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect || rt.Server != "direct" {
		t.Fatalf("route = %+v", rt)
	}
	if n := h.switches.Load(); n != 2 {
		t.Fatalf("onSwitch calls = %d, want 2", n)
	}
	// Down() keeps the old handshake; ticks must not resurrect the tunnel.
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateDisconnected {
		t.Fatalf("state after tick = %s", s)
	}
}

func TestDisconnectWhileConnectingNoSwitch(t *testing.T) {
	h := newHarness(t)
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	h.r.Disconnect()
	if s := h.r.Status().State; s != StateDisconnected {
		t.Fatalf("state = %s", s)
	}
	if n := h.switches.Load(); n != 0 {
		t.Fatalf("onSwitch calls = %d, want 0 (direct→direct)", n)
	}
}

func TestConnectOtherPeerWhileConnected(t *testing.T) {
	h := newHarness(t)
	h.connected(t)
	if err := h.r.Connect(peerB); err != nil {
		t.Fatal(err)
	}
	st := h.r.Status()
	if st.State != StateConnecting || st.Peer != peerB {
		t.Fatalf("status = %+v", st)
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect {
		t.Fatalf("route = %+v", rt)
	}
	if n := h.switches.Load(); n != 2 {
		t.Fatalf("onSwitch calls = %d, want 2", n)
	}
	h.handshakeNow()
	h.r.Tick(context.Background())
	if rt := h.r.Route(); rt.Path != stats.PathTunnel || rt.Server != "AL#50" {
		t.Fatalf("route = %+v", rt)
	}
}

func TestConnectSetPeerErrorFallsBack(t *testing.T) {
	h := newHarness(t)
	h.connected(t)
	h.tun.mu.Lock()
	h.tun.setErr = errors.New("ipc")
	h.tun.mu.Unlock()
	if err := h.r.Connect(peerB); err == nil {
		t.Fatal("want error")
	}
	st := h.r.Status()
	if st.State != StateFallback || st.Peer != peerB {
		t.Fatalf("status = %+v", st)
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect {
		t.Fatalf("route = %+v", rt)
	}
	if n := h.switches.Load(); n != 2 {
		t.Fatalf("onSwitch calls = %d, want 2", n)
	}
	var d Desired
	if err := h.st.Load("desired.json", &d); err != nil || d != (Desired{On: true, Server: "AL#50"}) {
		t.Fatalf("desired = %+v, %v", d, err)
	}
}

func TestDesiredPersisted(t *testing.T) {
	h := newHarness(t)
	if d, err := h.r.LoadDesired(); err != nil || d != (Desired{}) {
		t.Fatalf("initial desired = %+v, %v", d, err)
	}
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	var d Desired
	if err := h.st.Load("desired.json", &d); err != nil {
		t.Fatal(err)
	}
	if d != (Desired{On: true, Server: "AL#49"}) {
		t.Fatalf("desired = %+v", d)
	}
	h.r.Disconnect()
	d, err := h.r.LoadDesired()
	if err != nil {
		t.Fatal(err)
	}
	if d.On {
		t.Fatalf("desired = %+v, want On:false", d)
	}
}

func TestTickDoesNotHoldLockWhileProbing(t *testing.T) {
	h := newHarness(t)
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	h.handshakeNow()
	block := make(chan struct{})
	entered := make(chan struct{}, 1)
	h.tun.mu.Lock()
	h.tun.block, h.tun.entered = block, entered
	h.tun.mu.Unlock()

	done := make(chan struct{})
	go func() { h.r.Tick(context.Background()); close(done) }()
	<-entered

	// Route and Status must not wait for the probe.
	ok := make(chan struct{})
	go func() { h.r.Route(); h.r.Status(); close(ok) }()
	select {
	case <-ok:
	case <-time.After(2 * time.Second):
		t.Fatal("Route/Status blocked during probe")
	}

	// A user action during the probe makes its result stale.
	h.r.Disconnect()
	close(block)
	<-done
	if s := h.r.Status().State; s != StateDisconnected {
		t.Fatalf("stale probe result applied: state = %s", s)
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect {
		t.Fatalf("route = %+v", rt)
	}
}

func TestProbeTimeout(t *testing.T) {
	h := newHarness(t)
	var deadline time.Time
	h.r.t = probeDeadlineTunnel{fakeTunnel: h.tun, got: &deadline}
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	h.handshakeNow()
	start := time.Now()
	h.r.Tick(context.Background())
	if d := deadline.Sub(start); d < 7*time.Second || d > 9*time.Second {
		t.Fatalf("probe deadline in %v, want ~8s", d)
	}
}

type probeDeadlineTunnel struct {
	*fakeTunnel
	got *time.Time
}

func (p probeDeadlineTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	*p.got, _ = ctx.Deadline()
	return p.fakeTunnel.DialContext(ctx, network, addr)
}

func TestConcurrentUse(t *testing.T) {
	h := newHarness(t)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					h.r.Route()
					h.r.Status()
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		_ = h.r.Connect(peerA)
		h.handshakeNow()
		h.r.Tick(context.Background())
		h.r.Disconnect()
	}
	close(stop)
	wg.Wait()
}

// --- DirectDialer ---

// fakeDNS answers every A query with 127.0.0.1 and everything else with an
// empty NOERROR response.
func fakeDNS(t *testing.T) (addr string, queries *atomic.Int32) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	queries = &atomic.Int32{}
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			if resp := dnsAnswer(buf[:n]); resp != nil {
				pc.WriteTo(resp, from)
			}
		}
	}()
	return pc.LocalAddr().String(), queries
}

func dnsAnswer(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	// Question section ends after the name labels + QTYPE + QCLASS.
	i := 12
	for i < len(q) && q[i] != 0 {
		i += int(q[i]) + 1
	}
	if i+5 > len(q) {
		return nil
	}
	qEnd := i + 5
	qtype := binary.BigEndian.Uint16(q[i+1:])
	resp := append([]byte{}, q[:qEnd]...)
	resp[2] = 0x81                          // QR, RD
	resp[3] = 0x80                          // RA, NOERROR
	binary.BigEndian.PutUint16(resp[6:], 0) // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:], 0)
	binary.BigEndian.PutUint16(resp[10:], 0)
	if qtype == 1 {
		binary.BigEndian.PutUint16(resp[6:], 1)
		resp = append(resp,
			0xc0, 0x0c, // pointer to question name
			0, 1, 0, 1, // A, IN
			0, 0, 0, 60, // TTL
			0, 4, 127, 0, 0, 1)
	}
	return resp
}

func TestDirectDialerUsesConfiguredDNS(t *testing.T) {
	dns, queries := fakeDNS(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			io.WriteString(c, "hi")
			c.Close()
		}
	}()
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	dial := DirectDialer(dns)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dial(ctx, "tcp", "ytgate-direct.test:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b, _ := io.ReadAll(c)
	if string(b) != "hi" {
		t.Fatalf("read %q", b)
	}
	if queries.Load() == 0 {
		t.Fatal("configured DNS server was not queried")
	}
}

// fallbackWithFreshHandshake puts the router in fallback with a fresh
// handshake and a working probe, so only the success count is in play.
func (h *harness) fallbackWithFreshHandshake(t *testing.T) {
	t.Helper()
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	h.clk.Advance(16 * time.Second)
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateFallback {
		t.Fatalf("state = %s, want fallback", s)
	}
}

func (h *harness) tickFresh(t *testing.T, probeErr error) State {
	t.Helper()
	h.tun.setProbeErr(probeErr)
	h.handshakeNow()
	h.r.Tick(context.Background())
	return h.r.Status().State
}

func TestFallbackNeedsThreeSuccesses(t *testing.T) {
	h := newHarness(t)
	h.fallbackWithFreshHandshake(t)
	for i := 1; i <= 2; i++ {
		if s := h.tickFresh(t, nil); s != StateFallback {
			t.Fatalf("after %d successes: state = %s, want fallback", i, s)
		}
	}
	if n := h.switches.Load(); n != 0 {
		t.Fatalf("onSwitch calls before connected = %d, want 0", n)
	}
	if s := h.tickFresh(t, nil); s != StateConnected {
		t.Fatalf("after 3 successes: state = %s, want connected", s)
	}
	if n := h.switches.Load(); n != 1 {
		t.Fatalf("onSwitch calls = %d, want 1", n)
	}
}

func TestFallbackFailureResetsSuccesses(t *testing.T) {
	h := newHarness(t)
	h.fallbackWithFreshHandshake(t)
	h.tickFresh(t, nil)
	h.tickFresh(t, nil)
	if s := h.tickFresh(t, errors.New("probe")); s != StateFallback {
		t.Fatalf("after failure: state = %s, want fallback", s)
	}
	for i := 1; i <= 2; i++ {
		if s := h.tickFresh(t, nil); s != StateFallback {
			t.Fatalf("after failure + %d successes: state = %s, want fallback", i, s)
		}
	}
	if s := h.tickFresh(t, nil); s != StateConnected {
		t.Fatalf("after failure + 3 successes: state = %s, want connected", s)
	}
}

func TestFallbackStaleHandshakeResetsSuccesses(t *testing.T) {
	h := newHarness(t)
	h.fallbackWithFreshHandshake(t)
	h.tickFresh(t, nil)
	h.tickFresh(t, nil)
	h.clk.Advance(181 * time.Second) // handshake too old: not a success
	h.r.Tick(context.Background())
	// The stale tick triggered a retry (new SetPeer); count starts again.
	for i := 1; i <= 2; i++ {
		if s := h.tickFresh(t, nil); s != StateFallback {
			t.Fatalf("after stale + %d successes: state = %s, want fallback", i, s)
		}
	}
	if s := h.tickFresh(t, nil); s != StateConnected {
		t.Fatalf("after stale + 3 successes: state = %s, want connected", s)
	}
}

func TestConnectResetsFallbackSuccesses(t *testing.T) {
	h := newHarness(t)
	h.fallbackWithFreshHandshake(t)
	h.tickFresh(t, nil)
	h.tickFresh(t, nil)
	if err := h.r.Connect(peerB); err != nil {
		t.Fatal(err)
	}
	h.clk.Advance(16 * time.Second)
	h.r.Tick(context.Background()) // no handshake with peerB → fallback
	if s := h.r.Status().State; s != StateFallback {
		t.Fatalf("state = %s, want fallback", s)
	}
	if s := h.tickFresh(t, nil); s != StateFallback {
		t.Fatalf("1 success after Connect: state = %s, want fallback", s)
	}
}

func TestStandbyKeepsDesiredAndResumes(t *testing.T) {
	h := newHarness(t)
	h.connected(t)
	h.r.Standby()
	if s := h.r.Status(); s.State != StateStandby || s.Peer.Name != peerA.Name {
		t.Fatalf("status %+v", s)
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect {
		t.Fatalf("route in standby = %+v", rt)
	}
	if h.tun.downCount() != 1 {
		t.Fatalf("Down calls = %d", h.tun.downCount())
	}
	if d, err := h.r.LoadDesired(); err != nil || !d.On || d.Server != peerA.Name {
		t.Fatalf("standby must keep desired On: %+v %v", d, err)
	}
	h.r.Tick(context.Background())
	if s := h.r.Status().State; s != StateStandby {
		t.Fatalf("tick must not leave standby, got %s", s)
	}
	h.r.Standby() // idempotent
	if h.tun.downCount() != 1 {
		t.Fatal("second Standby must be a no-op")
	}
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	if s := h.r.Status().State; s != StateConnecting {
		t.Fatalf("resume → connecting, got %s", s)
	}
	h.r.Disconnect()
	h.r.Standby()
	if s := h.r.Status().State; s != StateDisconnected {
		t.Fatalf("standby must not override a user disconnect, got %s", s)
	}
}

func TestReserveFromDisconnected(t *testing.T) {
	h := newHarness(t)
	h.r.Reserve(peerA)
	if s := h.r.Status(); s.State != StateStandby || s.Peer.Name != peerA.Name {
		t.Fatalf("status %+v", s)
	}
	if h.tun.downCount() != 0 || h.switches.Load() != 0 {
		t.Fatal("Reserve must not touch the tunnel or close connections")
	}
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	h.r.Reserve(peerA) // only from disconnected
	if s := h.r.Status().State; s != StateConnecting {
		t.Fatalf("got %s", s)
	}
}

func TestSetTunnel(t *testing.T) {
	h := newHarness(t)
	h.connected(t)
	other := newHarness(t).tun
	h.r.SetTunnel(other)
	if s := h.r.Status().State; s != StateDisconnected {
		t.Fatalf("state %s", s)
	}
	if h.tun.downCount() != 1 || h.switches.Load() != 2 {
		t.Fatalf("old tunnel down %d, switches %d", h.tun.downCount(), h.switches.Load())
	}
	if err := h.r.Connect(peerA); err != nil {
		t.Fatal(err)
	}
	if rt := h.r.Route(); rt.Path != stats.PathDirect {
		t.Fatalf("not connected yet: %+v", rt)
	}
}
