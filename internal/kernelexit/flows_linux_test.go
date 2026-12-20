//go:build linux && cgo

package kernelexit

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/wgengine/filter"
)

func testMap() *netmap.NetworkMap {
	all := netip.MustParsePrefix("0.0.0.0/0")
	src := netip.MustParsePrefix("100.64.0.2/32")
	peer := &tailcfg.Node{Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public(), Addresses: []netip.Prefix{src}, AllowedIPs: []netip.Prefix{src, all}}
	self := &tailcfg.Node{Key: key.NewNode().Public(), MachineAuthorized: true, AllowedIPs: []netip.Prefix{all}}
	return &netmap.NetworkMap{NodeKey: self.Key, SelfNode: self.View(), Peers: []tailcfg.NodeView{peer.View()}, PacketFilter: []filter.Match{{
		IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}), Srcs: []netip.Prefix{src},
		Dsts: []filter.NetPortRange{{Net: all, Ports: filter.PortRange{First: 443, Last: 443}}},
	}}}
}

func TestExitPolicy(t *testing.T) {
	nm := testMap()
	s, cfg, err := buildSnapshot(nm, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "AllowedIPs = 100.64.0.2/32\n") || strings.Contains(cfg, "0.0.0.0/0") {
		t.Fatal(cfg)
	}
	for _, tc := range []struct {
		src, dst string
		want     bool
	}{
		{"100.64.0.2", "1.1.1.1:443", true},
		{"100.64.0.2", "1.1.1.1:80", false},
		{"100.64.0.3", "1.1.1.1:443", false},
		{"100.64.0.2", "10.1.2.3:443", false},
		{"100.64.0.2", "169.254.169.254:443", false},
		{"100.64.0.2", "[2606:4700:4700::1111]:443", false},
	} {
		if got := s.allowed(netip.MustParseAddr(tc.src), netip.MustParseAddrPort(tc.dst)); got != tc.want {
			t.Errorf("%v: got %v", tc, got)
		}
	}
	for _, kind := range []string{"expired", "unsigned", "unapproved", "wrong prefix"} {
		nm := testMap()
		peer := nm.Peers[0].AsStruct()
		switch kind {
		case "expired":
			peer.KeyExpiry = time.Now().Add(-time.Minute)
		case "unsigned":
			peer.UnsignedPeerAPIOnly = true
		case "unapproved":
			self := nm.SelfNode.AsStruct()
			self.AllowedIPs = nil
			nm.SelfNode = self.View()
		case "wrong prefix":
			peer.AllowedIPs = peer.AllowedIPs[1:]
		}
		nm.Peers[0] = peer.View()
		s, cfg, err := buildSnapshot(nm, time.Now())
		if err != nil || cfg != "" || len(s.disco) != 0 {
			t.Errorf("%s: %q %v", kind, cfg, err)
		}
	}
	nm.TKAEnabled = true
	if _, _, err := buildSnapshot(nm, time.Now()); err == nil {
		t.Fatal("accepted unsupported network lock")
	}
}

func TestPolicyRevocation(t *testing.T) {
	nm := testMap()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	d := &device{updates: make(chan string, 2), applied: make(chan struct{}, 2)}
	d.applied <- struct{}{}
	d.applied <- struct{}{}
	n := &node{ctx: ctx, fail: cancel, dev: d, public: nm.NodeKey}
	n.UpdateFullNetmap(nm)
	flowCtx, stop := context.WithCancel(ctx)
	defer stop()
	f := &flow{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddrPort("1.1.1.1:443"), stop}
	n.flows = map[*flow]bool{f: true}
	nm.PacketFilter = nil
	n.UpdateFullNetmap(nm)
	if ctx.Err() != nil || flowCtx.Err() == nil || n.state.Load().allowed(f.src, f.dst) {
		t.Fatal("removed ACL grant left flow active")
	}
}

func pair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	return loopbackPair(t, "tcp4", net.IPv4(127, 0, 0, 1))
}

func loopbackPair(t *testing.T, network string, ip net.IP) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.ListenTCP(network, &net.TCPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.DialTCP(network, nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return a, b
}

func TestRelay(t *testing.T) {
	for _, mode := range []string{"half-close", "cancel", "idle"} {
		t.Run(mode, func(t *testing.T) {
			client, a := pair(t)
			b, origin := pair(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			idle := time.Minute
			if mode == "idle" {
				idle = 100 * time.Millisecond
			}
			done := make(chan struct{})
			go func() { relay(ctx, a, b, idle); close(done) }()
			switch mode {
			case "half-close":
				for _, end := range []*net.TCPConn{client, origin} {
					end.SetDeadline(time.Now().Add(2 * time.Second))
				}
				for _, p := range [][2]*net.TCPConn{{client, origin}, {origin, client}} {
					if _, err := p[0].Write([]byte("body")); err != nil {
						t.Fatal(err)
					}
					if err := p[0].CloseWrite(); err != nil {
						t.Fatal(err)
					}
					if data, err := io.ReadAll(p[1]); err != nil || string(data) != "body" {
						t.Fatalf("got %q %v", data, err)
					}
				}
			case "cancel":
				cancel()
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("stuck relay")
			}
		})
	}
}

func TestPeerExpiration(t *testing.T) {
	nm := testMap()
	p := nm.Peers[0].AsStruct()
	p.KeyExpiry = time.Now().Add(time.Minute)
	nm.Peers[0] = p.View()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	d := &device{updates: make(chan string, 2), applied: make(chan struct{}, 2)}
	d.applied <- struct{}{}
	d.applied <- struct{}{}
	n := &node{ctx: ctx, fail: cancel, dev: d, public: nm.NodeKey}
	n.UpdateFullNetmap(nm)
	if len(n.state.Load().peers) != 1 {
		t.Fatal("missing live peer")
	}
	n.expire(p.KeyExpiry)
	if ctx.Err() != nil || len(n.state.Load().peers) != 0 || <-d.updates == "" || <-d.updates != "" {
		t.Fatal("expired peer was not removed")
	}
}

func TestDualStackPolicy(t *testing.T) {
	nm := testMap()
	self := nm.SelfNode.AsStruct()
	local := netip.MustParsePrefix("fd7a:115c:a1e0::1/128")
	self.Addresses = []netip.Prefix{local}
	peer := nm.Peers[0].AsStruct()
	v6 := netip.MustParsePrefix("fd7a:115c:a1e0::2/128")
	peer.Addresses = append(peer.Addresses, v6)
	peer.AllowedIPs = append(peer.AllowedIPs, v6)
	nm.Peers[0] = peer.View()
	nm.SelfNode = self.View()
	s, cfg, err := buildSnapshot(nm, time.Now())
	if err != nil || strings.Contains(cfg, v6.String()) || len(s.peers) != 1 {
		t.Fatal("unapproved IPv6 route", cfg, err)
	}
	all := netip.MustParsePrefix("::/0")
	self.AllowedIPs = append(self.AllowedIPs, all)
	nm.SelfNode = self.View()
	nm.PacketFilter = append(nm.PacketFilter, filter.Match{
		IPProto: views.SliceOf([]ipproto.Proto{ipproto.UDP}), Srcs: []netip.Prefix{v6},
		Dsts: []filter.NetPortRange{{Net: all, Ports: filter.PortRange{First: 53, Last: 53}}},
	}, filter.Match{
		IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}), Srcs: []netip.Prefix{v6},
		Dsts: []filter.NetPortRange{{Net: local, Ports: filter.PortRange{First: 1080, Last: 1081}}},
	})
	s, cfg, err = buildSnapshot(nm, time.Now())
	if err != nil || !strings.Contains(cfg, "AllowedIPs = 100.64.0.2/32, "+v6.String()) {
		t.Fatal(cfg, err)
	}
	dst := netip.MustParseAddrPort("[2606:4700:4700::1111]:53")
	if !s.permits(v6.Addr(), dst, ipproto.UDP) || s.allowed(v6.Addr(), dst) || s.permits(v6.Addr(), netip.MustParseAddrPort("[fc00::1]:53"), ipproto.UDP) {
		t.Fatal("UDP DNS grant exceeded or ignored")
	}
	proxy := netip.AddrPortFrom(local.Addr(), 1080)
	if s.allowed(v6.Addr(), proxy) || s.allowed(v6.Addr(), netip.AddrPortFrom(local.Addr(), peerAPIPort)) {
		t.Fatal("disabled proxy or unauthorized PeerAPI accessible")
	}
	s.proxyPort = 1080
	if !s.allowed(v6.Addr(), proxy) || s.allowed(v6.Addr(), netip.AddrPortFrom(local.Addr(), 1081)) {
		t.Fatal("proxy port mismatch")
	}
}

// Run explicitly on Linux with BPF and network administration privileges.
func TestSockmap(t *testing.T) {
	if os.Getenv("W2_TEST_SOCKMAP") != "1" {
		t.Skip("set W2_TEST_SOCKMAP=1 on a BPF-capable host")
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) { testSockmap(t, network, false) })
		t.Run(network+"-proxy-prefix", func(t *testing.T) { testSockmap(t, network, true) })
		t.Run(network+"-queued", func(t *testing.T) { testSockmapQueued(t, network) })
		t.Run(network+"-backlog", func(t *testing.T) { testSockmapBacklog(t, network) })
	}
}

// A destination that stops reading must stall the source as splice would.
// The kernel does not bound the redirect queue, so without the backlog check
// the relay takes the whole transfer into kernel memory.
func testSockmapBacklog(t *testing.T, network string) {
	s, err := newSocketRelay()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer s.close()
	defer cancel()
	ip := net.IPv4(127, 0, 0, 1)
	if network == "tcp6" {
		ip = net.IPv6loopback
	}
	client, a := loopbackPair(t, network, ip)
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	if _, err := command(ctx, "", "ip", "link", "set", "lo", "up"); err != nil {
		t.Fatal(err)
	}
	b, origin := loopbackPair(t, network, ip)
	// Fixed buffers turn off autotuning, so only the relay backlog can grow.
	for _, err := range []error{client.SetWriteBuffer(64 << 10), a.SetReadBuffer(64 << 10), b.SetWriteBuffer(64 << 10), origin.SetReadBuffer(64 << 10)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan bool, 1)
	go func() { done <- s.run(ctx, a, b, time.Minute) }()
	data := bytes.Repeat([]byte("0123456789abcdef"), 2<<20)
	var sent atomic.Int64
	writer := make(chan error, 1)
	go func() {
		for chunk := range slices.Chunk(data, 64<<10) {
			n, err := client.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				writer <- err
				return
			}
		}
		writer <- client.CloseWrite()
	}()
	time.Sleep(500 * time.Millisecond) // The origin reads nothing yet.
	n := sent.Load()
	t.Logf("accepted %d bytes while the origin stalled", n)
	if n > 8*backlogLimit {
		t.Fatalf("relay accepted %d of %d bytes for a stalled destination", n, len(data))
	}
	for _, c := range []*net.TCPConn{client, origin} {
		c.SetDeadline(time.Now().Add(20 * time.Second))
	}
	got, err := io.ReadAll(origin)
	if err != nil || !bytes.Equal(data, got) {
		t.Fatalf("received %d of %d: %v", len(got), len(data), err)
	}
	if err := <-writer; err != nil {
		t.Fatal(err)
	}
	if _, err := origin.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	if err := origin.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if reply, err := io.ReadAll(client); err != nil || string(reply) != "reply" {
		t.Fatalf("reverse direction: %q %v", reply, err)
	}
	select {
	case active := <-done:
		if !active {
			t.Fatal("unexpected fallback")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay failed to close")
	}
}

// Data both peers sent before the attach must flow without any further data
// and without a read on the relay sockets: a TLS client waits for the reply
// to its ClientHello, a server-first protocol for the reply to its banner.
func testSockmapQueued(t *testing.T, network string) {
	s, err := newSocketRelay()
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	ip := net.IPv4(127, 0, 0, 1)
	if network == "tcp6" {
		ip = net.IPv6loopback
	}
	client, a := loopbackPair(t, network, ip)
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	if _, err := command(t.Context(), "", "ip", "link", "set", "lo", "up"); err != nil {
		t.Fatal(err)
	}
	b, origin := loopbackPair(t, network, ip)
	hello, banner := []byte("client-hello"), []byte("server-banner")
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	if _, err := origin.Write(banner); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // Both payloads are queued before the attach.
	att, ok, _ := s.attach(a, b)
	defer att.detach()
	if !ok {
		t.Fatal("attach failed")
	}
	for _, c := range []struct {
		conn *net.TCPConn
		want []byte
	}{{origin, hello}, {client, banner}} {
		c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		got := make([]byte, len(c.want))
		if _, err := io.ReadFull(c.conn, got); err != nil || !bytes.Equal(got, c.want) {
			t.Fatalf("queued %q not relayed: got %q, %v", c.want, got, err)
		}
	}
}

func testSockmap(t *testing.T, network string, partial bool) {
	s, err := newSocketRelay()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer s.close()
	defer cancel()
	ip := net.IPv4(127, 0, 0, 1)
	if network == "tcp6" {
		ip = net.IPv6loopback
	}
	client, a := loopbackPair(t, network, ip)
	// The production sockets belong to different namespaces. Retire this
	// goroutine's OS thread on return so no other test inherits the new one.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	if _, err := command(ctx, "", "ip", "link", "set", "lo", "up"); err != nil {
		t.Fatal(err)
	}
	b, origin := loopbackPair(t, network, ip)
	if err := b.SetWriteBuffer(65536); err != nil {
		t.Fatal(err)
	}
	// A partially consumed segment can follow the proxy handshake. Only
	// its unread suffix belongs to the tunnel.
	var prefix []byte
	if partial {
		prefix = []byte("handshake|")
	}
	early := bytes.Repeat([]byte("early"), 1024)
	if _, err := client.Write(append(prefix, early...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(a, make([]byte, len(prefix))); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		if partial {
			n := node{fast: s, idle: time.Minute}
			n.proxyTunnel(ctx, a, b)
			done <- true
			return
		}
		done <- s.run(ctx, a, b, time.Minute)
	}()
	for _, c := range []*net.TCPConn{client, origin} {
		c.SetDeadline(time.Now().Add(10 * time.Second))
	}
	initial := make([]byte, len(early))
	if _, err := io.ReadFull(origin, initial); err != nil || !bytes.Equal(early, initial) {
		t.Fatalf("prequeued payload: %.12q %v", initial, err)
	}
	data := bytes.Repeat([]byte("test-data-0123456789"), 1<<17)
	for _, p := range [][2]*net.TCPConn{{client, origin}, {origin, client}} {
		writer := make(chan error, 1)
		go func() {
			_, err := p[0].Write(data)
			if err == nil {
				err = p[0].CloseWrite()
			}
			writer <- err
		}()
		time.Sleep(100 * time.Millisecond) // Backpressure before reading.
		got, err := io.ReadAll(p[1])
		if err != nil || !bytes.Equal(data, got) {
			t.Fatalf("received %d of %d: %v", len(got), len(data), err)
		}
		if err := <-writer; err != nil {
			t.Fatal(err)
		}
	}
	select {
	case active := <-done:
		if !active {
			t.Fatal("unexpected fallback")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay failed to close")
	}
}

func TestNATPolicy(t *testing.T) {
	nm := testMap()
	rules := func() string {
		s, _, err := buildSnapshot(nm, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return natGrants(nm, s, nil)
	}
	if r := rules(); strings.Contains(r, "l4proto udp") || !strings.Contains(r, "l4proto icmp ") {
		t.Fatalf("TCP grant should allow only ping in this chain: %q", r)
	}
	nm.PacketFilter[0].IPProto = views.SliceOf([]ipproto.Proto{ipproto.UDP})
	nm.PacketFilter[0].Dsts[0].Net = netip.MustParsePrefix("11.0.0.0/8")
	nm.PacketFilter[0].Dsts[0].Ports = filter.PortRange{First: 53, Last: 54}
	if r := rules(); !strings.Contains(r, "ct original ip saddr { 100.64.0.2 } ct original ip daddr 11.0.0.0/8 meta l4proto udp ct original proto-dst 53-54 ") {
		t.Fatalf("lost grant constraints: %q", r)
	}
	s, _, _ := buildSnapshot(nm, time.Now())
	fc := &fcParams{pub4: [4]byte{203, 0, 113, 5}}
	if r := natGrants(nm, s, fc); !strings.Contains(r, "udpacl ip saddr { 100.64.0.2 } ip daddr 11.0.0.0/8 udp dport 53-54 counter accept") {
		t.Fatalf("missing stateless full-cone grant: %q", r)
	}
	nm.PacketFilter = nil
	if r := rules(); r != "" {
		t.Fatalf("retained grant: %q", r)
	}
}

func TestNATPreRouting(t *testing.T) {
	n := &node{dev: &device{v6: true}, cfg: Config{BlockQUIC: true}, quic: "userspace"}
	if rules := n.natSetupRules(&natLink{}); !strings.Contains(rules, "udp dport 443 tproxy") || !strings.Contains(rules, "tproxy ip6") || strings.Contains(rules, "echo-request accept") {
		t.Fatal(rules)
	}
	// With the eBPF filter, UDP/443 stays on the NAT path.
	n.quic = "eBPF"
	if rules := n.natSetupRules(&natLink{}); strings.Contains(rules, "udp dport 443") {
		t.Fatal(rules)
	}
	n.cfg.DNSOnly = true
	if rules := n.natSetupRules(&natLink{six: true}); !strings.Contains(rules, "udp dport != 53 drop") || strings.Contains(rules, ":15002") {
		t.Fatal(rules)
	}
}
