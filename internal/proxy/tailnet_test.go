package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// Retain the actual accepted endpoint so the client handshake can be checked
// against the server's live TCP metrics.
type observingListener struct {
	net.Listener
	accepted chan net.Conn
}

func (l observingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted <- c
	}
	return c, err
}

// Exercise the concrete gonet connection and ephemeral UDP listener on an
// isolated two-node Tailnet, with Brutal initially active on the exit node.
func TestTailnetProxy(t *testing.T) {
	t.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	derp := derpserver.New(key.NewNode(), logger.Discard)
	t.Cleanup(func() { derp.Close() })
	relay := httptest.NewTLSServer(derpserver.Handler(derp))
	t.Cleanup(relay.Close)
	stun, closeSTUN := stuntest.Serve(t)
	t.Cleanup(closeSTUN)
	region := &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: relay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port, InsecureForTests: true,
	}}}
	control := &testcontrol.Server{DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: region}}}
	control.HTTPTestServer = httptest.NewServer(control)
	t.Cleanup(control.HTTPTestServer.Close)
	node := func(host, cc string) *tsnet.Server {
		s := &tsnet.Server{Dir: t.TempDir(), ControlURL: control.HTTPTestServer.URL, Hostname: host, Ephemeral: true, ExitTCPCC: cc, ExitBBRQuiet: true}
		if cc == "brutal" {
			s.ExitBrutalRate = 62500
			s.ExitBrutalGain = 20
		}
		t.Cleanup(func() { s.Close() })
		if _, err := s.Up(ctx); err != nil {
			t.Fatal(err)
		}
		return s
	}
	server := node("proxy", "brutal")
	client := node("client", "")
	ln, err := server.Listen("tcp", ":1080")
	if err != nil {
		t.Fatal(err)
	}
	p := Server{DialTCP: echoDial, DialUDP: echoDial, Ready: func() bool { return true }, ListenPacket: server.ListenPacket, Quiet: true}
	done := make(chan error, 1)
	observed := observingListener{ln, make(chan net.Conn, 1)}
	go func() { done <- p.Serve(ctx, observed) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	v4, v6 := server.TailscaleIPs()
	for _, ip := range []netip.Addr{v4, v6} {
		c, err := client.Dial(ctx, "tcp", netip.AddrPortFrom(ip, 1080).String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte{5, 2, 0, 2})
		expect(t, c, []byte{5, 2})
		c.Write([]byte{1, 5, 's', 'p', 'e', 'e', 'd', 2, '1', '2'})
		expect(t, c, []byte{1, 0})
		ep := (<-observed.accepted).(*gonet.TCPConn)
		cc, _, _ := ep.TCPMetrics()
		m, ok := ep.BrutalMetrics()
		if cc != "brutal" || !ok || m.Target != 12*125000 {
			t.Fatal("speed:12", cc, m)
		}
		c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
		expect(t, c, []byte{5, 0, 0})
		bind, err := readTarget(c)
		if err != nil {
			t.Fatal(err)
		}
		if bind.host != ip.String() {
			t.Fatalf("UDP listener %s on TCP family %s", bind.host, ip)
		}
		udp, err := client.Dial(ctx, "udp", netip.AddrPortFrom(ip, bind.port).String())
		if err != nil {
			t.Fatal(err)
		}
		msg := append(appendAddress([]byte{0, 0, 0}, netip.MustParseAddrPort("1.1.1.1:53")), "hello"...)
		udp.SetDeadline(time.Now().Add(5 * time.Second))
		udp.Write(msg)
		expect(t, udp, msg)
		udp.Close()
		c.Close()
	}
	tunnel, err := client.Dial(ctx, "tcp", netip.AddrPortFrom(v4, 1080).String())
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	tunnel.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(tunnel, "CONNECT 8.8.8.8:443 HTTP/1.1\r\nHost: 8.8.8.8:443\r\n\r\nhello")
	expect(t, tunnel, []byte("HTTP/1.1 200 Connection Established\r\n\r\nhello"))
	ep := (<-observed.accepted).(*gonet.TCPConn)
	if cc, _, _ := ep.TCPMetrics(); cc != "bbr" {
		t.Fatal("unauthenticated CONNECT", cc)
	}
	if _, ok := ep.BrutalMetrics(); ok {
		t.Fatal("BBR tunnel retained Brutal group")
	}
	if server.BeginExitTCPShutdown() == 0 {
		t.Fatal("shutdown missed the live proxy tunnel")
	}
	_, err = tunnel.Read(make([]byte, 1))
	var timeout net.Error
	if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("expected tunnel reset", err)
	}

}
