package tcp_test

import (
	"bytes"
	"context"
	"io"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// tailLink joins two stacks by a 60 ms path that never reorders. drop sees
// each packet from the server and says whether the path loses it. The bytes
// that survive are complete once stop returns.
func tailLink(t *testing.T, ctx context.Context, gso bool, cfg tcp.TailCopySettings, drop func(h header.TCP, payload int) bool) (server, client *stack.Stack, ip tcpip.Address, wire *int, stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	server, tx, ip := pacedTestStack(t, 1)
	t.Cleanup(server.Close)
	client, rx, _ := pacedTestStack(t, 2)
	t.Cleanup(client.Close)
	if gso {
		tx.SupportedGSOKind = stack.HostGSOSupported
		// Aggregates leave with the checksum still to be filled in.
		rx.LinkEPCapabilities |= stack.CapabilityRXChecksumOffload
	}
	if err := tcp.ConfigureTailCopies(server, cfg); err != nil {
		t.Fatal(err)
	}
	for _, st := range []*stack.Stack{server, client} {
		rack, sack := tcpip.TCPRecovery(tcpip.TCPRACKLossDetection), tcpip.TCPSACKEnabled(true)
		if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &rack); err != nil {
			t.Fatal(err)
		}
		if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	wire = new(int)
	forward := func(src, dst *channel.Endpoint, toClient bool) {
		defer wg.Done()
		// One queue, so that the path never reorders.
		type arrival struct {
			at   time.Time
			body buffer.Buffer
		}
		q := make(chan arrival, 4096)
		defer close(q)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for a := range q {
				time.Sleep(time.Until(a.at))
				in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: a.body})
				dst.InjectInbound(ipv4.ProtocolNumber, in)
				in.DecRef()
			}
		}()
		for {
			p := src.ReadContext(ctx)
			if p == nil {
				return
			}
			n := p.Data().Size()
			if toClient {
				if drop(header.TCP(p.TransportHeader().Slice()), n) {
					p.DecRef()
					continue
				}
				*wire += n
			}
			q <- arrival{time.Now().Add(30 * time.Millisecond), p.ToBuffer()}
			p.DecRef()
		}
	}
	wg.Add(2)
	go forward(tx, rx, true)
	go forward(rx, tx, false)
	stop = func() { cancel(); wg.Wait() }
	t.Cleanup(stop)
	return server, client, ip, wire, stop
}

// tailTransfer sends one response of size bytes over a tailLink.
func tailTransfer(t *testing.T, size int, gso bool, cfg tcp.TailCopySettings, drop func(h header.TCP, payload int) bool) (took time.Duration, wire int, retransmits uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, client, ip, sent, stop := tailLink(t, ctx, gso, cfg, drop)
	addr := tcpip.FullAddress{NIC: 1, Addr: ip, Port: 8091}
	ln, err := gonet.ListenTCP(server, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	want := make([]byte, size)
	rand.New(rand.NewSource(1)).Read(want)
	receiver, err := gonet.DialContextTCP(ctx, client, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	go c.Write(want)
	got := make([]byte, size)
	receiver.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.ReadFull(receiver, got); err != nil {
		t.Fatal(err)
	}
	took = time.Since(start)
	if !bytes.Equal(got, want) {
		t.Fatal("the response arrived corrupted")
	}
	time.Sleep(100 * time.Millisecond) // copies still on their way
	stop()
	return took, *sent, uint64(server.Stats().TCP.Retransmits.Value())
}

// loseFirst loses the first transmission of whatever holds the last byte.
func loseFirst() func(header.TCP, int) bool {
	seen := map[uint32]bool{}
	return func(h header.TCP, n int) bool {
		if n == 0 || seen[h.SequenceNumber()] {
			return false
		}
		seen[h.SequenceNumber()] = true
		return true
	}
}

var tailOn = tcp.TailCopySettings{Packets: 10, Delay: 5 * time.Millisecond, SharePercent: 5, Always: true}

func TestTailCopyRepairsWithoutARoundTrip(t *testing.T) {
	without, _, _ := tailTransfer(t, 3000, false, tcp.TailCopySettings{}, loseFirst())
	with, _, retransmits := tailTransfer(t, 3000, false, tailOn, loseFirst())
	if without < 90*time.Millisecond {
		t.Fatalf("a lost response took %v without copies: the test shows nothing", without)
	}
	if with > 60*time.Millisecond || retransmits != 0 {
		t.Fatalf("took %v with %d retransmissions, want the copy after 5 ms to do", with, retransmits)
	}
}

func TestTailCopyBudget(t *testing.T) {
	none := func(header.TCP, int) bool { return false }
	const size = 200_000
	for _, gso := range []bool{false, true} {
		_, plain, _ := tailTransfer(t, size, gso, tcp.TailCopySettings{}, none)
		_, copied, _ := tailTransfer(t, size, gso, tailOn, none)
		if plain != size {
			t.Fatalf("gso=%v: %d payload bytes on a clean path without copies, want %d", gso, plain, size)
		}
		if extra := copied - size; extra <= 0 || extra > 10*1460 {
			t.Fatalf("gso=%v: %d bytes copied, want some and no more than ten packets", gso, extra)
		}
	}
}

// Everything from the middle of the flight on is lost once, so the client can
// only be whole if copies cut from a GSO aggregate carry the right bytes.
func TestTailCopyFromGSO(t *testing.T) {
	first := true
	tailTransfer(t, 60_000, true, tailOn, func(_ header.TCP, n int) bool {
		lost := first && n > 1500
		first = first && !lost
		return lost
	})
}

// tailRequests has conns connections ask for reqs responses of three packets
// each, and returns what the server knows about their device.
func tailRequests(t *testing.T, server, client *stack.Stack, ip tcpip.Address, port uint16, conns, reqs int, setup func(*gonet.TCPConn) error) (m tcp.TailCopyMetrics) {
	t.Helper()
	addr := tcpip.FullAddress{NIC: 1, Addr: ip, Port: port}
	ln, err := gonet.ListenTCP(server, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var wg sync.WaitGroup
	defer wg.Wait()
	for range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := gonet.DialTCP(client, addr, ipv4.ProtocolNumber)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			buf := make([]byte, 3000)
			for range reqs {
				if _, err := c.Write(buf[:1]); err != nil {
					t.Error(err)
					return
				}
				if _, err := io.ReadFull(c, buf); err != nil {
					t.Error(err)
					return
				}
				time.Sleep(80 * time.Millisecond)
			}
		}()
	}
	var served sync.WaitGroup
	var last *gonet.TCPConn
	for range conns {
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		c := conn.(*gonet.TCPConn)
		if last = c; setup != nil {
			if err := setup(c); err != nil {
				t.Fatal(err)
			}
		}
		served.Add(1)
		go func() {
			defer served.Done()
			defer c.Close()
			buf := make([]byte, 3000)
			for {
				if _, err := io.ReadFull(c, buf[:1]); err != nil {
					return
				}
				c.Write(buf)
			}
		}()
	}
	served.Wait()
	m, ok := last.TailCopyMetrics()
	if !ok {
		t.Fatal("no metrics")
	}
	return m
}

// No connection here sends enough to judge the path, and copies hide most of
// the losses they are sent for. The estimate has to survive both.
func TestTailCopyFollowsDeviceLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var loss atomic.Int64
	rng := rand.New(rand.NewSource(1))
	cfg := tcp.DefaultTailCopies()
	server, client, ip, _, _ := tailLink(t, ctx, false, cfg, func(_ header.TCP, n int) bool {
		return n > 0 && rng.Int63n(100) < loss.Load()
	})
	m := tailRequests(t, server, client, ip, 8093, 40, 3, nil)
	if m.Active || m.Copies != 0 || m.Lost != 0 || m.Packets < 360 {
		t.Fatalf("on a clean path: %+v", m)
	}
	loss.Store(20)
	m = tailRequests(t, server, client, ip, 8094, 40, 10, nil)
	// Loss has just risen, so a trial may be under way.
	if m.State != "on" && m.State != "paused" || m.Copies < 400 || m.Repaired < 40 || m.Switches != 1 || m.Congested != 0 {
		t.Fatalf("on a lossy path: %+v", m)
	}
	// 360 clean packets before 1200 with 20% loss.
	if m.Loss < .11 || m.Loss > .20 {
		t.Fatalf("estimated %.3f, want about 0.154: %+v", m.Loss, m)
	}
}

func TestTailCopyLeavesCopyModesAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	server, client, ip, _, _ := tailLink(t, ctx, false, tailOn, func(header.TCP, int) bool { return false })
	for i, tc := range []struct {
		name   string
		set    func(*gonet.TCPConn) error
		copied bool
	}{
		{"none", func(c *gonet.TCPConn) error { return c.SetBrutal("k", 10_000_000, 20) }, true},
		{"repair", func(c *gonet.TCPConn) error { return c.SetBrutalRepairCopies("k", 10_000_000, 20) }, false},
		{"redundant", func(c *gonet.TCPConn) error { return c.SetBrutalWithDataCopies("k", 10_000_000, 20, true) }, false},
	} {
		if m := tailRequests(t, server, client, ip, uint16(8100+i), 1, 2, tc.set); (m.ConnCopies > 0) != tc.copied {
			t.Errorf("%s: %+v", tc.name, m)
		}
	}
}

func TestTailCopySettings(t *testing.T) {
	st, _, _ := pacedTestStack(t, 1)
	defer st.Close()
	for _, tc := range []struct {
		cfg tcp.TailCopySettings
		ok  bool
	}{
		{tcp.TailCopySettings{}, true},
		{tcp.DefaultTailCopies(), true},
		{tcp.TailCopySettings{Packets: 256, Delay: 100 * time.Millisecond, SharePercent: 100}, true},
		{tcp.TailCopySettings{Packets: -1, Delay: time.Millisecond}, false},
		{tcp.TailCopySettings{Packets: 257, Delay: time.Millisecond}, false},
		{tcp.TailCopySettings{Packets: 1}, false},
		{tcp.TailCopySettings{Packets: 1, Delay: 101 * time.Millisecond}, false},
		{tcp.TailCopySettings{Packets: 1, Delay: time.Millisecond, SharePercent: 101}, false},
		{tcp.TailCopySettings{Packets: 1, Delay: time.Millisecond, SharePercent: -1}, false},
		{tcp.TailCopySettings{Packets: 1, Delay: time.Millisecond, MaxCopies: 3}, true},
		{tcp.TailCopySettings{Packets: 1, Delay: time.Millisecond, MaxCopies: 4}, false},
		{tcp.TailCopySettings{Packets: 1, Delay: time.Millisecond, MaxCopies: -1}, false},
		{tcp.TailCopySettings{Packets: 1, Delay: time.Millisecond, MaxRate: -1}, false},
	} {
		if err := tcp.ConfigureTailCopies(st, tc.cfg); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.cfg, err)
		}
	}
}

// The path loses the last packet of a response and its first copy.
func TestTailCopySecondCopy(t *testing.T) {
	for _, gso := range []bool{false, true} {
		cfg := tailOn
		cfg.MaxCopies = 2
		var seen atomic.Int64
		lose := func(h header.TCP, n int) bool {
			// An aggregate carries the whole response.
			return n > 0 && (gso || n < 1000) && seen.Add(1) <= 2
		}
		took, _, retransmits := tailTransfer(t, 2*1220+500, gso, cfg, lose)
		if took > 110*time.Millisecond || retransmits != 0 {
			t.Errorf("gso=%t: took %v with %d retransmits", gso, took, retransmits)
		}
		seen.Store(0)
		cfg.MaxCopies = 1
		if took, _, _ := tailTransfer(t, 2*1220+500, gso, cfg, lose); took < 110*time.Millisecond {
			t.Errorf("gso=%t: took %v without a second copy", gso, took)
		}
	}
}

func TestTailCopyObserveOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rng := rand.New(rand.NewSource(1))
	cfg := tcp.DefaultTailCopies()
	cfg.ObserveOnly = true
	server, client, ip, _, _ := tailLink(t, ctx, false, cfg, func(_ header.TCP, n int) bool {
		return n > 0 && rng.Int63n(100) < 20
	})
	m := tailRequests(t, server, client, ip, 8095, 40, 6, nil)
	if m.State != "observe" || m.Active || m.Copies != 0 || m.Skipped < 200 || m.Loss < .14 || m.Loss > .26 {
		t.Fatalf("%+v", m)
	}
}

func TestTailCopyMaxRate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cfg := tailOn
	cfg.MaxRate = 10_000 // beyond what 64 KiB of savings cover
	server, client, ip, _, _ := tailLink(t, ctx, false, cfg, func(header.TCP, int) bool { return false })
	start := time.Now()
	m := tailRequests(t, server, client, ip, 8096, 20, 6, nil)
	// Each response is 3000 bytes in 3 packets.
	most := uint64((64<<10+10_000*time.Since(start).Seconds())/1000) + 1
	if m.Copies > most || m.Copies < 40 || m.Copies+m.Skipped < 300 {
		t.Fatalf("want at most %d copies: %+v", most, m)
	}
}

// The allowance is in packets, however small they are.
func TestTailCopyCountsSmallPackets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, client, ip, _, _ := tailLink(t, ctx, false, tailOn, func(header.TCP, int) bool { return false })
	addr := tcpip.FullAddress{NIC: 1, Addr: ip, Port: 8097}
	ln, err := gonet.ListenTCP(server, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	receiver, err := gonet.DialContextTCP(ctx, client, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := conn.(*gonet.TCPConn)
	for _, n := range []int{10, 20} { // the window begins at 10
		for range n {
			if _, err := c.Write(make([]byte, 50)); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if m, _ := c.TailCopyMetrics(); m.Packets != 30 || m.ConnCopies != 20 {
		t.Fatalf("%+v", m)
	}
}
