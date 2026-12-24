package tcp_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// The client answers whichever SYN-ACK reaches it, so its first ACK only
// measures the path if the second copy carries the time it was sent.
func TestSYNACKRetransmissionRefreshesTimestamp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	server, tx, ip := pacedTestStack(t, 1)
	defer server.Close()
	client, rx, _ := pacedTestStack(t, 2)
	defer client.Close()

	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	stamps := make(chan uint32, 16)
	forward := func(src, dst *channel.Endpoint, drop func(header.TCP) bool) {
		defer wg.Done()
		for {
			p := src.ReadContext(ctx)
			if p == nil {
				return
			}
			if !drop(header.TCP(p.TransportHeader().Slice())) {
				in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: p.ToBuffer()})
				dst.InjectInbound(ipv4.ProtocolNumber, in)
				in.DecRef()
			}
			p.DecRef()
		}
	}
	seen := 0
	wg.Add(2)
	go forward(tx, rx, func(h header.TCP) bool {
		if h.Flags()&header.TCPFlagSyn == 0 {
			return false
		}
		seen++
		stamps <- header.ParseSynOptions(h.Options(), true).TSVal
		return seen == 1
	})
	// Only the first SYN passes: a second one would be answered at once and
	// hide the server's own retransmission.
	syns := 0
	go forward(rx, tx, func(h header.TCP) bool {
		if h.Flags()&header.TCPFlagSyn == 0 {
			return false
		}
		syns++
		return syns > 1
	})

	addr := tcpip.FullAddress{NIC: 1, Addr: ip, Port: 8092}
	ln, err := gonet.ListenTCP(server, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := gonet.DialContextTCP(ctx, client, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()

	first, second := <-stamps, <-stamps
	// The retransmission timer starts at one second.
	if waited := second - first; waited < 500 {
		t.Fatalf("SYN-ACK timestamps %d and %d: the second copy must carry its own time", first, second)
	}
	if _, rtt, _ := accepted.(*gonet.TCPConn).TCPMetrics(); rtt > 500*time.Millisecond {
		t.Fatalf("the wait for the second SYN-ACK was measured as an RTT of %v", rtt)
	}
}
