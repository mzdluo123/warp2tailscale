package tcp_test

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Blackhole the first flight, then hold application reads until the client
// advertises a zero window. Both paths must resume on the same paced socket.
func TestBrutalRepairAndWindowReopen(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) { testBrutalRepairAndWindowReopen(t, false, false) })
	t.Run("all data copies", func(t *testing.T) { testBrutalRepairAndWindowReopen(t, true, false) })
	t.Run("only retransmission copies", func(t *testing.T) { testBrutalRepairAndWindowReopen(t, true, true) })
}

func testBrutalRepairAndWindowReopen(t *testing.T, copies, repairOnly bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	server, tx, ip := pacedTestStack(t, 1)
	defer server.Close()
	client, rx, _ := pacedTestStack(t, 2)
	defer client.Close()
	if err := tcp.ConfigureBrutal(server, 8<<20, 20); err != nil {
		t.Fatal(err)
	}
	if err := tcp.SetBufferSizes(client, 0, 8192); err != nil {
		t.Fatal(err)
	}
	cc := tcpip.CongestionControlOption("brutal")
	if err := server.SetTransportProtocolOption(tcp.ProtocolNumber, &cc); err != nil {
		t.Fatal(err)
	}
	recovery := tcpip.TCPRecovery(0)
	if err := server.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
		t.Fatal(err)
	}
	address := tcpip.FullAddress{NIC: 1, Addr: ip, Port: 8090}
	ln, err := gonet.ListenTCP(server, address, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closedWindow := make(chan struct{})
	var wg sync.WaitGroup
	initialSeqs := make(map[uint32]bool)
	forward := func(src, dst *channel.Endpoint, toClient bool) {
		defer wg.Done()
		blackhole := true
		var once sync.Once
		for {
			p := src.ReadContext(ctx)
			if p == nil {
				return
			}
			h := header.TCP(p.TransportHeader().Slice())
			if toClient && blackhole && p.Data().Size() > 0 {
				blackhole = server.Stats().TCP.Timeouts.Value() == 0
				if blackhole {
					if repairOnly && initialSeqs[h.SequenceNumber()] {
						t.Errorf("original payload sent twice before first RTO at seq %d", h.SequenceNumber())
					}
					initialSeqs[h.SequenceNumber()] = true
					p.DecRef()
					continue
				}
			}
			if !toClient && h.WindowSize() == 0 {
				once.Do(func() { close(closedWindow) })
			}
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: p.ToBuffer()})
			dst.InjectInbound(ipv4.ProtocolNumber, in)
			in.DecRef()
			p.DecRef()
		}
	}
	wg.Add(2)
	go forward(tx, rx, true)
	go forward(rx, tx, false)
	defer func() { cancel(); wg.Wait() }()
	receiver, err := gonet.DialContextTCP(ctx, client, address, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	conn := sender.(*gonet.TCPConn)
	if repairOnly {
		err = conn.SetBrutalRepairCopies("peer", 8<<20, 20)
	} else {
		err = conn.SetBrutalWithDataCopies("peer", 8<<20, 20, copies)
	}
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	sender.SetDeadline(deadline)
	receiver.SetDeadline(deadline)
	payload := bytes.Repeat([]byte("test-paced-window"), 8192)
	sent := make(chan error, 1)
	go func() { _, err := sender.Write(payload); sent <- err }()
	select {
	case <-closedWindow:
	case <-ctx.Done():
		t.Fatal("receiver never closed window")
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(receiver, got); err != nil {
		t.Fatal(err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	metrics, ok := conn.BrutalMetrics()
	if !ok || (metrics.DataCopies > 0) != copies {
		t.Fatalf("copies=%v, metrics=%+v", copies, metrics)
	}
	if !bytes.Equal(payload, got) || server.Stats().TCP.Timeouts.Value() == 0 {
		t.Fatal("missing RTO recovery or corrupt transfer")
	}
}
