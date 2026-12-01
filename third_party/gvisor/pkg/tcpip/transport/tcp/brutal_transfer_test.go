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
	forward := func(src, dst *channel.Endpoint, toClient bool) {
		defer wg.Done()
		blackhole := true
		var first uint32
		seen := false
		var once sync.Once
		for {
			p := src.ReadContext(ctx)
			if p == nil {
				return
			}
			h := header.TCP(p.TransportHeader().Slice())
			if toClient && blackhole && p.Data().Size() > 0 {
				seq := h.SequenceNumber()
				if seen && seq == first {
					blackhole = false
				}
				if !seen {
					first, seen = seq, true
				}
				if blackhole {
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
	if !bytes.Equal(payload, got) || server.Stats().TCP.Timeouts.Value() == 0 {
		t.Fatal("missing RTO recovery or corrupt transfer")
	}
}
