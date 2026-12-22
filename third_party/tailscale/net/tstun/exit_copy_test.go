// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package tstun

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/util/eventbus/eventbustest"
)

// setInjectionQueueDepth replaces w's unused injection queue channel with one
// of the given depth, for tests written against a particular queue depth.
func setInjectionQueueDepth(w *Wrapper, depth int) {
	if len(w.injectionQueue.ch) != 0 {
		panic("injection queue in use")
	}
	w.injectionQueue.ch = make(chan tunInjectedRead, depth)
}

func injectedTCP(b testing.TB, ipv6 bool, segments int) (*stack.PacketBuffer, []byte, int) {
	b.Helper()
	var h packet.Header = &packet.IP4Header{IPProto: ipproto.TCP, Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("192.0.2.2")}
	gso := stack.GSOTCPv4
	if ipv6 {
		h = &packet.IP6Header{IPProto: ipproto.TCP, Src: netip.MustParseAddr("2001:db8::1"), Dst: netip.MustParseAddr("2001:db8::2")}
		gso = stack.GSOTCPv6
	}
	tcp := make([]byte, 20+segments*1200)
	tcp[12], tcp[13] = 0x50, 0x10 // 20-byte TCP header and ACK.
	binary.BigEndian.PutUint32(tcp[4:8], 123)
	for i := 20; i < len(tcp); i++ {
		tcp[i] = byte(i % 251)
	}
	raw := packet.Generate(h, tcp)
	payload := raw[h.Len()+20:]
	var views buffer.Buffer
	// Deliberately cross both packet and MSS boundaries in the view list.
	for len(payload) != 0 {
		n := min(631, len(payload))
		views.Append(buffer.NewViewWithData(payload[:n]))
		payload = payload[n:]
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: h.Len() + 20 + 32, Payload: views})
	copy(pkt.TransportHeader().Push(20), tcp[:20])
	copy(pkt.NetworkHeader().Push(h.Len()), raw[:h.Len()])
	copy(pkt.LinkHeader().Push(4), []byte{1, 2, 3, 4}) // not part of the IP packet
	if segments > 1 {
		pkt.GSOOptions = stack.GSO{Type: gso, L3HdrLen: uint16(h.Len()), CsumOffset: 16, MSS: 1200}
	}
	return pkt, raw, h.Len()
}

func TestInjectedScatterPacket(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, segments := range []int{1, 3} {
			t.Run(fmt.Sprintf("IPv6_%t/segments_%d", ipv6, segments), func(t *testing.T) {
				pkt, raw, ipLen := injectedTCP(t, ipv6, segments)
				const spacing = tun.ReadPacketSpacing
				slab := bytes.Repeat([]byte{0xcc}, (segments+1)*spacing+segments*len(raw))
				packets := make([]tun.ReadPacket, segments)
				var w Wrapper
				w.disableFilter = true
				n, err := w.injectedRead(tunInjectedRead{packet: pkt}, slab, packets, spacing)
				if err != nil || n != segments {
					t.Fatalf("injectedRead: %d segments, %v", n, err)
				}
				if !bytes.Equal(slab[:spacing], bytes.Repeat([]byte{0xcc}, spacing)) {
					t.Fatal("wrote into leading spacing")
				}
				for i, meta := range packets[:n] {
					if meta.Size != ipLen+20+1200 {
						t.Fatalf("segment %d: wrong size %d", i, meta.Size)
					}
					got := slab[meta.Offset : meta.Offset+meta.Size]
					if segments == 1 {
						if !bytes.Equal(got, raw) {
							t.Fatal("non-GSO packet changed")
						}
						continue
					}
					var p packet.Parsed
					p.Decode(got)
					if p.IPProto != ipproto.TCP || binary.BigEndian.Uint32(got[ipLen+4:]) != uint32(123+i*1200) ||
						!bytes.Equal(p.Payload(), raw[ipLen+20+i*1200:ipLen+20+(i+1)*1200]) {
						t.Fatalf("segment %d: wrong TCP sequence or payload", i)
					}
				}
			})
		}
	}
}

func TestCloseReleasesInjectedPacket(t *testing.T) {
	_, w := newFakeTUN(t.Logf, eventbustest.NewBus(t), false)
	var released atomic.Int32
	// Waits in the injection queue, with no reader.
	if err := w.InjectOutboundPacketBuffer(newInjectionTestPacket([]byte{1, 2, 3}, &released)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// A late delivery after shutdown must release its reference too.
	if err := w.InjectOutboundPacketBuffer(newInjectionTestPacket([]byte{1, 2, 3}, &released)); err != ErrClosed {
		t.Fatalf("inject after Close = %v, want ErrClosed", err)
	}
	if got := released.Load(); got != 2 {
		t.Fatalf("released %d of 2 packets", got)
	}
}

func TestReadInjectedBatchDefersGSO(t *testing.T) {
	_, w := newFakeTUN(t.Logf, eventbustest.NewBus(t), false)
	defer w.Close()
	w.Start()
	for _, segments := range []int{1, 1, 3} {
		pkt, _, _ := injectedTCP(t, false, segments)
		if err := w.InjectOutboundPacketBuffer(pkt); err != nil {
			t.Fatal(err)
		}
	}
	slab := make([]byte, 64<<10)
	packets := make([]tun.ReadPacket, 3)
	for _, want := range []int{2, 3} {
		n, err := w.injectionQueue.Read(slab, packets)
		if err != nil || n != want {
			t.Fatalf("got %d packets, %v; want %d", n, err, want)
		}
		end := 0
		for i, meta := range packets[:n] {
			if meta.Offset < end+tun.ReadPacketSpacing || meta.Size != 20+20+1200 {
				t.Fatalf("packet %d: overlapping or wrong descriptor %+v", i, meta)
			}
			var p packet.Parsed
			p.Decode(slab[meta.Offset : meta.Offset+meta.Size])
			if p.IPProto != ipproto.TCP {
				t.Fatalf("packet %d: not TCP", i)
			}
			end = meta.Offset + meta.Size
		}
		if end+tun.ReadPacketSpacing > len(slab) {
			t.Fatal("no trailing spacing")
		}
	}
}

// Senders that become ready together must share one read even though the first
// of them wakes the reader.
func TestReadInjectedBatchWaitsForReadySenders(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	_, w := newFakeTUN(t.Logf, eventbustest.NewBus(t), false)
	defer w.Close()
	w.Start()
	first := make(chan int)
	go func() {
		n, _ := w.injectionQueue.Read(make([]byte, 64<<10), make([]tun.ReadPacket, 8))
		first <- n
	}()
	time.Sleep(10 * time.Millisecond) // let the reader block
	for range 4 {
		go w.InjectOutbound(bytes.Repeat([]byte{0x45}, 100))
	}
	if n := <-first; n < 2 {
		t.Fatalf("first read returned %d packet", n)
	}
}

func TestReadInjectedBatchRespectsSlab(t *testing.T) {
	_, w := newFakeTUN(t.Logf, eventbustest.NewBus(t), false)
	defer w.Close()
	w.Start()
	data := bytes.Repeat([]byte{0x45}, 1000)
	for range 3 {
		if err := w.InjectOutbound(data); err != nil {
			t.Fatal(err)
		}
	}
	// Room for two packets with their spacing, but not three.
	slab := make([]byte, 2*len(data)+3*tun.ReadPacketSpacing)
	packets := make([]tun.ReadPacket, 8)
	for _, want := range []int{2, 1} {
		if n, err := w.injectionQueue.Read(slab, packets); err != nil || n != want {
			t.Fatalf("got %d packets, %v; want %d", n, err, want)
		}
	}
}

func TestCloseReleasesDeferredRead(t *testing.T) {
	_, w := newFakeTUN(t.Logf, eventbustest.NewBus(t), false)
	var released atomic.Int32
	pkt := newInjectionTestPacket(make([]byte, 2400), &released)
	pkt.GSOOptions = stack.GSO{Type: stack.GSOTCPv4, MSS: 1200}
	if err := w.InjectOutboundPacketBuffer(pkt); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.injectionQueue.nextFitting(1, 64<<10); ok {
		t.Fatal("GSO packet consumed too early")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got := released.Load(); got != 1 {
		t.Fatalf("released %d packets, want 1", got)
	}
}

func BenchmarkExitInjectedPacket(b *testing.B) {
	for _, segments := range []int{1, 8} {
		b.Run(fmt.Sprintf("segments%d", segments), func(b *testing.B) {
			pkt, raw, _ := injectedTCP(b, false, segments)
			defer pkt.DecRef()
			var w Wrapper
			w.disableFilter = true
			const spacing = tun.ReadPacketSpacing
			slab := make([]byte, (segments+1)*spacing+segments*len(raw))
			packets := make([]tun.ReadPacket, segments)
			b.SetBytes(int64(segments * 1200))
			b.ReportAllocs()
			for b.Loop() {
				pkt.IncRef()
				n, err := w.injectedRead(tunInjectedRead{packet: pkt}, slab, packets, spacing)
				if err != nil || n != segments {
					b.Fatalf("injectedRead: %d segments, %v", n, err)
				}
			}
		})
	}
}
