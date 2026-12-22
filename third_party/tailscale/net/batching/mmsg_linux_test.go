// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/types/nettype"
)

func upgradedConn(t testing.TB, network, addr string) (*linuxBatchingConn, netip.AddrPort) {
	t.Helper()
	uc, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
	if err != nil {
		t.Skipf("%s: %v", network, err)
	}
	t.Cleanup(func() { uc.Close() })
	c, ok := TryUpgradeToConn(nettype.PacketConn(uc), network, "", nil).(*linuxBatchingConn)
	if !ok {
		t.Skip("no batching support")
	}
	return c, uc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func readAll(t testing.TB, c *linuxBatchingConn, want int, from netip.AddrPort) [][]byte {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	slab := make([]byte, 4*ReadSlabMultiple)
	packets := make([]ReceivedPacket, 4*MinimumReadBatchSize)
	var got [][]byte
	for len(got) < want {
		n, err := c.ReadBatch(slab, packets)
		if err != nil {
			t.Fatalf("after %d of %d packets: %v", len(got), want, err)
		}
		for _, p := range packets[:n] {
			if p.Source != from {
				t.Fatalf("source %v, want %v", p.Source, from)
			}
			got = append(got, bytes.Clone(slab[p.Offset:p.Offset+p.Size]))
		}
	}
	return got
}

// The batch must survive real sockets in both address families, with and
// without segmentation offload, including mixed sizes that split a GSO run.
func TestMmsgConnRoundTrip(t *testing.T) {
	for _, tc := range []struct{ network, addr string }{{"udp4", "127.0.0.1:0"}, {"udp6", "[::1]:0"}} {
		for _, offload := range []bool{true, false} {
			t.Run(tc.network, func(t *testing.T) {
				tx, txAddr := upgradedConn(t, tc.network, tc.addr)
				rx, rxAddr := upgradedConn(t, tc.network, tc.addr)
				if !offload {
					tx.txOffload.Store(false)
				}
				for round := range 3 { // reuses pooled headers with other lengths
					var bufs [][]byte
					for i := range 40 >> round {
						size := 1200
						if i%7 == 6 {
							size = 100 + i
						}
						// Spare capacity lets the GSO path append in place.
						b := make([]byte, size, 64<<10)
						for j := range b {
							b[j] = byte(i + j + round)
						}
						bufs = append(bufs, b)
					}
					if err := tx.WriteBatchTo(bufs, rxAddr, packet.GeneveHeader{}, 0); err != nil {
						t.Fatal(err)
					}
					got := readAll(t, rx, len(bufs), txAddr)
					if len(got) != len(bufs) {
						t.Fatalf("got %d packets, want %d", len(got), len(bufs))
					}
					for i := range bufs {
						if !bytes.Equal(got[i], bufs[i]) {
							t.Fatalf("round %d packet %d differs (%d vs %d bytes)", round, i, len(got[i]), len(bufs[i]))
						}
					}
				}
			})
		}
	}
}

// ReadBatch must sleep in the poller until data arrives, and both a deadline
// and a close have to interrupt it with the errors callers test for.
func TestMmsgConnBlocksAndUnblocks(t *testing.T) {
	rx, rxAddr := upgradedConn(t, "udp4", "127.0.0.1:0")
	tx, txAddr := upgradedConn(t, "udp4", "127.0.0.1:0")
	time.AfterFunc(50*time.Millisecond, func() {
		tx.WriteBatchTo([][]byte{[]byte("late")}, rxAddr, packet.GeneveHeader{}, 0)
	})
	if got := readAll(t, rx, 1, txAddr); string(got[0]) != "late" {
		t.Fatalf("got %q", got[0])
	}
	slab := make([]byte, ReadSlabMultiple)
	packets := make([]ReceivedPacket, MinimumReadBatchSize)
	rx.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	var ne net.Error
	if _, err := rx.ReadBatch(slab, packets); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("deadline: %v", err)
	}
	rx.SetReadDeadline(time.Time{})
	time.AfterFunc(20*time.Millisecond, func() { rx.Close() })
	if _, err := rx.ReadBatch(slab, packets); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("close: %v", err)
	}
	if err := rx.WriteBatchTo([][]byte{[]byte("x")}, txAddr, packet.GeneveHeader{}, 0); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
}
