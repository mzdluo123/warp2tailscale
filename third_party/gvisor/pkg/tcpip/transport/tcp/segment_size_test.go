package tcp

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestOutgoingPayloadSize(t *testing.T) {
	makeSegment := func(s string) *segment {
		seg := newOutgoingSegment(stack.TransportEndpointID{}, faketime.NewManualClock(), buffer.MakeWithData([]byte(s)))
		t.Cleanup(seg.DecRef)
		return seg
	}
	check := func(s *segment, want int) {
		t.Helper()
		if n := s.payloadSize(); n != want || n != s.pkt.Data().Size() {
			t.Fatalf("cached size %d, packet size %d, want %d", n, s.pkt.Data().Size(), want)
		}
	}
	s, tail := makeSegment("abc"), makeSegment("defg")
	s.merge(tail)
	check(s, 7)
	check(tail, 0)
	clone := s.clone()
	defer clone.DecRef()
	clone.TrimFront(3)
	check(clone, 4)
	check(s, 7)
	var out bytes.Buffer
	if _, err := clone.ReadTo(&out, true); err != nil {
		t.Fatal(err)
	}
	check(clone, 4)
	out.Reset()
	if _, err := clone.ReadTo(&out, false); err != nil || out.String() != "defg" {
		t.Fatalf("read %q: %v", out.String(), err)
	}
	check(clone, 0)
	s.txSizePlusOne = 0 // Uncached after restoring a snapshot.
	s.TrimFront(4)
	check(s, 3)
}
