package tcp

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestOutgoingPayloadSize(t *testing.T) {
	makeSegment := func(s string) *segment {
		seg := newOutgoingSegment(stack.TransportEndpointID{}, faketime.NewManualClock(), buffer.MakeWithData([]byte(s)), 0)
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

// A fully SACKed GSO segment should stay intact while recovery searches
// for the next hole, including when the write list crosses sequence zero.
func TestNextSegSkipsAcknowledgedAggregate(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xfffffff0)
	s := &sender{ep: &Endpoint{scoreboard: NewSACKScoreboard(mss, base)}}
	s.MaxPayloadSize = mss
	s.writeList.set = make(map[*segment]struct{})
	t.Cleanup(func() {
		for seg := s.writeList.Front(); seg != nil; seg = s.writeList.Front() {
			s.writeList.Remove(seg)
			seg.DecRef()
		}
	})
	appendData := func(start seqnum.Value, size int) *segment {
		seg := newOutgoingSegment(stack.TransportEndpointID{}, faketime.NewManualClock(), buffer.MakeWithData(make([]byte, size)), 0)
		seg.flags = header.TCPFlagAck
		seg.sequenceNumber = start
		s.writeList.PushBack(seg)
		return seg
	}
	first := appendData(base, 4*mss)
	hole := appendData(base.Add(4*mss), 2*mss)
	s.SndNxt = base.Add(8 * mss)
	s.FastRecovery.HighRxt = base - 1
	s.ep.scoreboard.Insert(first.sackBlock())
	s.ep.scoreboard.Insert(header.SACKBlock{Start: base.Add(6 * mss), End: s.SndNxt})
	var scratch [maxSACKBlocks]header.SACKBlock
	got, _, _ := s.NextSeg(first, s.ep.scoreboard.scan(scratch[:0]))
	if got != hole || got.payloadSize() != mss || first.Next() != hole || first.payloadSize() != 4*mss {
		t.Fatal("recovery split acknowledged data or selected the wrong retransmission")
	}
}

func BenchmarkSetPipeActiveFlows(b *testing.B) {
	const mss = 1200
	flows := make([]sender, 96)
	for i := range flows {
		s := &flows[i]
		s.ep = &Endpoint{scoreboard: NewSACKScoreboard(mss, 0)}
		s.ep.SACKPermitted = true
		s.FastRecovery.Active = true
		s.SndNxt = 128 * mss
	}
	// Interleave connections as a busy relay does. Each write list scans
	// packet metadata from more than one cache line apart in memory.
	for j := range 128 {
		for i := range flows {
			s := &flows[i]
			start := seqnum.Value(j * mss)
			seg := &segment{sequenceNumber: start, flags: header.TCPFlagAck, txSizePlusOne: mss + 1}
			s.writeList.writeList.PushBack(seg)
			if j%11 == 1 {
				s.ep.scoreboard.Insert(header.SACKBlock{Start: start, End: start.Add(9 * mss)})
			}
		}
	}
	i := 0
	for b.Loop() {
		flows[i].SetPipe()
		i = (i + 1) % len(flows)
	}
}

func TestRACKRepairOfPartiallySACKedAggregate(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xfffffc00)
	s := &sender{ep: &Endpoint{scoreboard: NewSACKScoreboard(mss, base)}}
	s.ep.SACKPermitted = true
	s.MaxPayloadSize = mss
	s.SndUna = base - 1
	s.SndNxt = base.Add(4 * mss)
	s.SndCwnd = 4
	s.rc.init(s, base)
	s.cc = &bbrController{s: s}
	s.writeList.set = make(map[*segment]struct{})
	seg := newOutgoingSegment(stack.TransportEndpointID{}, faketime.NewManualClock(), buffer.MakeWithData(make([]byte, 4*mss)), 0)
	seg.flags = header.TCPFlagAck
	seg.sequenceNumber = base
	seg.xmitCount = 1
	seg.lost = true
	s.writeList.PushBack(seg)
	defer func() {
		for seg := s.writeList.Front(); seg != nil; seg = s.writeList.Front() {
			s.writeList.Remove(seg)
			seg.DecRef()
		}
	}()
	s.ep.scoreboard.Insert(header.SACKBlock{Start: base, End: base.Add(2 * mss)})
	// A closed receiver window prevents retransmission. Recovery should
	// skip the acknowledged prefix and leave the missing suffix pending.
	s.rc.DoRecovery(nil, false)
	var missing seqnum.Size
	for part := s.writeList.Front(); part != nil; part = part.Next() {
		if part.flags&header.TCPFlagPsh != 0 {
			t.Fatal("split introduced a PUSH flag")
		}
		if part.lost {
			if part.sequenceNumber.LessThan(base.Add(2 * mss)) {
				t.Fatal("SACKed prefix still marked for retransmission")
			}
			missing += seqnum.Size(part.payloadSize())
		}
	}
	if missing != 2*mss {
		t.Fatalf("pending repair = %d bytes, want %d", missing, 2*mss)
	}
}

func TestNextSegRepairsOnlyMissingBytes(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xffffff00)
	s := &sender{ep: &Endpoint{scoreboard: NewSACKScoreboard(mss, base)}}
	s.writeList.set = make(map[*segment]struct{})
	s.SndNxt = base.Add(4 * mss)
	s.FastRecovery.HighRxt = base - 1
	seg := newOutgoingSegment(stack.TransportEndpointID{}, faketime.NewManualClock(), buffer.MakeWithData(make([]byte, 4*mss)), 0)
	seg.sequenceNumber = base
	seg.flags = header.TCPFlagAck
	s.writeList.PushBack(seg)
	defer func() {
		for part := s.writeList.Front(); part != nil; part = s.writeList.Front() {
			s.writeList.Remove(part)
			part.DecRef()
		}
	}()
	// The only hole falls within the first MSS and crosses sequence zero.
	s.ep.scoreboard.Insert(header.SACKBlock{Start: base, End: base.Add(200)})
	s.ep.scoreboard.Insert(header.SACKBlock{Start: base.Add(700), End: s.SndNxt})
	var blocks [maxSACKBlocks]header.SACKBlock
	got, _, _ := s.NextSeg(seg, s.ep.scoreboard.scan(blocks[:0]))
	if got == nil {
		t.Fatal("skipped a partially acknowledged segment with a known hole")
	}
	if got.sequenceNumber != base.Add(200) || got.payloadSize() != 500 {
		t.Fatalf("repair starts at %v and covers %d bytes, want %v and 500", got.sequenceNumber, got.payloadSize(), base.Add(200))
	}
}
