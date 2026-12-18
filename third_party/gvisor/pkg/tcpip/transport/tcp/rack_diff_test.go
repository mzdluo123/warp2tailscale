package tcp

import (
	"math/rand/v2"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// referenceDetectLoss is RACK loss detection over the whole write list in
// sequence order.
func referenceDetectLoss(rc *rackControl, rcvTime tcpip.MonotonicTime) (int, time.Duration) {
	var timeout time.Duration
	numLost := 0
	board := rc.snd.ep.scoreboard
	for seg := rc.snd.writeList.Front(); seg != nil && seg.xmitCount != 0; seg = seg.Next() {
		if board.IsSACKED(seg.sackBlock()) {
			continue
		}
		if seg.lost && seg.xmitCount == 1 {
			numLost++
			continue
		}
		endSeq := seg.sequenceNumber.Add(seqnum.Size(seg.payloadSize()))
		if seg.xmitTime.Before(rc.XmitTime) || (seg.xmitTime == rc.XmitTime && endSeq.LessThan(rc.EndSequence)) {
			timeRemaining := seg.xmitTime.Sub(rcvTime) + rc.RTT + rc.ReoWnd
			if timeRemaining <= 0 {
				seg.lost = true
				numLost++
			} else if timeRemaining > timeout {
				timeout = timeRemaining
			}
		}
	}
	return numLost, timeout
}

// referenceWalkSACK marks every newly covered segment from the head.
func referenceWalkSACK(s *sender, ack *segment) {
	board := s.ep.scoreboard
	for seg := s.writeList.Front(); seg != nil && seg.xmitCount != 0; seg = seg.Next() {
		if !seg.acked && board.IsSACKED(seg.sackBlock()) {
			s.rc.update(seg, ack)
			s.rc.detectReorder(seg)
			seg.acked = true
			s.SackedOut += s.pCount(seg, s.MaxPayloadSize)
		}
	}
}

type flightSpec struct {
	mss   uint16
	base  seqnum.Value
	sizes []int
	sent  []time.Duration
	xmits []uint32
	lost  []bool
	sacks []header.SACKBlock
	news  []header.SACKBlock
	xmit  time.Duration
	end   seqnum.Size
	rtt   time.Duration
	now   time.Duration
}

func randomFlight(rng *rand.Rand) flightSpec {
	f := flightSpec{mss: 100, base: seqnum.Value(rng.Uint32())}
	n := 1 + rng.IntN(60)
	var off int
	for i := range n {
		size := 1 + rng.IntN(4*int(f.mss))
		f.sizes = append(f.sizes, size)
		// Retransmissions move a segment later in time.
		at := time.Duration(i) * time.Millisecond
		xmits := uint32(1)
		if rng.IntN(6) == 0 {
			at += time.Duration(n+rng.IntN(n)) * time.Millisecond
			xmits = 2
		}
		f.sent = append(f.sent, at)
		f.xmits = append(f.xmits, xmits)
		f.lost = append(f.lost, rng.IntN(8) == 0)
		off += size
	}
	block := func() header.SACKBlock {
		start := rng.IntN(off)
		end := start + 1 + rng.IntN(min(off-start, 5*int(f.mss)))
		return header.SACKBlock{Start: f.base.Add(seqnum.Size(start)), End: f.base.Add(seqnum.Size(end))}
	}
	for range rng.IntN(10) {
		f.sacks = append(f.sacks, block())
	}
	for range 1 + rng.IntN(4) {
		f.news = append(f.news, block())
	}
	f.xmit = time.Duration(rng.IntN(2*n)) * time.Millisecond
	// RACK marks loss only at or below RACK.xmit_ts, which never decreases.
	for i := range f.lost {
		f.lost[i] = f.lost[i] && f.sent[i] <= f.xmit
	}
	f.end = seqnum.Size(rng.IntN(off + 1))
	f.rtt = time.Duration(rng.IntN(20)) * time.Millisecond
	f.now = time.Duration(rng.IntN(4*n)) * time.Millisecond
	return f
}

func (f flightSpec) build(t *testing.T, clock tcpip.Clock, st *stack.Stack) (*sender, []*segment) {
	t.Helper()
	board := NewSACKScoreboard(f.mss, f.base)
	s := &sender{ep: &Endpoint{stack: st, scoreboard: board}}
	s.ep.SACKPermitted = true
	s.MaxPayloadSize = int(f.mss)
	s.SndUna = f.base
	s.staleAckedEnd = f.base
	s.rc.init(s, f.base)
	s.reorderTimer.init(clock, func() {})
	for _, sb := range f.sacks {
		board.Insert(sb)
	}
	zero := clock.NowMonotonic()
	var segs []*segment
	off := seqnum.Size(0)
	for i, size := range f.sizes {
		seg := &segment{sequenceNumber: f.base.Add(off), flags: header.TCPFlagAck, xmitCount: f.xmits[i]}
		seg.txSizePlusOne = int32(size + 1)
		seg.xmitTime = zero.Add(f.sent[i])
		seg.lost = f.lost[i]
		seg.acked = board.IsSACKED(seg.sackBlock())
		s.writeList.PushBack(seg)
		segs = append(segs, seg)
		off += seqnum.Size(size)
	}
	s.SndNxt = f.base.Add(off)
	s.writeList.rebuildSent()
	s.rc.XmitTime = zero.Add(f.xmit)
	s.rc.EndSequence = f.base.Add(f.end)
	s.rc.RTT = f.rtt
	return s, segs
}

func TestRACKDetectLossMatchesSequenceWalk(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 0))
	for iter := range 3000 {
		f := randomFlight(rng)
		clock := faketime.NewManualClock()
		st := stack.New(stack.Options{Clock: clock})
		a, segsA := f.build(t, clock, st)
		b, segsB := f.build(t, clock, st)
		now := clock.NowMonotonic().Add(f.now)
		lost := a.rc.detectLoss(now)
		var timeout time.Duration
		if a.reorderTimer.enabled() {
			timeout = a.reorderTimer.target.Sub(clock.NowMonotonic())
		}
		wantLost, wantTimeout := referenceDetectLoss(&b.rc, now)
		if lost != wantLost || timeout != wantTimeout {
			t.Fatalf("iteration %d: %d lost, timeout %v; want %d, %v", iter, lost, timeout, wantLost, wantTimeout)
		}
		for i := range segsA {
			if segsA[i].lost != segsB[i].lost {
				t.Fatalf("iteration %d: segment %d lost=%t, want %t", iter, i, segsA[i].lost, segsB[i].lost)
			}
		}
		for seg := a.writeList.lostHead; seg != nil; seg = seg.lostNext {
			if !seg.lost || (seg.lostNext != nil && !seg.sequenceNumber.LessThan(seg.lostNext.sequenceNumber)) {
				t.Fatalf("iteration %d: lost list out of order", iter)
			}
		}
		st.Close()
	}
}

func TestWalkSACKMatchesFullWalk(t *testing.T) {
	rng := rand.New(rand.NewPCG(4, 0))
	for iter := range 3000 {
		f := randomFlight(rng)
		clock := faketime.NewManualClock()
		st := stack.New(stack.Options{Clock: clock})
		a, segsA := f.build(t, clock, st)
		b, segsB := f.build(t, clock, st)
		ack := &segment{rcvdTime: clock.NowMonotonic().Add(f.now)}
		var low seqnum.Value
		haveLow := false
		for _, sb := range f.news {
			if a.ep.scoreboard.IsSACKED(sb) {
				continue
			}
			ack.hasNewSACKInfo = true
			if merged, ok := a.insertSACK(sb); ok && (!haveLow || merged.Start.LessThan(low)) {
				low, haveLow = merged.Start, true
			}
			b.ep.scoreboard.Insert(sb)
		}
		ack.parsedOptions.SACKBlocks = f.news
		a.walkSACK(ack, nil, low, haveLow)
		if ack.hasNewSACKInfo {
			referenceWalkSACK(b, ack)
		}
		for i := range segsA {
			if segsA[i].acked != segsB[i].acked {
				t.Fatalf("iteration %d: segment %d acked=%t, want %t", iter, i, segsA[i].acked, segsB[i].acked)
			}
		}
		if a.SackedOut != b.SackedOut || a.rc.FACK != b.rc.FACK || a.rc.Reord != b.rc.Reord ||
			a.rc.XmitTime != b.rc.XmitTime || a.rc.EndSequence != b.rc.EndSequence || a.rc.RTT != b.rc.RTT {
			t.Fatalf("iteration %d: RACK state differs: %+v vs %+v", iter, a.rc, b.rc)
		}
		st.Close()
	}
}
