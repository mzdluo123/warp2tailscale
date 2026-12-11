package tcp

import (
	"math/rand"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// The resumed walk must pick exactly the sample a walk from the head of the
// write list picks, across growing blocks, holes, retransmissions, cumulative
// ACKs, merged and appended segments, and sequence wrap.
func TestBBRSampleSACKHintMatchesFullWalk(t *testing.T) {
	const mss = 1000
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock})
	defer st.Close()
	for seed := int64(1); seed <= 40; seed++ {
		rng := rand.New(rand.NewSource(seed))
		base := seqnum.Value(0xffff0000 + uint32(rng.Intn(1<<16)))
		s := &sender{ep: &Endpoint{stack: st, scoreboard: NewSACKScoreboard(mss, base)}}
		s.writeList.set = make(map[*segment]struct{})
		b := newBBR(s)
		next := base
		push := func() {
			size := 1 + rng.Intn(2*mss)
			seg := &segment{txSizePlusOne: int32(size + 1), sequenceNumber: next, xmitCount: 1 + uint32(rng.Intn(8)/7)}
			clock.Advance(time.Duration(rng.Intn(1000)) * time.Microsecond)
			seg.delivery = deliverySnapshot{sent: clock.NowMonotonic(), valid: rng.Intn(20) != 0}
			s.writeList.PushBack(seg)
			next = next.Add(seqnum.Size(size))
		}
		for range 64 {
			push()
		}
		una := base
		hits := 0
		for step := range 2000 {
			switch r := rng.Intn(100); {
			case r < 5 && s.writeList.Front() != nil: // cumulative ACK of the head
				seg := s.writeList.Front()
				una = seg.sequenceNumber.Add(seg.logicalLen())
				s.writeList.Remove(seg)
				s.ep.scoreboard.Delete(una)
			case r < 8 && s.writeList.Front() != nil: // coalesce, as maybeSendSegment does
				seg := s.writeList.Front()
				if n := seg.Next(); n != nil {
					seg.txSizePlusOne += n.txSizePlusOne - 1
					s.writeList.Remove(n)
				}
			case r < 15:
				push()
			}
			if s.writeList.Front() == nil {
				push()
			}
			// Mostly extend a block on the right; sometimes report anywhere.
			span := int(una.Size(next))
			start := rng.Intn(span)
			if rng.Intn(4) != 0 {
				start = max(0, span-rng.Intn(4*mss)-mss)
			}
			end := min(span, start+1+rng.Intn(3*mss))
			block := header.SACKBlock{Start: una.Add(seqnum.Size(start)), End: una.Add(seqnum.Size(end))}
			hint := b.sackHint
			b.sackHint = nil
			want := b.sampleSACK(block)
			b.sackHint = hint
			if b.sackHint != nil {
				hits++
			}
			if got := b.sampleSACK(block); got != want {
				t.Fatalf("seed %d step %d block %v: hinted %+v, full walk %+v", seed, step, block, got, want)
			}
			s.ep.scoreboard.Insert(block)
		}
		if hits == 0 {
			t.Fatalf("seed %d never used the hint", seed)
		}
	}
}
