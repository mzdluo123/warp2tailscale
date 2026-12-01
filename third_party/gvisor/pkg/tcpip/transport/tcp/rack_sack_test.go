package tcp

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestRACKDisjointSACKBlocks(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xfffff700)
	st := stack.New(stack.Options{Clock: faketime.NewManualClock()})
	defer st.Close()
	s := &sender{ep: &Endpoint{stack: st, scoreboard: NewSACKScoreboard(mss, base)}}
	s.MaxPayloadSize = mss
	s.rc.init(s, base)
	// Two fully delivered segments surround a GSO aggregate. The peer
	// reports only the first MSS of the aggregate, in the earlier block.
	var segs [3]segment
	for i, offset := range []seqnum.Size{mss, 2 * mss, 5 * mss} {
		seg := &segs[i]
		seg.sequenceNumber = base.Add(offset)
		seg.xmitCount = 1
		seg.delivery = deliverySnapshot{bytes: uint64(i + 1), valid: true, sent: st.Clock().NowMonotonic().Add(time.Duration(i))}
		seg.txSizePlusOne = mss + 1
		s.writeList.writeList.PushBack(seg)
	}
	segs[1].txSizePlusOne = 2*mss + 1
	ack := &segment{ackNumber: base, hasNewSACKInfo: true}
	ack.parsedOptions.SACKBlocks = []header.SACKBlock{
		{Start: base.Add(5 * mss), End: base.Add(6 * mss)},
		{Start: base.Add(mss), End: base.Add(3 * mss)},
	}
	for _, sb := range ack.parsedOptions.SACKBlocks {
		s.ep.scoreboard.Insert(sb)
	}
	var sample deliverySnapshot
	s.walkSACK(ack, &sample)
	if !sample.valid || sample.bytes != segs[2].delivery.bytes {
		t.Fatalf("did not use the latest fully delivered segment: %+v", sample)
	}
	sample = deliverySnapshot{}
	s.walkSACK(ack, &sample)
	if sample.valid {
		t.Fatal("duplicate SACK yielded another delivery sample")
	}
	if !segs[0].acked || segs[1].acked || !segs[2].acked || s.SackedOut != 2 {
		t.Fatalf("acked %v/%v/%v, SackedOut %d", segs[0].acked, segs[1].acked, segs[2].acked, s.SackedOut)
	}
}

func TestRACKLossOrderAtSameTransmitTime(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xfffffc00)
	s := &sender{ep: &Endpoint{scoreboard: NewSACKScoreboard(mss, base)}}
	s.rc.init(s, base)
	var segs [3]segment
	for i := range segs {
		seg := &segs[i]
		seg.sequenceNumber = base.Add(seqnum.Size(i * mss))
		seg.txSizePlusOne = mss + 1
		seg.xmitCount = 1
		s.writeList.writeList.PushBack(seg)
	}
	// The middle packet was delivered. Its two neighbours have the same
	// transmission timestamp, but only the earlier one can be inferred lost.
	s.rc.EndSequence = base.Add(2 * mss)
	s.ep.scoreboard.Insert(segs[1].sackBlock())
	if n := s.rc.detectLoss(s.rc.XmitTime); n != 1 || !segs[0].lost || segs[2].lost {
		t.Fatalf("detected %d losses, earlier lost=%v later lost=%v", n, segs[0].lost, segs[2].lost)
	}
}

func TestBBRSelectiveDeliveryAcrossWrap(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xfffffc00)
	s := &sender{ep: &Endpoint{scoreboard: NewSACKScoreboard(mss, base)}}
	s.SndUna = base
	prev := s.deliveredSequence()
	block := header.SACKBlock{Start: base.Add(mss), End: base.Add(4 * mss)}
	s.ep.scoreboard.Insert(block)
	if n := prev.Size(s.deliveredSequence()); n != 3*mss {
		t.Fatalf("newly reported SACK bytes %d", n)
	}
	prev = s.deliveredSequence()
	s.SndUna = block.End
	s.ep.scoreboard.Delete(s.SndUna)
	if n := prev.Size(s.deliveredSequence()); n != mss {
		t.Fatalf("hole repair counted %d bytes, want only the missing MSS", n)
	}
}
