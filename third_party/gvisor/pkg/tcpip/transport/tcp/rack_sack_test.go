package tcp

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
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
	b := &bbrController{s: s}
	prev := b.deliverySequence()
	block := header.SACKBlock{Start: base.Add(mss), End: base.Add(4 * mss)}
	s.ep.scoreboard.Insert(block)
	if n := prev.Size(b.deliverySequence()); n != 3*mss {
		t.Fatalf("newly reported SACK bytes %d", n)
	}
	prev = b.deliverySequence()
	s.SndUna = block.End
	s.ep.scoreboard.Delete(s.SndUna)
	if n := prev.Size(b.deliverySequence()); n != mss {
		t.Fatalf("hole repair counted %d bytes, want only the missing MSS", n)
	}
}

func TestBBRSelectiveDeliveryAcrossRTO(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xfffffc00)
	s := &sender{ep: &Endpoint{scoreboard: NewSACKScoreboard(mss, base)}}
	s.ep.SACKPermitted = true
	s.ep.tcpRecovery = tcpip.TCPRACKLossDetection
	s.SndUna = base
	b := &bbrController{s: s}
	s.cc = b
	check := func(want seqnum.Size, update func()) {
		t.Helper()
		before := b.deliverySequence()
		update()
		if got := before.Size(b.deliverySequence()); got != want {
			t.Fatalf("delivery advance = %d bytes, want %d", got, want)
		}
	}
	block := header.SACKBlock{Start: base.Add(mss), End: base.Add(3 * mss)}
	check(2*mss, func() { s.insertSACK(block) })
	timeout := func() {
		t.Helper()
		s.resetSACKAfterRTO()
		if !s.ep.scoreboard.Empty() {
			t.Fatal("retransmission still uses pre-timeout SACK ranges")
		}
	}
	timeout()
	check(0, func() { s.insertSACK(block) })
	// The next report repeats one MSS and adds one new MSS.
	block = header.SACKBlock{Start: base.Add(2 * mss), End: base.Add(4 * mss)}
	check(mss, func() { s.insertSACK(block) })
	timeout()
	// A partial cumulative ACK covers the hole and half of an already
	// credited segment. Then a single ACK retires all remaining credit.
	ack := func(n seqnum.Size) {
		s.SndUna = base.Add(n)
		s.retireSACK()
	}
	check(mss, func() { ack(mss + mss/2) })
	check(mss, func() { ack(5 * mss) })
	if b.deliverySACK != nil {
		t.Fatal("delivery scoreboard retained after all ranges retired")
	}
	block = header.SACKBlock{Start: base.Add(6 * mss), End: base.Add(7 * mss)}
	check(mss, func() { s.insertSACK(block) })
}

func TestBrutalRACKPartialLossCredit(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xfffffc00)
	s, clock, link := routedTestSender(t)
	board := NewSACKScoreboard(mss, base)
	s.ep.scoreboard = board
	s.SndUna, s.SndNxt, s.SndWnd, s.SndCwnd = base, base.Add(4*mss), 4*mss, 4
	s.writeList.set = make(map[*segment]struct{})
	s.MaxPayloadSize = mss
	s.rc.init(s, base)
	b := &brutalController{s: s, group: new(brutalGroup), rate: 10000000}
	s.cc = b
	seg := newOutgoingSegment(stack.TransportEndpointID{}, clock, buffer.MakeWithData(make([]byte, 4*mss)))
	seg.sequenceNumber, seg.flags, seg.xmitCount = base, header.TCPFlagAck, 1
	s.writeList.PushBack(seg)
	defer func() {
		for part := s.writeList.Front(); part != nil; part = s.writeList.Front() {
			s.writeList.Remove(part)
			part.DecRef()
		}
	}()
	s.rc.EndSequence = base.Add(5 * mss)
	// Overlapping and duplicated SACKs leave a one-MSS hole straddling wrap.
	for _, offsets := range [][2]int{{0, 600}, {1800, 3600}, {2400, 4800}, {1800, 3600}} {
		before := board.Sacked()
		board.Insert(header.SACKBlock{Start: base.Add(seqnum.Size(offsets[0])), End: base.Add(seqnum.Size(offsets[1]))})
		b.sackChange(before, board.Sacked())
	}
	s.rc.detectLoss(s.rc.XmitTime)
	s.rc.detectLoss(s.rc.XmitTime)
	if got := b.slots[0].losses; got != 1 {
		t.Fatalf("counted %d lost packets for one missing MSS", got)
	}
	s.rc.DoRecovery(nil, false)
	pkt := link.Read()
	if pkt == nil {
		t.Fatal("RACK sent no repair")
	}
	defer pkt.DecRef()
	if seq, n := header.TCP(pkt.TransportHeader().Slice()).SequenceNumber(), pkt.Data().Size(); seq != uint32(base.Add(600)) || n != mss {
		t.Fatalf("repair sequence=%d length=%d, want %d/%d", seq, n, base.Add(600), mss)
	}
	if extra := link.Read(); extra != nil {
		extra.DecRef()
		t.Fatal("RACK retransmitted data outside the hole")
	}

	before := board.Sacked()
	board.Delete(base.Add(4 * mss))
	b.record(4-b.takeSACKCredit(before-board.Sacked(), 4), 0)
	if got := b.slots[0].acked; got != 4 {
		t.Fatalf("credited %d packets across selective and cumulative ACKs, want 4", got)
	}
}
