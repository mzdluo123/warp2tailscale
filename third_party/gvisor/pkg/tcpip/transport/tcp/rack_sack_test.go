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
	st := stack.New(stack.Options{Clock: faketime.NewManualClock()})
	defer st.Close()
	s := &sender{ep: &Endpoint{stack: st, scoreboard: NewSACKScoreboard(mss, base)}}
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
	for _, tc := range []struct {
		name     string
		recovery tcpip.TCPRecovery
	}{{"sack", 0}, {"rack", tcpip.TCPRACKLossDetection}} {
		t.Run(tc.name, func(t *testing.T) { testBBRSelectiveDeliveryAcrossRTO(t, tc.recovery) })
	}
}

func testBBRSelectiveDeliveryAcrossRTO(t *testing.T, recovery tcpip.TCPRecovery) {
	const mss = 1200
	base := seqnum.Value(0xfffffc00)
	s := &sender{ep: &Endpoint{scoreboard: NewSACKScoreboard(mss, base)}}
	s.ep.SACKPermitted = true
	s.ep.tcpRecovery = recovery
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

func TestRACKRepeatedDSACK(t *testing.T) {
	s := &sender{}
	s.rc.init(s, 0)
	s.rc.minRTT = 100 * time.Millisecond
	s.rtt.SRTT = 150 * time.Millisecond
	for i := 0; i < 300; i++ {
		s.SndUna = s.SndNxt
		s.SndNxt++
		s.rc.setDSACKSeen(true)
		s.rc.exitRecovery()
		s.rc.updateRACKReorderWindow()
		if s.rc.ReoWnd == 0 {
			t.Fatalf("DSACK round %d reset reorder window", i)
		}
	}
	s.rc.setDSACKSeen(false)
	s.rc.updateRACKReorderWindow()
	if s.rc.ReoWndPersist != tcpRACKRecoveryThreshold {
		t.Fatalf("ordinary ACK consumed recovery budget: %d", s.rc.ReoWndPersist)
	}
	for i := 0; i < tcpRACKRecoveryThreshold; i++ {
		s.rc.exitRecovery()
		s.rc.updateRACKReorderWindow()
	}
	if s.rc.ReoWndIncr != 1 || s.rc.ReoWndPersist != 0 {
		t.Fatalf("recovery budget expired with multiplier %d, budget %d", s.rc.ReoWndIncr, s.rc.ReoWndPersist)
	}
}

func TestBBRSelectiveACKWithoutRACK(t *testing.T) {
	const mss = 1000
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	e := testConnectedSender(st, "bbr")
	defer func() { e.setEndpointState(StateClose); e.Close() }()
	s := e.snd
	base := seqnum.Value(0xfffffc00)
	e.SACKPermitted, e.tcpRecovery = true, 0
	e.scoreboard = NewSACKScoreboard(mss, base)
	s.SndUna, s.SndNxt, s.RTTMeasureSeqNum = base, base.Add(3000), base.Add(3000)
	s.MaxPayloadSize, s.Outstanding, s.SndWnd = mss, 3, 64000
	s.RTO = time.Second
	s.resendTimer.init(clock, func() {})
	s.probeTimer.init(clock, func() {})
	s.writeList.set = make(map[*segment]struct{})
	for _, off := range []int{0, 1000} {
		size := mss + off
		seg := newOutgoingSegment(e.TransportEndpointInfo.ID, clock, buffer.MakeWithData(make([]byte, size)), 0)
		seg.sequenceNumber, seg.flags, seg.xmitCount = base.Add(seqnum.Size(off)), header.TCPFlagAck, 1
		seg.delivery = deliverySnapshot{sent: clock.NowMonotonic(), lastACK: clock.NowMonotonic(), valid: true}
		s.writeList.PushBack(seg)
	}
	e.sndQueueInfo.SndBufUsed = 3000
	b := s.cc.(*bbrController)
	clock.Advance(100 * time.Millisecond)
	ack := func(cumulative, start, end int) {
		in := &segment{ackNumber: base.Add(seqnum.Size(cumulative)), rcvdTime: clock.NowMonotonic(), window: s.SndWnd, txSizePlusOne: 1}
		if start < end {
			in.parsedOptions.SACKBlocks = []header.SACKBlock{{Start: base.Add(seqnum.Size(start)), End: base.Add(seqnum.Size(end))}}
		}
		s.handleRcvdSegment(in)
	}
	ack(0, 1000, 1500)
	if b.delivered != 500 || b.bw != 5000 {
		t.Fatalf("partial GSO SACK: delivered=%d bw=%g", b.delivered, b.bw)
	}
	if s.rc.Reord || s.SackedOut != 0 || s.writeList.Back().acked {
		t.Fatal("BBR sample changed RACK bookkeeping")
	}
	ack(0, 1000, 1500)
	if b.acks != 1 {
		t.Fatal("duplicate SACK sampled twice")
	}
	ack(1000, 1250, 2000)
	if b.delivered != 2000 {
		t.Fatalf("overlapping SACK plus cumulative ACK: %d", b.delivered)
	}
	// A retransmitted segment can contribute fresh delivery bytes, but its
	// original send timestamp is ambiguous.
	s.writeList.Back().xmitCount = 2
	bw := b.bw
	ack(1000, 2500, 3000)
	if b.delivered != 2500 || b.bw != bw {
		t.Fatalf("retransmitted SACK: delivered=%d bw=%g, previous %g", b.delivered, b.bw, bw)
	}
	ack(3000, 0, 0)
	if b.delivered != 3000 {
		t.Fatalf("final delivery: %d", b.delivered)
	}
}

func TestRACKFragmentedFlight(t *testing.T) {
	const mss = 1200
	for _, tc := range []struct {
		name                    string
		ranges, packetsPerRange int
		reset                   bool
	}{
		{"few gaps", 7, 1, false},
		{"sparse gaps", 8, 51, false},
		{"dense gaps", 8, 50, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &sender{ep: &Endpoint{scoreboard: NewSACKScoreboard(mss, 0)}}
			s.rc.init(s, 0)
			s.rc.minRTT = 200 * time.Millisecond
			s.rtt.SRTT = s.rc.minRTT
			s.rc.Reord = true
			s.rc.ReoWndIncr = 2
			for range tc.ranges {
				start := s.SndNxt.Add(mss)
				s.SndNxt = start.Add(seqnum.Size(tc.packetsPerRange * mss))
				s.ep.scoreboard.Insert(header.SACKBlock{Start: start, End: s.SndNxt})
				s.SackedOut += tc.packetsPerRange
			}
			s.rc.setDSACKSeen(true)
			s.rc.updateRACKReorderWindow()
			want := 150 * time.Millisecond
			if tc.reset {
				want = 50 * time.Millisecond
			}
			if s.rc.ReoWnd != want {
				t.Fatalf("reordering window = %v, want %v", s.rc.ReoWnd, want)
			}
			s.SndUna = s.SndNxt
			s.retireSACK()
			s.SackedOut = 0
			s.rc.updateRACKReorderWindow()
			if got := s.rc.ReoWnd; got != want+50*time.Millisecond {
				t.Fatalf("window after gaps cleared = %v, want %v", got, want+50*time.Millisecond)
			}
		})
	}
}
