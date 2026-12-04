package tcp

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestBrutalReferenceWindow(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	if err := ConfigureBrutal(st, 62500000, 20); err != nil {
		t.Fatal(err)
	}
	s := &sender{ep: &Endpoint{stack: st, protocol: protocolFromStack(st)}}
	s.MaxPayloadSize = 1250
	b := newBrutal(s)
	defer b.leave()
	if s.SndCwnd != 100 {
		t.Fatalf("initial 1 ms RTT floor: cwnd=%d", s.SndCwnd)
	}
	s.RTTState.SRTT = 180 * time.Millisecond
	for _, tc := range []struct {
		acked, lost int
		rate        int64
		window      int
	}{
		{40, 9, 62500000, 18000}, // 49 samples
		{5, 0, 75301204, 21686},  // 45 of 54: 83%
		{0, 50, 78125000, 22500}, // 80% floor
	} {
		b.record(tc.acked, tc.lost)
		b.refresh()
		if b.rate != tc.rate || s.SndCwnd != tc.window {
			t.Fatalf("rate=%d cwnd=%d, want %d and %d", b.rate, s.SndCwnd, tc.rate, tc.window)
		}
	}
	clock.Advance(5 * time.Second)
	b.refresh()
	if b.rate != 62500000 || s.SndCwnd != 18000 {
		t.Fatalf("expired samples: %+v", b)
	}
	s.MaxPayloadSize = 1000
	b.sackChange(0, 2000)
	b.sackChange(2000, 2000)
	b.sackChange(2000, 3000)
	if n := b.takeSACKCredit(3000, 4); n != 3 || b.sackCredit != 0 {
		t.Fatalf("SACK credit %d, remaining %d", n, b.sackCredit)
	}
}

func TestBrutalPeerClock(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	p := protocolFromStack(st)
	if err := ConfigureBrutal(st, 1000000, 20); err != nil {
		t.Fatal(err)
	}
	newFlow := func(key string) *brutalController {
		e := &Endpoint{stack: st, protocol: p}
		e.snd = &sender{ep: e}
		e.snd.MaxPayloadSize = 1000
		e.snd.pacingTimer.init(clock, func() {})
		b := newBrutal(e.snd)
		e.snd.cc = b
		e.BindBrutalPeer(key)
		t.Cleanup(e.snd.pacingTimer.cleanup)
		return b
	}
	a, b, c := newFlow("node-a"), newFlow("node-a"), newFlow("node-b")
	now := clock.NowMonotonic()
	if !a.ready(now, 8000) {
		t.Fatal("first reservation delayed")
	}
	a.settle(4000) // unsent half is returned
	if b.ready(now, 2000) || b.start.Sub(now) != 4*time.Millisecond {
		t.Fatal("incorrect group pacing debt", b.start.Sub(now))
	}
	if !c.ready(now, 8000) {
		t.Fatal("other node waited on first node")
	}
	if m := a.metrics(); m.Members != 2 || m.SentBytes != 4000 {
		t.Fatal(m)
	}
	b.leave() // queued reservation returned
	if a.group.next.Sub(now) != 4*time.Millisecond {
		t.Fatal("unused reservation survived close")
	}
	a.leave()
	c.leave()
	// Shutdown can win the race with peer lookup after the handshake.
	c.s.ep.BindBrutalPeer("late-lookup")
	if len(p.brutalGroups) != 0 {
		t.Fatal("group leaked")
	}
}

func TestBrutalSetOnConnectedSender(t *testing.T) {
	st := stack.New(stack.Options{TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	if err := ConfigureBrutal(st, 125000, 20); err != nil {
		t.Fatal(err)
	}
	p := protocolFromStack(st)
	a, b := testConnectedSender(st, "bbr"), testConnectedSender(st, "brutal")
	for _, e := range []*Endpoint{a, b} {
		if err := e.SetBrutal("node#speed=62500000", 62500000, 25); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.SetBrutalWithDataCopies("node#speed=62500000", 62500000, 25, true); err != nil {
		t.Fatal(err)
	}
	if a.snd.cc.(*brutalController).copyPolicy != brutalCopyAll || b.snd.cc.(*brutalController).copyPolicy != brutalCopyNone {
		t.Fatal("data-copy selection leaked across connections sharing a pacing group")
	}
	check := func(e *Endpoint, rate int64, members, cwnd int) {
		t.Helper()
		m, ok := e.BrutalMetrics()
		if !ok || e.cc != "brutal" || m.Target != rate || m.Rate != rate || m.Members != members || m.Cwnd != cwnd {
			t.Fatal(m)
		}
	}
	check(a, 62500000, 2, 125)
	for _, arg := range []struct {
		rate int64
		gain int
	}{{62499, 20}, {125000000001, 20}, {62500, 4}, {62500, 81}} {
		if err := b.SetBrutal("invalid", arg.rate, arg.gain); err == nil {
			t.Fatal("accepted", arg)
		}
	}
	if err := b.SetBrutal("node#speed=1250000", 1250000, 20); err != nil {
		t.Fatal(err)
	}
	check(b, 1250000, 1, 4)
	check(a, 62500000, 1, 125)
	if p.brutalRate != 125000 || p.brutalGain != 20 || len(p.brutalGroups) != 2 {
		t.Fatal("global settings or group membership changed")
	}
	for _, e := range []*Endpoint{a, b} {
		// Finish the connection through the same closed-state cleanup as a reset.
		e.setEndpointState(StateClose)
		e.Close()
		if err := e.SetBrutal("closed", 62500, 20); err == nil {
			t.Fatal("closed endpoint switched")
		}
	}
	if len(p.brutalGroups) != 0 {
		t.Fatal("groups leaked after close")
	}
}

func testConnectedSender(st *stack.Stack, cc string) *Endpoint {
	e := newEndpoint(st, protocolFromStack(st), 0, new(waiter.Queue))
	e.cc = tcpip.CongestionControlOption(cc)
	e.setEndpointState(StateEstablished)
	e.snd = &sender{ep: e}
	e.snd.MaxPayloadSize = 1250
	e.snd.cc = e.snd.initCongestionControl(e.cc)
	return e
}

func TestBrutalSwitchToBBR(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	if err := ConfigureBrutal(st, 125000, 20); err != nil {
		t.Fatal(err)
	}
	p := protocolFromStack(st)
	a, b := testConnectedSender(st, "brutal"), testConnectedSender(st, "brutal")
	for _, e := range []*Endpoint{a, b} {
		defer func() { e.setEndpointState(StateClose); e.Close() }()
	}
	a.snd.pacingTimer.init(clock, func() {})
	a.snd.pacingTimer.enable(time.Second)
	if err := a.SetCongestionControl("unknown"); err == nil {
		t.Fatal("accepted unknown algorithm")
	}
	if err := a.SetCongestionControl("bbr"); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.snd.cc.(*bbrController); !ok || a.cc != "bbr" {
		t.Fatalf("controller %T, algorithm %q", a.snd.cc, a.cc)
	}
	if a.snd.pacingTimer.target != clock.NowMonotonic() {
		t.Fatal("old pacing deadline survived switch")
	}
	if m, ok := b.BrutalMetrics(); !ok || m.Members != 1 {
		t.Fatal(m)
	}
	prev := a.snd.cc
	a.snd.SndCwnd = 123
	if err := a.SetCongestionControl("bbr"); err != nil || a.snd.cc != prev || a.snd.SndCwnd != 123 {
		t.Fatal("BBR selection reset sender state", err)
	}
	if err := b.SetCongestionControl("bbr"); err != nil {
		t.Fatal(err)
	}
	if len(p.brutalGroups) != 0 {
		t.Fatal("group survived last member switching out")
	}
	for _, cc := range []string{"cubic", "reno"} {
		if err := a.SetCongestionControl(cc); err != nil || string(a.cc) != cc {
			t.Fatal(cc, err)
		}
	}
}

func TestBrutalDSACKForKnownCopy(t *testing.T) {
	st := stack.New(stack.Options{TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	ep := testConnectedSender(st, "brutal")
	b := ep.snd.cc.(*brutalController)
	defer b.leave()
	base := seqnum.Value(0xffffff00)
	b.copiedRanges = NewSACKScoreboard(1250, base)
	b.copiedRanges.Insert(header.SACKBlock{Start: base, End: base.Add(1250)})
	for _, tc := range []struct {
		name         string
		offset, size seqnum.Size
		reordered    bool
	}{
		{"copy crosses wrap", 100, 1000, false},
		{"partly covered", 1200, 100, true},
		{"ordinary retransmission", 1500, 300, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ack := &segment{ackNumber: base.Add(4096)}
			ack.parsedOptions.SACKBlocks = []header.SACKBlock{{Start: base.Add(tc.offset), End: base.Add(tc.offset + tc.size)}}
			reports := b.dsackReports
			if !ep.snd.walkSACK(ack, nil) || b.dsackReports != reports+1 || ep.snd.rc.DSACKSeen != tc.reordered {
				t.Fatalf("DSACK reports %d -> %d, RACK DSACKSeen=%t", reports, b.dsackReports, ep.snd.rc.DSACKSeen)
			}
		})
	}
}

func TestBrutalCopyHistoryAcrossReceiveWindow(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xffffff00)
	ep := &Endpoint{scoreboard: NewSACKScoreboard(mss, base)}
	ep.SACKPermitted = true
	s := &sender{ep: ep}
	s.SndUna = base
	s.MaxPayloadSize = mss
	b := &brutalController{s: s, copyPolicy: brutalCopyAll}
	first := segment{sequenceNumber: base, txSizePlusOne: mss + 1}
	b.recordDataCopy(&first)
	recordAt := func(una seqnum.Value) {
		s.SndUna = una
		next := segment{sequenceNumber: una, txSizePlusOne: mss + 1}
		b.recordDataCopy(&next)
	}
	recordAt(base.Add(8 << 20))
	if !b.copiedRanges.IsSACKED(first.sackBlock()) {
		t.Fatal("lost copy history after advancing one receiver window")
	}
	hole := header.SACKBlock{Start: base.Add(mss), End: base.Add(2 * mss)}
	if b.copiedRanges.IsSACKED(hole) {
		t.Fatal("uncopied bytes classified as intentional duplicates")
	}
	recordAt(base.Add(copyDSACKHistory + mss))
	if b.copiedRanges.IsSACKED(first.sackBlock()) {
		t.Fatal("expired bytes still classified as copied")
	}
}
