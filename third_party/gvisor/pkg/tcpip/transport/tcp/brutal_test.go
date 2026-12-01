package tcp

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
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
