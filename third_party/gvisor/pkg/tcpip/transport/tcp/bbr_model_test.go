package tcp

import (
	"math"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestBBRModel(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock})
	defer st.Close()
	s := &sender{ep: &Endpoint{stack: st}}
	s.MaxPayloadSize = 1000
	b := newBBR(s)
	if s.SndCwnd != 32 {
		t.Fatal(s.SndCwnd)
	}
	tick := func(d time.Duration) {
		snap := deliverySnapshot{bytes: b.delivered, lastACK: clock.NowMonotonic(), sent: clock.NowMonotonic()}
		clock.Advance(d)
		s.SndNxt += 1000
		s.SndUna = s.SndNxt
		b.ack(1000, time.Millisecond, &snap)
	}
	for i := 0; i < 4; i++ {
		tick(time.Millisecond)
	}
	if b.mode != "DRAIN" || b.bw != 1e6 {
		t.Fatalf("%s %f", b.mode, b.bw)
	}
	tick(time.Millisecond)
	if b.mode != "PROBE_BW" {
		t.Fatal(b.mode)
	}
	tick(time.Millisecond)
	if b.rate != 750000 {
		t.Fatal(b.rate)
	}
	tick(10 * time.Second)
	if b.mode != "PROBE_RTT" || s.SndCwnd != 4 {
		t.Fatal(b.mode, s.SndCwnd)
	}
	tick(199 * time.Millisecond)
	if b.mode != "PROBE_RTT" {
		t.Fatal(b.mode)
	}
	tick(time.Millisecond)
	if b.mode != "PROBE_BW" {
		t.Fatal(b.mode)
	}
}

func TestBBRRefreshMinRTT(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock})
	defer st.Close()
	s := &sender{ep: &Endpoint{stack: st}}
	s.MaxPayloadSize = 1200
	b := newBBR(s)
	const rtt = 180 * time.Millisecond
	for range 100 {
		snap := deliverySnapshot{bytes: b.delivered, lastACK: clock.NowMonotonic(), sent: clock.NowMonotonic()}
		clock.Advance(rtt)
		s.SndNxt += 1200
		s.SndUna = s.SndNxt
		b.ack(1200, rtt, &snap)
		if b.mode == "PROBE_RTT" {
			t.Fatal("entered PROBE_RTT while still observing the minimum RTT")
		}
	}
}

func TestBBRProfiles(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		pacing                       float64
		rounds, drainCwnd, probeCwnd int
	}{
		{"conservative", 2.25, 2, 35, 35},
		{"standard", 2.885, 3, 40, 40},
		{"aggressive", 3, 4, 45, 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := faketime.NewManualClock()
			st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
			defer st.Close()
			if err := ConfigureBBR(st, BBRSettings{Profile: tc.name, Quiet: true}); err != nil {
				t.Fatal(err)
			}
			// Exercise the same connected-socket switch used by the proxy.
			e := testConnectedSender(st, "reno")
			defer func() { e.setEndpointState(StateClose); e.Close() }()
			e.snd.MaxPayloadSize = 1000
			if err := e.SetCongestionControl("bbr"); err != nil {
				t.Fatal(err)
			}
			b := e.snd.cc.(*bbrController)
			if b.rate != tc.pacing*32000/.1 {
				t.Fatalf("initial pacing %f", b.rate)
			}
			// 20 MSS per 100 ms with no ACK aggregation.
			tick := func() {
				snap := deliverySnapshot{bytes: b.delivered, lastACK: clock.NowMonotonic(), sent: clock.NowMonotonic()}
				clock.Advance(100 * time.Millisecond)
				e.snd.SndNxt += 20000
				e.snd.SndUna = e.snd.SndNxt
				b.ack(20000, 100*time.Millisecond, &snap)
			}
			for range tc.rounds {
				tick()
				if b.mode != "STARTUP" {
					t.Fatalf("early exit at round %d", b.round)
				}
			}
			tick()
			if b.mode != "DRAIN" || e.snd.SndCwnd != tc.drainCwnd || math.Abs(b.rate-200000/tc.pacing) > .001 {
				t.Fatalf("drain mode=%s cwnd=%d pacing=%f", b.mode, e.snd.SndCwnd, b.rate)
			}
			tick()
			if b.mode != "PROBE_BW" || e.snd.SndCwnd != tc.probeCwnd {
				t.Fatalf("probe mode=%s cwnd=%d", b.mode, e.snd.SndCwnd)
			}
			tick() // Low-gain phase.
			e.snd.Outstanding = 30
			tick()
			if (b.rate == 150000) != (tc.name == "conservative") {
				t.Fatalf("probe with 1.5 BDP outstanding: %f", b.rate)
			}
			e.snd.Outstanding = 20
			tick()
			if b.rate != 200000 {
				t.Fatalf("drained probe rate %f", b.rate)
			}
		})
	}
}

func TestBBRProfileAckBursts(t *testing.T) {
	clock := faketime.NewManualClock()
	var f bbrProfileFeedback
	start := clock.NowMonotonic()
	f.observeACK(start, 1000, 1000, 1e6, 0, false)
	// A second ACK at the same instant exposes a 3 KB burst.
	if got := f.observeACK(start, 2000, 3000, 1e6, 0, false); got != 3000 {
		t.Fatal(got)
	}
	snap := deliverySnapshot{bytes: 3000, lastACK: start.Add(9 * time.Millisecond)}
	if got := f.limitAckSample(1e6, start.Add(10*time.Millisecond), 4000, &snap); got != 300000 {
		t.Fatalf("conservative sample %f", got)
	}
	h := bbrAckHeight{bytes: 4000, elapsed: time.Millisecond, extra: 3000}
	if h.value(4e6, true) != 0 || h.value(4e6, false) != 3000 {
		t.Fatal("bandwidth increase did not discount conservative credit")
	}
	for _, tc := range []struct {
		name string
		want int
	}{
		{"standard", 40}, {"conservative", 35}, {"aggressive", 48},
	} {
		b := bbrController{mode: "STARTUP", tuning: bbrProfiles[tc.name]}
		if tc.name != "standard" {
			b.feedback = &f
		}
		if got := b.targetWindow(20, 3000, 1000); got != tc.want {
			t.Fatalf("%s burst cwnd=%d", tc.name, got)
		}
		if tc.name == "aggressive" && b.targetWindow(20, 1e9, 1000) != 65 {
			t.Fatal("unbounded ACK allowance")
		}
	}
}

func TestBBRConservativeOvershoot(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	if err := ConfigureBBR(st, BBRSettings{Profile: "conservative", Quiet: true}); err != nil {
		t.Fatal(err)
	}
	s := &sender{ep: &Endpoint{stack: st, protocol: protocolFromStack(st)}}
	s.MaxPayloadSize = 1000
	b := newBBR(s)
	b.bw = 100000
	const rtt = 100 * time.Millisecond
	retransmit := &segment{txSizePlusOne: 8001, xmitCount: 1, xmitTime: clock.NowMonotonic()}
	b.onSend(retransmit)
	b.ack(1000, rtt, nil)
	if b.rate != 720000 {
		t.Fatalf("early correction %f", b.rate)
	}
	b.onSend(retransmit)
	b.ack(1000, rtt, nil)
	if b.rate != 320000 {
		t.Fatalf("corrected rate %f", b.rate)
	}
}

func TestBBRProbeRTTDuringStartup(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock})
	defer st.Close()
	s := &sender{ep: &Endpoint{stack: st}}
	s.MaxPayloadSize = 1000
	b := newBBR(s)
	b.bw, b.minRTT = 1e6, 50*time.Millisecond
	clock.Advance(11 * time.Second)
	b.ack(1000, 60*time.Millisecond, nil)
	if b.mode != "PROBE_RTT" {
		t.Fatal(b.mode)
	}
	clock.Advance(200 * time.Millisecond)
	s.SndNxt, s.SndUna = 2000, 2000
	b.ack(1000, 50*time.Millisecond, nil)
	if b.mode != "STARTUP" || b.rate != 2885000 {
		t.Fatalf("resumed %s at %f", b.mode, b.rate)
	}
}

func TestBBRReentryDiscardsOldSamples(t *testing.T) {
	st := stack.New(stack.Options{TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	e := testConnectedSender(st, "bbr")
	defer func() { e.setEndpointState(StateClose); e.Close() }()
	seg := &segment{xmitCount: 1, delivery: deliverySnapshot{bytes: 1000000, valid: true}}
	e.snd.writeList.writeList.PushBack(seg)
	defer e.snd.writeList.writeList.Remove(seg)
	for _, cc := range []string{"reno", "bbr"} {
		if err := e.SetCongestionControl(cc); err != nil {
			t.Fatal(err)
		}
	}
	var sample deliverySnapshot
	sample.consider(seg)
	if sample.valid {
		t.Fatal("old delivered counter reused after restarting BBR")
	}
}

// Exercise the transmit-time classification as well as the ACK-side filter.
func TestBBRApplicationLimited(t *testing.T) {
	for _, profile := range []string{"standard", "conservative", "aggressive"} {
		t.Run(profile, func(t *testing.T) {
			clock := faketime.NewManualClock()
			st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
			defer st.Close()
			if err := ConfigureBBR(st, BBRSettings{Profile: profile, Quiet: true}); err != nil {
				t.Fatal(err)
			}
			s := &sender{ep: &Endpoint{stack: st, protocol: protocolFromStack(st)}}
			s.MaxPayloadSize, s.SndWnd = 1000, 1<<20
			b := newBBR(s)
			deliver := func(bytes int, appEmpty bool, interval time.Duration) {
				seg := &segment{txSizePlusOne: int32(bytes + 1), sequenceNumber: s.SndNxt, xmitTime: clock.NowMonotonic()}
				var queue segmentList
				queue.PushBack(seg)
				if !appEmpty {
					queue.PushBack(&segment{txSizePlusOne: 1001})
				}
				b.onSend(seg)
				s.SndNxt += seqnum.Value(bytes)
				clock.Advance(interval)
				s.SndUna = s.SndNxt
				b.ack(bytes, 100*time.Millisecond, &seg.delivery)
			}
			for _, bytes := range []int{24000, 48000, 96000, 100000} {
				deliver(bytes, false, 100*time.Millisecond)
			}
			flat := b.flat
			for range 12 {
				deliver(1000, true, 100*time.Millisecond)
			}
			if b.bw != 1e6 || b.mode != "STARTUP" || b.flat != flat || s.SndCwnd <= 4 {
				t.Fatalf("application-limited: bw=%g mode=%s flat=%d cwnd=%d", b.bw, b.mode, b.flat, s.SndCwnd)
			}
			deliver(1000, true, 500*time.Microsecond)
			if b.bw != 2e6 {
				t.Fatalf("higher application-limited sample: bw=%g", b.bw)
			}
			for range 15 {
				deliver(1000, false, 100*time.Millisecond)
			}
			if b.bw != 10000 || b.mode == "STARTUP" {
				t.Fatalf("backlogged: bw=%g mode=%s", b.bw, b.mode)
			}
		})
	}
}

func TestBBRShortWriteSamples(t *testing.T) {
	st := stack.New(stack.Options{Clock: faketime.NewManualClock()})
	defer st.Close()
	for _, tc := range []struct {
		name     string
		cwnd     int
		wnd      seqnum.Size
		recovery bool
		want     bool
	}{
		{"application drained", 32, 64000, false, true},
		{"cwnd full", 2, 64000, false, false},
		{"receiver window full", 32, 2000, false, false},
		{"loss recovery", 32, 64000, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &sender{ep: &Endpoint{stack: st}}
			s.MaxPayloadSize = 1000
			b := newBBR(s)
			s.SndCwnd, s.SndWnd = tc.cwnd, tc.wnd
			if tc.recovery {
				s.state = tcpip.SACKRecovery
			}
			first, last := &segment{txSizePlusOne: 1001}, &segment{txSizePlusOne: 1001, sequenceNumber: 1000}
			var q segmentList
			q.PushBack(first)
			q.PushBack(last)
			b.onSend(first)
			first.xmitCount = 1
			s.Outstanding = 1
			b.onSend(last)
			if first.delivery.appLimited != tc.want || last.delivery.appLimited != tc.want {
				t.Fatalf("sample flags %v, %v", first.delivery.appLimited, last.delivery.appLimited)
			}
		})
	}
}

// Fast recovery holds the window to what is in flight plus what was just
// delivered for one round, then grows it by the delivered amount toward the
// model's window, which returns once recovery ends.
func TestBBRRecoveryPacketConservation(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock})
	defer st.Close()
	s := &sender{ep: &Endpoint{stack: st}}
	s.MaxPayloadSize = 1000
	b := newBBR(s)
	b.settings.Quiet = true
	// sentAgo dates the delivered packet's transmission before this ACK.
	ack := func(advance bool, sentAgo time.Duration) {
		now := clock.NowMonotonic()
		snap := deliverySnapshot{bytes: b.delivered, lastACK: now, sent: now.Add(-sentAgo), valid: true}
		clock.Advance(time.Millisecond)
		if advance {
			s.SndNxt += 1000
			s.SndUna = s.SndNxt
		}
		b.ack(1000, 100*time.Millisecond, &snap)
	}
	for b.mode != "PROBE_BW" {
		ack(true, 0)
	}
	for range 20 {
		ack(true, 0)
	}
	target := s.SndCwnd
	if target < 150 {
		t.Fatalf("model window %d, want about two BDPs of 100 packets", target)
	}
	s.SndNxt += 100000 // a flight of 100 packets is outstanding
	s.Outstanding = 60
	b.HandleLossDetected()
	s.SndCwnd = s.Ssthresh + 3      // enterRecovery
	ack(false, 50*time.Millisecond) // sent before the loss was detected
	if s.SndCwnd != 61 {
		t.Fatalf("first recovery ACK: cwnd %d, want in flight + delivered = 61", s.SndCwnd)
	}
	s.Outstanding = 40
	ack(false, 50*time.Millisecond)
	if s.SndCwnd != 61 {
		t.Fatalf("conservation round shrank or grew cwnd to %d", s.SndCwnd)
	}
	// A packet sent after recovery began is delivered: the round is over.
	ack(false, 0)
	ack(false, 0)
	if s.SndCwnd != 63 {
		t.Fatalf("after one round cwnd %d, want 61 + 1 per delivered packet", s.SndCwnd)
	}
	s.SndCwnd = s.Ssthresh // leaveRecovery restores the prior window
	b.PostRecovery()
	ack(true, 0)
	if s.SndCwnd < target-5 {
		t.Fatalf("model window not restored after recovery: %d, was %d", s.SndCwnd, target)
	}
	b.HandleRTOExpired()
	if b.recovering {
		t.Fatal("RTO left fast-recovery conservation active")
	}
	s.ep.tcpRecovery = tcpip.TCPRACKLossDetection
	b.HandleLossDetected()
	if b.recovering {
		t.Fatal("RACK sender entered packet conservation")
	}
}
