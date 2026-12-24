package tcp

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestTailGate(t *testing.T) {
	type step struct {
		packets, lost int
		after         time.Duration
		on            bool
	}
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"few packets", []step{{99, 50, 0, false}, {1, 0, 0, true}}},
		{"few losses", []step{{100, 4, 0, false}, {0, 1, 0, true}}},
		{"at the upper threshold", []step{{1000, 20, 0, false}, {0, 1, 0, true}}},
		{"between the thresholds", []step{{1000, 15, 0, false}, {0, 6, 0, true}, {1000, 5, 0, true}, {1000, 0, 0, false}, {0, 10, 0, false}}},
		{"losses taken back", []step{{1000, 30, 0, true}, {0, -21, 0, false}, {0, -100, 0, false}, {0, 21, 0, true}}},
		{"idle", []step{{120, 12, 0, true}, {0, 0, time.Minute, true}, {0, 0, time.Minute, false}}},
		{"long idle", []step{{4000, 400, 0, true}, {0, 0, 24 * time.Hour, false}, {100, 10, 0, true}}},
		{"a long history gives way", []step{{4096, 0, 0, false}, {4096, 600, 0, true}, {4096, 0, 0, true}, {4096, 0, 0, true}, {4096, 0, 0, false}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &tailDevice{}
			var now tcpip.MonotonicTime
			for i, s := range tc.steps {
				now = now.Add(s.after)
				if s.packets != 0 || s.lost != 0 {
					d.record(now, s.packets, s.lost, 0, 0)
				}
				d.active(now)
				if on := d.on.Load(); on != s.on {
					t.Fatalf("step %d: on=%t with %v lost of %v", i, on, d.lost, d.packets)
				}
			}
		})
	}
}

func TestTailDeviceOutlivesConnections(t *testing.T) {
	var l tailDevices
	var now tcpip.MonotonicTime
	a, b := l.join("a", now), l.join("a", now)
	if a != b || l.join("b", now) == a {
		t.Fatal("devices mixed up")
	}
	l.leave(a, now)
	now = now.Add(2 * tailForget)
	l.join("c", now)
	if l.m["a"] != a {
		t.Fatal("forgot a device with a connection")
	}
	l.leave(b, now)
	now = now.Add(tailForget - time.Second)
	if l.join("a", now) != a {
		t.Fatal("forgot a device too soon")
	}
	l.leave(a, now)
	now = now.Add(tailForget)
	l.join("d", now)
	if l.m["a"] != nil {
		t.Fatal("device never forgotten")
	}
}

// tailTestSender has sent packets of 1000 bytes from base, 100 ms ago, and
// copies of all of them 90 ms ago.
func tailTestSender(t *testing.T, base seqnum.Value, packets int) (*sender, *faketime.ManualClock) {
	clock := faketime.NewManualClock()
	clock.Advance(time.Hour)
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	t.Cleanup(st.Close)
	e := testConnectedSender(st, "bbr")
	e.SACKPermitted, e.SendTSOk = true, true
	s := e.snd
	s.MaxPayloadSize = 1000
	s.SndUna, s.SndNxt = base, base.Add(seqnum.Size(1000*packets))
	s.rc.init(s, base)
	s.rc.minRTT = 95 * time.Millisecond
	e.scoreboard = NewSACKScoreboard(1000, base)
	s.tailJoin("device")
	s.tail.ranges = NewSACKScoreboard(1000, base)
	clock.Advance(10 * time.Millisecond)
	for i := range packets {
		start := base.Add(seqnum.Size(1000 * i))
		r := tailRecord{start: start, end: start.Add(1000), at: clock.NowMonotonic(), ts: e.tsValNow(), copies: 1}
		s.tail.records = append(s.tail.records, r)
		s.tail.ranges.Insert(header.SACKBlock{Start: r.start, End: r.end})
	}
	clock.Advance(90 * time.Millisecond)
	return s, clock
}

func TestTailObserveACK(t *testing.T) {
	base := seqnum.Value(0xfffffc00) // wraps within the first packet or two
	const early, late = 0, 10 * time.Millisecond
	type ack struct {
		at     time.Duration // since the ACK of an original is due
		packet int           // cumulative
		byCopy bool          // timestamp echoed
		sack   [][2]int
	}
	for _, tc := range []struct {
		name string
		acks []ack
		noTS bool
		lost int
	}{
		{"originals", []ack{{early, 3, false, nil}}, false, 0},
		{"originals, slow path", []ack{{late, 3, false, nil}}, false, 0},
		{"copies", []ack{{late, 3, true, nil}}, false, 3},
		{"first repaired", []ack{{early, 0, false, [][2]int{{1, 3}}}, {late, 3, true, nil}}, false, 1},
		{"SACKed copies", []ack{{late, 0, false, [][2]int{{1, 3}}}, {late, 3, true, nil}}, false, 3},
		// The ACKs of the originals were lost, those of the copies say so.
		{"both arrived", []ack{{late, 3, true, [][2]int{{0, 1}}}, {late, 3, true, [][2]int{{1, 2}}}, {late, 3, true, [][2]int{{2, 3}}}}, false, 0},
		{"both arrived above a hole", []ack{{late, 0, false, [][2]int{{1, 3}}}, {late, 0, false, [][2]int{{1, 2}, {1, 3}}}, {late, 3, true, nil}}, false, 2},
		{"all arrived", []ack{{late, 3, true, [][2]int{{0, 3}}}, {late, 3, true, [][2]int{{0, 3}}}, {late, 3, true, [][2]int{{0, 3}}}}, false, 0},
		{"originals without timestamps", []ack{{early, 3, false, nil}}, true, 0},
		{"copies without timestamps", []ack{{late, 3, false, nil}}, true, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, clock := tailTestSender(t, base, 3)
			s.ep.SendTSOk = !tc.noTS
			defer s.tailLeave()
			at := time.Duration(0)
			for _, a := range tc.acks {
				clock.Advance(a.at - at)
				at = a.at
				seg := &segment{ackNumber: base.Add(seqnum.Size(1000 * a.packet)), rcvdTime: clock.NowMonotonic()}
				if !tc.noTS {
					seg.parsedOptions.TS, seg.parsedOptions.TSEcr = true, s.tail.records[0].ts
					if !a.byCopy {
						seg.parsedOptions.TSEcr -= 10
					}
				}
				for _, b := range a.sack {
					seg.parsedOptions.SACKBlocks = append(seg.parsedOptions.SACKBlocks, header.SACKBlock{Start: base.Add(seqnum.Size(1000 * b[0])), End: base.Add(seqnum.Size(1000 * b[1]))})
				}
				s.tailObserveACK(seg)
				s.SndUna = seg.ackNumber
				s.tailReportSample()
			}
			if m, _ := s.ep.TailCopyMetrics(); m.Lost != uint64(tc.lost) || m.Repaired != uint64(tc.lost) {
				t.Fatalf("%+v, want %d lost", m, tc.lost)
			}
		})
	}
}

// With two copies, one duplicate does not tell whether the original was lost
// or a copy. The ACK that came first does.
func TestTailTwoCopies(t *testing.T) {
	base := seqnum.Value(0xfffffc00)
	block := header.SACKBlock{Start: base, End: base.Add(1000)}
	for _, tc := range []struct {
		name       string
		byCopy     bool
		duplicates int
		lost       uint64
	}{
		{"original lost", true, 1, 1},
		{"ACK of the original lost", true, 2, 0},
		{"copy lost", false, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, clock := tailTestSender(t, base, 1)
			defer s.tailLeave()
			s.tail.records[0].copies = 2
			clock.Advance(10 * time.Millisecond)
			ack := &segment{ackNumber: base.Add(1000), rcvdTime: clock.NowMonotonic()}
			ack.parsedOptions.TS, ack.parsedOptions.TSEcr = true, s.tail.records[0].ts
			if !tc.byCopy {
				ack.parsedOptions.TSEcr -= 10
			}
			s.tailObserveACK(ack)
			s.SndUna = ack.ackNumber
			ack.parsedOptions.SACKBlocks = []header.SACKBlock{block}
			for range tc.duplicates {
				s.tailObserveACK(ack)
			}
			s.tailReportSample()
			if m, _ := s.ep.TailCopyMetrics(); m.Lost != tc.lost {
				t.Fatalf("%+v, want %d lost", m, tc.lost)
			}
		})
	}
}

// Packets join the sample no sooner than their losses could, or a long
// flight would dilute the estimate now and inflate it a round trip later.
func TestTailSampleWaitsForFate(t *testing.T) {
	base := seqnum.Value(0xfffffc00)
	s, _ := tailTestSender(t, base, 0)
	defer s.tailLeave()
	at := func(i int) seqnum.Value { return base.Add(seqnum.Size(1000 * i)) }
	for i := range 10 {
		s.tailObserveSend(&segment{sequenceNumber: at(i), txSizePlusOne: 1001})
	}
	s.SndNxt = at(10)
	check := func(packets, lost uint64) {
		t.Helper()
		s.tailReportSample()
		if m, _ := s.ep.TailCopyMetrics(); m.Packets != packets || m.Lost != lost {
			t.Fatalf("%+v, want %d packets and %d lost", m, packets, lost)
		}
	}
	check(0, 0)
	s.SndUna = at(2)
	check(2, 0)
	s.ep.scoreboard.Insert(header.SACKBlock{Start: at(3), End: at(5)})
	check(5, 0)
	s.tailObserveSend(&segment{sequenceNumber: at(2), txSizePlusOne: 1001, xmitCount: 1})
	check(5, 1)
	s.tailObserveSend(&segment{sequenceNumber: at(9), txSizePlusOne: 1001, xmitCount: 1})
	check(10, 2)
}

func TestTailHeavyLoss(t *testing.T) {
	d := &tailDevice{}
	for i, s := range []struct {
		packets, lost int
		heavy         bool
	}{{99, 20, false}, {1, 0, true}, {150, 0, true}, {50, 0, false}, {0, 9, false}, {0, 1, true}} {
		if d.record(tcpip.MonotonicTime{}, s.packets, s.lost, 0, 0); d.heavy.Load() != s.heavy {
			t.Fatalf("step %d: heavy=%t with %v lost of %v", i, !s.heavy, d.lost, d.packets)
		}
	}
}

// A timeout sends the whole window again, but only what had not been SACKed
// can have been lost, and a duplicate disproves that.
func TestTailTimeoutIsNotLoss(t *testing.T) {
	base := seqnum.Value(0xfffffc00)
	s, _ := tailTestSender(t, base, 0)
	defer s.tailLeave()
	block := func(from, to int) header.SACKBlock {
		return header.SACKBlock{Start: base.Add(seqnum.Size(1000 * from)), End: base.Add(seqnum.Size(1000 * to))}
	}
	flight := &segment{sequenceNumber: base, txSizePlusOne: 10*1000 + 1}
	s.SndNxt = base.Add(10 * 1000)
	s.tailObserveSend(flight)
	s.ep.scoreboard.Insert(block(2, 5))
	s.ep.scoreboard.Insert(block(6, 10))
	s.tailKeepSACK()
	s.ep.scoreboard.Reset()
	for flight.xmitCount = 1; flight.xmitCount < 4; flight.xmitCount++ {
		s.tailObserveSend(flight)
	}
	s.tailReportSample()
	check := func(lost uint64) {
		t.Helper()
		if m, _ := s.ep.TailCopyMetrics(); m.Packets != 10 || m.Lost != lost {
			t.Fatalf("%+v, want %d of 10 lost", m, lost)
		}
	}
	check(3)
	dsack := func(b header.SACKBlock) {
		s.tailObserveACK(&segment{ackNumber: base.Add(10 * 1000), parsedOptions: header.TCPOptions{SACKBlocks: []header.SACKBlock{b}}})
		s.tailReportSample()
	}
	dsack(block(3, 5))
	check(3)
	dsack(block(5, 6))
	check(2)
	dsack(block(5, 6))
	check(2)
}

// A copy fills the hole its original left. That and its DSACK say nothing
// about reordering on the path.
func TestTailCopyIsNotReordering(t *testing.T) {
	base := seqnum.Value(0xfffffc00)
	s, _ := tailTestSender(t, base, 2)
	defer s.tailLeave()
	seg := func(i int) *segment {
		return &segment{sequenceNumber: base.Add(seqnum.Size(1000 * i)), txSizePlusOne: 1001, xmitCount: 1}
	}
	s.rc.detectReorder(seg(3))
	s.rc.detectReorder(seg(0))
	if s.rc.Reord {
		t.Fatal("a copy passed for a late original")
	}
	ack := &segment{ackNumber: base.Add(4000)}
	ack.parsedOptions.SACKBlocks = []header.SACKBlock{{Start: base, End: base.Add(1000)}}
	if s.walkSACK(ack, nil, 0, false); s.rc.DSACKSeen {
		t.Fatal("the DSACK for a copy passed for a needless retransmission")
	}
	s.rc.detectReorder(seg(2))
	if !s.rc.Reord {
		t.Fatal("missed a late packet that had no copy")
	}
}

func TestBindTailCopyDevice(t *testing.T) {
	s, _ := tailTestSender(t, 1, 0)
	l := &s.ep.protocol.tailDevices
	address := s.tail.device
	s.ep.BindTailCopyDevice("")
	if s.tail.device != address {
		t.Fatal("lost the address of an unknown peer")
	}
	s.ep.BindTailCopyDevice("node")
	if s.tail.device.key != "node" || s.tail.device.members != 1 || address.members != 0 {
		t.Fatalf("bound to %q", s.tail.device.key)
	}
	s.tailLeave()
	s.tailLeave()
	s.ep.BindTailCopyDevice("late")
	if l.m["node"].members != 0 || l.m["late"] != nil {
		t.Fatal("membership after close")
	}
	if m, ok := s.ep.TailCopyMetrics(); !ok || m.Device != "node" {
		t.Fatal("metrics gone after close")
	}
}
