package tcp

import (
	"fmt"
	"slices"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TailCopySettings bounds the extra copies sent of the end of a write burst.
//
// Nothing follows the last packets of a response, so no SACK can reveal that
// they were lost: the sender waits for a tail loss probe, two smoothed round
// trips later. Once the send queue has been empty for Delay, the last packets
// not yet acknowledged are sent once more. A bulk transfer never drains its
// queue for that long, so it does not pay for copies.
type TailCopySettings struct {
	// Packets is the most copied for one flight, a run of sending that began
	// with nothing outstanding. 0 turns copies off.
	Packets int
	// Delay separates a copy from its original, so that one loss burst is
	// less likely to take both.
	Delay time.Duration
	// SharePercent is how many copies 100 new packets add to the allowance of
	// a flight that goes on, such as a stream whose source delivers in pieces.
	SharePercent int
	// MaxCopies is how often a packet is copied at most, Delay apart. Copies
	// after the first are sent only to devices with heavy loss, where the
	// first is often lost as well. 0 means 1.
	MaxCopies int
	// MaxRate bounds the copies of one device, in payload bytes per second.
	// 0 means no bound.
	MaxRate int64
	// ObserveOnly estimates loss and counts the copies that would be sent,
	// but sends none.
	ObserveOnly bool
	// Always sends copies whatever the loss, for tests and experiments.
	// Otherwise a device gets them only while it loses packets (tail_loss.go).
	Always bool
}

// DefaultTailCopies returns the settings to start from.
func DefaultTailCopies() TailCopySettings {
	return TailCopySettings{Packets: 10, Delay: 15 * time.Millisecond, SharePercent: 5, MaxCopies: 1, MaxRate: 1_250_000}
}

// Validate reports settings out of range.
func (cfg TailCopySettings) Validate() error {
	switch {
	case cfg.Packets < 0 || cfg.Packets > 256:
		return fmt.Errorf("tail copy packets must be 0..256, got %d", cfg.Packets)
	case cfg.Packets == 0:
		return nil
	case cfg.Delay < time.Millisecond || cfg.Delay > 100*time.Millisecond:
		// TSVal counts milliseconds, and has to tell a copy from its original.
		return fmt.Errorf("tail copy delay must be 1ms..100ms, got %v", cfg.Delay)
	case cfg.SharePercent < 0 || cfg.SharePercent > 100:
		return fmt.Errorf("tail copy share must be 0..100 percent, got %d", cfg.SharePercent)
	case cfg.MaxCopies < 0 || cfg.MaxCopies > 3:
		return fmt.Errorf("tail copies of a packet must be 1..3, got %d", cfg.MaxCopies)
	case cfg.MaxRate < 0:
		return fmt.Errorf("tail copy rate must not be negative, got %d", cfg.MaxRate)
	}
	return nil
}

// ConfigureTailCopies applies to senders created afterwards.
func ConfigureTailCopies(st *stack.Stack, cfg TailCopySettings) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	p := protocolFromStack(st)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tailCopies = cfg
	return nil
}

type tailCopier struct {
	cfg    TailCopySettings
	timer  timer
	budget int          // percent of a packet this flight may still copy
	copied seqnum.Value // everything below was copied, or passed over
	ranges *SACKScoreboard
	again  header.SACKBlock // copied last, and to be copied again
	rounds int              // how many more times

	device         *tailDevice // nil unless copies are configured
	joined         bool        // device counts this connection
	records        []tailRecord
	sample         tailSample
	unknown        []tailSent      // sent, not yet in sample, by sequence
	arrived        *SACKScoreboard // originals not to be taken for lost
	sent, repaired uint64          // packets, for metrics
}

// tailEligible says whether this connection may send copies, and so whether
// it speaks for the loss of its device. Without SACK a copy looks like a
// duplicate ACK. The proxy's own copy modes stay as they are, and hide losses.
//
// +checklocks:s.ep.mu
func (s *sender) tailEligible() bool {
	if s.tail.device == nil || !s.ep.SACKPermitted {
		return false
	}
	b, ok := s.cc.(*brutalController)
	return !ok || b.copyPolicy == brutalCopyNone
}

// tailCopyNewData accounts for new payload about to leave.
//
// +checklocks:s.ep.mu
func (s *sender) tailCopyNewData(seg *segment) {
	t := &s.tail
	if t.cfg.Packets == 0 || seg.payloadSize() == 0 {
		return
	}
	if t.copied.LessThan(s.SndUna) {
		t.copied = s.SndUna // or it falls out of the sequence window
	}
	limit := t.cfg.Packets * 100
	if s.SndUna == s.SndNxt {
		t.budget = limit
		return
	}
	t.budget = min(limit, t.budget+s.pCount(seg, s.MaxPayloadSize)*t.cfg.SharePercent)
}

// tailCopySchedule restarts the wait whenever sending stops on an empty queue.
//
// +checklocks:s.ep.mu
func (s *sender) tailCopySchedule(dataSent bool) {
	t := &s.tail
	if t.cfg.Packets == 0 || !dataSent {
		return
	}
	if s.writeNext != nil || !s.tailEligible() || !t.cfg.Always && !t.device.copying.Load() {
		t.timer.disable()
		return
	}
	t.timer.enable(t.cfg.Delay)
}

// +checklocks:s.ep.mu
func (s *sender) tailCopyExpired() tcpip.Error {
	t := &s.tail
	if t.timer.isUninitialized() || !t.timer.checkExpiration() || !s.ep.EndpointState().connected() {
		return nil
	}
	again, rounds := t.again, t.rounds
	t.rounds = 0
	// Recovery already has its own retransmissions on the way.
	if s.writeNext != nil || s.SndUna == s.SndNxt || s.inRecovery() || s.SndWnd == 0 || !s.tailEligible() {
		return nil
	}
	now := s.ep.stack.Clock().NowMonotonic()
	if !t.device.active(now) && !t.cfg.Always {
		return nil
	}
	mss := s.MaxPayloadSize
	repeated, repeatedPackets := 0, 0
	if rounds > 0 {
		repeated, repeatedPackets = s.tailCopyAgain(again)
	}
	from := s.SndUna
	if from.LessThan(t.copied) {
		from = t.copied
	}
	// Find where the allowance, counted back from the end, begins.
	left := t.budget / 100
	first := (*segment)(nil)
	skip := 0
	for seg := s.writeList.Back(); seg != nil; seg = seg.Prev() {
		n := seg.payloadSize()
		if n == 0 {
			continue // FIN
		}
		if seg.sequenceNumber.LessThan(from) || seg.xmitCount != 1 {
			break
		}
		if seg.acked {
			continue
		}
		packets := (n + mss - 1) / mss
		if packets > left {
			// Only the last packets of a GSO aggregate.
			if left > 0 {
				first, skip = seg, packets-left
			}
			break
		}
		first, left = seg, left-packets
	}
	sent, packets, skipped := 0, 0, 0
	fresh := header.SACKBlock{Start: s.SndNxt, End: s.SndNxt}
	for seg := first; seg != nil; seg = seg.Next() {
		n := seg.payloadSize()
		if n == 0 || seg.acked {
			skip = 0
			continue
		}
		off := skip * mss
		skip = 0
		seq := seg.sequenceNumber.Add(seqnum.Size(off))
		if t.cfg.ObserveOnly || !t.device.take(now, n-off, t.cfg.MaxRate) {
			skipped += (n - off + mss - 1) / mss
			continue
		}
		ts := s.ep.tsValNow()
		if s.tailSend(seg, off) != nil {
			break
		}
		if sent == 0 {
			fresh.Start = seq
		}
		sent += n - off
		if t.ranges == nil {
			t.ranges = NewSACKScoreboard(s.ep.scoreboard.SMSS(), s.SndUna)
		}
		t.ranges.Delete(s.SndUna - copyDSACKHistory)
		t.ranges.Insert(header.SACKBlock{Start: seq, End: seg.sequenceNumber.Add(seqnum.Size(n))})
		for ; off < n; off += mss {
			packets++
			t.records = append(t.records, tailRecord{
				start: seg.sequenceNumber.Add(seqnum.Size(off)),
				end:   seg.sequenceNumber.Add(seqnum.Size(min(n, off+mss))),
				at:    now, ts: ts, copies: 1,
			})
		}
	}
	if extra := len(t.records) - tailRecords - t.cfg.Packets; extra > 0 {
		t.records = slices.Delete(t.records, 0, extra)
	}
	t.copied = s.SndNxt
	t.budget -= 100 * (packets + skipped)
	if skipped > 0 {
		t.device.mu.Lock()
		t.device.total.Skipped += uint64(skipped)
		t.device.mu.Unlock()
	}
	if sent > 0 {
		t.again, t.rounds = fresh, t.cfg.MaxCopies-1
	} else {
		t.rounds = rounds - 1
	}
	if t.rounds > 0 && sent+repeated > 0 && (t.cfg.Always || t.device.heavy.Load()) {
		t.timer.enable(t.cfg.Delay)
	} else {
		t.rounds = 0
	}
	sent += repeated
	packets += repeatedPackets
	if sent == 0 {
		return nil
	}
	t.sent += uint64(packets)
	t.device.mu.Lock()
	t.device.total.Copies += uint64(packets)
	t.device.trial.copies += packets
	t.device.mu.Unlock()
	// Copies are paid for from the same pacing budget as other data.
	switch cc := s.cc.(type) {
	case *brutalController:
		cc.settle(sent)
	case *bbrController:
		if cc.nextSend.Before(now) {
			cc.nextSend = now
		}
		cc.nextSend = cc.nextSend.Add(time.Duration(float64(time.Second) * float64(sent) / cc.rate))
	}
	return nil
}

// tailSend sends the payload of seg from off on once more.
//
// +checklocks:s.ep.mu
func (s *sender) tailSend(seg *segment, off int) tcpip.Error {
	pkt := seg.pkt.Clone()
	defer pkt.DecRef()
	if off > 0 {
		pkt.Data().TrimFront(off)
	}
	// A copy leaves the RTT sample of its original as it was: an ACK for
	// either one is at most a few times Delay apart.
	measured := s.RTTMeasureTime
	defer func() { s.RTTMeasureTime = measured }()
	return s.sendSegmentFromPacketBuffer(pkt, seg.flags, seg.sequenceNumber.Add(seqnum.Size(off)))
}

// tailCopyAgain copies once more what is still missing of a block copied
// before. The first copies were paid for from the allowance; this many more
// are bounded by MaxCopies.
//
// +checklocks:s.ep.mu
func (s *sender) tailCopyAgain(b header.SACKBlock) (sent, packets int) {
	mss := s.MaxPayloadSize
	for seg := s.writeList.Front(); seg != nil && seg.sequenceNumber.LessThan(b.End); seg = seg.Next() {
		n := seg.payloadSize()
		if n == 0 || seg.acked || seg.xmitCount != 1 {
			continue
		}
		off := 0
		if seg.sequenceNumber.LessThan(b.Start) {
			off = int(seg.sequenceNumber.Size(b.Start))
		}
		if off >= n {
			continue
		}
		if !s.tail.device.take(s.ep.stack.Clock().NowMonotonic(), n-off, s.tail.cfg.MaxRate) || s.tailSend(seg, off) != nil {
			break
		}
		sent += n - off
		packets += (n - off + mss - 1) / mss
		copied := header.SACKBlock{Start: seg.sequenceNumber.Add(seqnum.Size(off)), End: seg.sequenceNumber.Add(seqnum.Size(n))}
		for i := range s.tail.records {
			if r := &s.tail.records[i]; r.in(copied) {
				r.copies++
			}
		}
	}
	return sent, packets
}

// ownCopy says whether a DSACK is explained by a copy sent on purpose.
//
// +checklocks:s.ep.mu
func (s *sender) ownCopy(block header.SACKBlock) bool {
	return s.tail.ranges != nil && s.tail.ranges.IsSACKED(block)
}

// tailCopied says whether part of seg was copied. The copy may have filled a
// hole, which must not pass for a late original.
func (s *sender) tailCopied(seg *segment) bool {
	b := seg.sackBlock()
	return slices.ContainsFunc(s.tail.records, func(r tailRecord) bool { return r.overlaps(b) })
}
