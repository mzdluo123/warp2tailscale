// BBRv1 for the userspace TCP sender. Rates are payload bytes/second.
package tcp

import (
	"fmt"
	"log"
	"math"
	"slices"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// BBRSettings configures the TCP bandwidth model and pacer for new senders.
type BBRSettings struct {
	Profile                  string
	InitialCwnd, PacingBurst int
	BurstWindow              time.Duration
	RateLimit                int64
	Quiet                    bool // Skip per-flow diagnostic logging on the ACK path.
}

// ConfigureBBR sets defaults for future senders on this stack only.
func ConfigureBBR(st *stack.Stack, cfg BBRSettings) error {
	profile, err := ParseBBRProfile(cfg.Profile)
	if err != nil {
		return err
	}
	cfg.Profile = profile
	if cfg.InitialCwnd == 0 {
		cfg.InitialCwnd = 32
	}
	if cfg.PacingBurst == 0 {
		cfg.PacingBurst = 1
	}
	if cfg.InitialCwnd < 4 || cfg.InitialCwnd > 128 || cfg.PacingBurst < 1 || cfg.PacingBurst > 32 || cfg.BurstWindow < 0 || cfg.BurstWindow > 10*time.Millisecond || cfg.RateLimit < 0 {
		return fmt.Errorf("invalid BBR initial cwnd %d or pacing burst %d", cfg.InitialCwnd, cfg.PacingBurst)
	}
	p := protocolFromStack(st)
	p.mu.Lock()
	p.bbrSettings = cfg
	p.mu.Unlock()
	return nil
}

func (cfg BBRSettings) limitRate(rate float64) float64 {
	if cfg.RateLimit > 0 {
		return min(rate, float64(cfg.RateLimit))
	}
	return rate
}

type deliverySnapshot struct {
	bytes             uint64
	sent, lastACK     tcpip.MonotonicTime
	sendElapsed       time.Duration
	valid, appLimited bool
}

// consider keeps the most recently transmitted unambiguous delivery sample.
func (sample *deliverySnapshot) consider(seg *segment) {
	if seg.xmitCount == 1 && seg.delivery.valid && (!sample.valid || sample.sent.Before(seg.delivery.sent)) {
		*sample = seg.delivery
	}
}

type bbrController struct {
	deliverySACK *SACKScoreboard
	sackHint     *segment // last segment sampleSACK visited; validated before use
	// Loss recovery (Linux BBRv1 bbr_set_cwnd_to_recover_or_restore): for
	// one round after loss, send no more than is delivered, then grow by
	// the delivered amount toward the model's window.
	recovering, conserving              bool
	recoveryStart                       tcpip.MonotonicTime
	recoveryCwnd                        int
	settings                            BBRSettings
	tuning                              bbrTuning
	feedback                            *bbrProfileFeedback // Used by conservative and aggressive senders.
	s                                   *sender
	mode                                string
	probeFromStartup                    bool
	nextRound                           seqnum.Value
	appLimited                          bool
	appLimitedEnd                       seqnum.Value
	lastBandwidthRound, peakSlot        int
	round, flat, cycle                  int
	peak                                [10]float64 // round-indexed max delivery rate
	bw, full, rate                      float64
	minRTT                              time.Duration
	minStamp, phaseStart, probeUntil    tcpip.MonotonicTime
	lastACK, firstSent                  tcpip.MonotonicTime
	nextSend, lastSent, lastLog         tcpip.MonotonicTime
	sentData                            bool
	delivered, acks, retransmits, waits uint64
	gap                                 time.Duration
}

var probeGains = [8]float64{1.25, .75, 1, 1, 1, 1, 1, 1}

func newBBR(s *sender) *bbrController {
	now := s.ep.stack.Clock().NowMonotonic()
	cfg := BBRSettings{Profile: "standard", InitialCwnd: 32, PacingBurst: 1}
	if p := s.ep.protocol; p != nil {
		p.mu.RLock()
		if p.bbrSettings.InitialCwnd != 0 {
			cfg = p.bbrSettings
		}
		p.mu.RUnlock()
	}
	// In-flight segments may still carry snapshots from an earlier BBR
	// instance after a live CC switch. Their byte counters have a different origin.
	for seg := s.writeList.Front(); seg != nil && seg.xmitCount != 0; seg = seg.Next() {
		seg.delivery.valid = false
	}
	s.SndCwnd = cfg.InitialCwnd
	tuning := bbrProfiles[cfg.Profile]
	b := &bbrController{
		settings: cfg, tuning: tuning, s: s, mode: "STARTUP",
		minStamp: now, nextRound: s.SndNxt, lastACK: now, firstSent: now,
		rate: cfg.limitRate(tuning.startupPacing * float64(cfg.InitialCwnd*s.MaxPayloadSize) / .1),
	}
	if cfg.Profile != "standard" {
		b.feedback = new(bbrProfileFeedback)
	}
	return b
}

func (b *bbrController) deliveryBoard() *SACKScoreboard {
	if b.deliverySACK != nil {
		return b.deliverySACK
	}
	return b.s.ep.scoreboard
}

// deliverySequence counts cumulative and selective delivery in sequence space.
func (b *bbrController) deliverySequence() seqnum.Value {
	return b.s.SndUna.Add(b.deliveryBoard().Sacked())
}

// sampleSACK finds a transmission timestamp for newly reported bytes without
// touching RACK's loss/reordering state. A partial GSO range shares the
// original transmission's snapshot. Repeated ranges contribute no sample.
//
// A SACK block usually grows at its right edge while SndUna waits on a hole,
// so walking from the head of the write list on every ACK costs a full window
// of segments and scoreboard lookups (quadratic per round trip). The walk
// resumes at the last segment it visited when that segment is still queued and
// every byte of the block before it was already SACKed: segments before it
// cannot hold newly reported bytes.
func (b *bbrController) sampleSACK(block header.SACKBlock) (sample deliverySnapshot) {
	board := b.deliveryBoard()
	seg := b.s.writeList.Front()
	if h := b.sackHint; h != nil && h.xmitCount != 0 {
		if _, queued := b.s.writeList.set[h]; queued && (!block.Start.LessThan(h.sequenceNumber) ||
			board.IsSACKED(header.SACKBlock{Start: block.Start, End: h.sequenceNumber})) {
			seg = h
		}
	}
	for ; seg != nil && seg.xmitCount != 0 && seg.sequenceNumber.LessThan(block.End); seg = seg.Next() {
		b.sackHint = seg
		if seg.xmitCount != 1 || !seg.delivery.valid {
			continue
		}
		overlap := seg.sackBlock()
		if !block.Start.LessThan(overlap.End) {
			continue
		}
		if overlap.Start.LessThan(block.Start) {
			overlap.Start = block.Start
		}
		if block.End.LessThan(overlap.End) {
			overlap.End = block.End
		}
		if !board.IsSACKED(overlap) {
			sample.consider(seg)
		}
	}
	return sample
}

// HandleLossDetected runs as fast recovery begins. Without RACK it starts
// packet conservation (see recoverWindow). Ssthresh keeps the prior
// window, which leaveRecovery restores (BBR does not reduce its model on loss).
func (b *bbrController) HandleLossDetected() {
	b.s.Ssthresh = max(4, b.s.SndCwnd)
	// RACK senders already sampled SACKed delivery during recovery before
	// non-RACK senders did, and at 5% random loss conservation cost them
	// about 12% in the simulated path, so they keep the model window.
	if !b.recovering && b.s.ep.tcpRecovery&tcpip.TCPRACKLossDetection == 0 {
		b.recovering, b.conserving = true, true
		b.recoveryStart = b.s.ep.stack.Clock().NowMonotonic()
		b.recoveryCwnd = 0
	}
}
func (b *bbrController) HandleRTOExpired() {
	b.s.Ssthresh = max(4, b.s.SndCwnd)
	b.recovering = false
	if !b.settings.Quiet {
		s := b.s
		log.Printf("flow=%v cc=bbr event=rto rto_count=%d next_rto=%s delivered_bytes=%d bytes_in_flight=%d sacked_bytes=%d snd_wnd_bytes=%d",
			s.ep.TransportEndpointInfo.ID, s.ep.stats.SendErrors.Timeouts.Value(), s.RTO, b.delivered,
			s.SndUna.Size(s.SndNxt), s.ep.scoreboard.Sacked(), s.SndWnd)
	}
}
func (b *bbrController) PostRecovery()                                  { b.recovering = false }
func (b *bbrController) Update(int, time.Duration, tcpip.MonotonicTime) {} // ack() samples delivery during recovery.

// HandleWindowRestart implements congestionControl.HandleWindowRestart. The
// sender already clamped cwnd to the profile's restart window; the BBR model
// is unchanged by idleness.
func (b *bbrController) HandleWindowRestart() {}
func (b *bbrController) ack(n int, rtt time.Duration, snap *deliverySnapshot) {
	now := b.s.ep.stack.Clock().NowMonotonic()
	previous := b.mode
	b.acks++
	b.delivered += uint64(n)
	newRound := b.nextRound.LessThan(b.s.SndUna)
	if newRound {
		b.nextRound = b.s.SndNxt
		b.round++
		if b.feedback != nil {
			b.feedback.heights[b.round%len(b.feedback.heights)] = bbrAckHeight{}
		}
	}
	measuredRound := b.updateBandwidth(now, snap)
	b.lastACK = now
	expired := now.Sub(b.minStamp) >= 10*time.Second
	if rtt > 0 && (b.minRTT == 0 || rtt <= b.minRTT || expired) {
		b.minRTT = rtt
		b.minStamp = now
	}
	if b.bw == 0 || b.minRTT == 0 {
		return
	}
	mss := b.s.MaxPayloadSize
	bdp := b.settings.limitRate(b.bw) * b.minRTT.Seconds() / float64(mss)
	var extra float64
	if b.feedback != nil {
		extra = b.feedback.observeACK(now, n, b.delivered, b.bw, b.round, b.tuning.conservative)
	}
	if expired && b.mode != "PROBE_RTT" {
		b.probeFromStartup = b.mode == "STARTUP"
		b.mode = "PROBE_RTT"
		b.probeUntil = tcpip.MonotonicTime{}
	}
	if b.mode == "PROBE_RTT" {
		if b.s.Outstanding <= 4 && b.probeUntil == (tcpip.MonotonicTime{}) {
			b.probeUntil = now.Add(200 * time.Millisecond)
		}
		if b.probeUntil != (tcpip.MonotonicTime{}) && !now.Before(b.probeUntil) && newRound {
			b.minStamp, b.phaseStart = now, now
			if b.probeFromStartup {
				b.mode = "STARTUP"
			} else {
				b.mode = "PROBE_BW"
			}
		}
	}
	if previous == "STARTUP" && b.mode == "STARTUP" && measuredRound {
		if b.bw >= b.full*1.25 {
			b.full = b.bw
			if b.tuning.aggressive {
				clear(b.feedback.heights[:])
			}
			b.flat = 0
		} else {
			b.flat++
		}
		if b.flat >= b.tuning.flatRounds {
			b.mode = "DRAIN"
		}
	}
	if previous == "DRAIN" && b.mode == "DRAIN" && float64(b.s.Outstanding) <= bdp {
		b.mode = "PROBE_BW"
		b.cycle = 0
		b.phaseStart = now
	}
	gain := 1.
	target := b.targetWindow(bdp, extra, mss)
	switch b.mode {
	case "STARTUP":
		gain = b.tuning.startupPacing
		if b.s.SndCwnd < target || b.delivered < uint64(b.settings.InitialCwnd*mss) {
			b.s.SndCwnd += max(1, (n+mss-1)/mss)
		}
	case "DRAIN":
		gain = 1 / b.tuning.startupPacing
		b.s.SndCwnd = target
	case "PROBE_BW":
		advance := now.Sub(b.phaseStart) >= b.minRTT
		if b.tuning.conservative && probeGains[b.cycle] < 1 {
			advance = float64(b.s.Outstanding) <= max(4, bdp)
		}
		if advance {
			b.cycle = (b.cycle + 1) % len(probeGains)
			b.phaseStart = now
		}
		gain = probeGains[b.cycle]
		b.s.SndCwnd = target
	case "PROBE_RTT":
		b.s.SndCwnd = 4
	}
	if b.recovering && b.mode != "PROBE_RTT" {
		b.recoverWindow(n, mss, target, snap)
	}
	rate := max(1., b.bw*gain)
	if b.mode == "STARTUP" {
		if b.tuning.conservative && !b.feedback.correctedOvershoot && rate < b.rate &&
			b.feedback.retransmitted >= uint64(b.settings.InitialCwnd*mss)/2 {
			// TCP supplies retransmitted payload as a loss signal. Correct a startup
			// overshoot once, retaining at least the initial window per minimum RTT.
			rate = max(rate, min(b.rate, float64(b.settings.InitialCwnd*mss)/b.minRTT.Seconds()))
			b.feedback.correctedOvershoot = true
		} else {
			rate = max(rate, b.rate)
		}
	}
	b.rate = b.settings.limitRate(rate)
	if !b.settings.Quiet && (previous != b.mode || b.acks == 1 || now.Sub(b.lastLog) >= time.Second) {
		log.Printf("flow=%v cc=bbr initial_cwnd=%d burst_mss=%d mode=%s min_rtt=%s btlbw_Bps=%.0f pacing_rate_Bps=%.0f "+
			"cwnd=%d bytes_in_flight=%d acks=%d retransmits=%d paced_waits=%d last_send_gap=%s profile=%s "+
			"delivered_bytes=%d rto_count=%d outstanding_packets=%d snd_wnd_bytes=%d",
			b.s.ep.TransportEndpointInfo.ID, b.settings.InitialCwnd, b.settings.PacingBurst, b.mode, b.minRTT, b.bw, b.rate,
			b.s.SndCwnd, b.s.SndUna.Size(b.s.SndNxt), b.acks, b.retransmits, b.waits, b.gap, b.settings.Profile,
			b.delivered, b.s.ep.stats.SendErrors.Timeouts.Value(), b.s.Outstanding, b.s.SndWnd)
		b.lastLog = now
	}
}

// updateBandwidth reports the first usable, backlogged sample in a delivery
// round. Only those rounds age the bandwidth filter and test the startup plateau.
func (b *bbrController) updateBandwidth(now tcpip.MonotonicTime, snap *deliverySnapshot) bool {
	if snap == nil {
		return false
	}
	b.firstSent = snap.sent
	interval := max(now.Sub(snap.lastACK), snap.sendElapsed)
	if interval <= 0 {
		return false
	}
	sample := float64(b.delivered-snap.bytes) / interval.Seconds()
	if b.tuning.conservative {
		sample = b.feedback.limitAckSample(sample, now, b.delivered, snap)
	}
	if snap.appLimited && sample < b.bw {
		return false
	}
	measuredRound := !snap.appLimited && b.lastBandwidthRound != b.round
	if measuredRound {
		b.lastBandwidthRound = b.round
		b.peakSlot = (b.peakSlot + 1) % len(b.peak)
		expired := b.peak[b.peakSlot]
		b.peak[b.peakSlot] = 0
		if expired == b.bw {
			b.bw = slices.Max(b.peak[:])
		}
	}
	b.peak[b.peakSlot] = max(b.peak[b.peakSlot], sample)
	b.bw = max(b.bw, sample)
	return measuredRound
}

// recoverWindow replaces the model window while fast recovery lasts. Without
// it, SACK-driven delivery samples keep the window at the model's full target
// (up to twice the BDP) throughout recovery, so a sender that already
// overflowed the bottleneck queue keeps it full and retransmits far more.
//
// Conservation lasts one round: until a packet sent after recovery began is
// delivered, cumulatively or selectively. SndUna would stay behind the holes
// for at least another round trip.
func (b *bbrController) recoverWindow(n, mss, target int, snap *deliverySnapshot) {
	s := b.s
	acked := (n + mss - 1) / mss
	if b.conserving && snap != nil && snap.valid && b.recoveryStart.Before(snap.sent) {
		b.conserving = false
	}
	inflight := s.Outstanding + acked
	switch {
	case b.recoveryCwnd == 0:
		b.recoveryCwnd = inflight
	case b.conserving:
		b.recoveryCwnd = max(b.recoveryCwnd, inflight)
	case b.mode == "STARTUP":
		b.recoveryCwnd += acked
	default:
		b.recoveryCwnd = min(b.recoveryCwnd+acked, max(target, b.recoveryCwnd))
	}
	s.SndCwnd = max(4, min(b.recoveryCwnd, max(s.SndCwnd, 4)))
}

func (b *bbrController) targetWindow(bdp, extra float64, mss int) int {
	windowGain := b.tuning.probeCwnd
	if b.mode == "STARTUP" || b.mode == "DRAIN" {
		windowGain = b.tuning.startupCwnd
	}
	var allowance float64
	if b.feedback != nil {
		switch b.mode {
		case "STARTUP":
			if b.tuning.aggressive {
				allowance = extra
			}
		case "DRAIN", "PROBE_BW":
			allowance = b.feedback.maxHeight(b.bw, b.tuning.conservative)
		}
	}
	// Limit extra ACK credit to one BDP, including when a pacing cap is set.
	return max(4, int(math.Ceil(windowGain*bdp+min(bdp, allowance/float64(mss)))))
}
