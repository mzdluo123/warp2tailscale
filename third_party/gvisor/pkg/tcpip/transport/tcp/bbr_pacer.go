package tcp

import (
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// sendBudget returns the remaining bytes in this pacing quantum. A GSO
// aggregate consumes the same budget as individually serialized MSS packets.
func (b *bbrController) sendBudget() int {
	delay := b.nextSend.Sub(b.s.ep.stack.Clock().NowMonotonic())
	// Allow a bounded quantum, then repay the entire serialization time.
	// Idle connections cannot accumulate credits beyond one quantum.
	allowance := time.Duration(float64(time.Second) * float64((b.settings.PacingBurst-1)*b.s.MaxPayloadSize) / b.rate)
	if window := b.settings.BurstWindow; window > 0 {
		allowance = min(allowance, window)
	}
	if delay <= allowance {
		mss := b.s.MaxPayloadSize
		extra := int((allowance - max(0, delay)).Seconds() * b.rate / float64(mss))
		return min(b.settings.PacingBurst, 1+extra) * mss
	}
	if !b.s.pacingTimer.enabled() {
		b.s.pacingTimer.enable(delay)
		b.waits++
	}
	return 0
}
func (s *sender) pacingExpired() tcpip.Error {
	if !s.pacingTimer.isUninitialized() && s.pacingTimer.checkExpiration() && s.ep.EndpointState().connected() {
		if _, ok := s.cc.(*brutalController); ok && s.FastRecovery.Active && s.ep.SACKPermitted {
			if s.ep.tcpRecovery&tcpip.TCPRACKLossDetection != 0 {
				s.rc.DoRecovery(nil, false)
				s.sendData()
				return nil
			}
			rec := s.lr.(*sackRecovery)
			sent := rec.handleSACKRecovery(s.MaxPayloadSize, s.SndUna.Add(s.SndWnd))
			s.postXmit(sent, true)
		} else {
			s.sendData()
		}
	}
	return nil
}
func (b *bbrController) onSend(seg *segment) {
	now := seg.xmitTime
	if b.s.Outstanding == 0 {
		if b.feedback != nil {
			b.feedback.resetEpoch()
		}
		b.firstSent = now
		b.lastACK = now
	}
	if seg.xmitCount == 0 {
		s := b.s
		if b.appLimited && !s.SndUna.LessThan(b.appLimitedEnd) {
			b.appLimited = false
		}
		// Mark the tail of a short application write only if both windows
		// could carry more data. Keep the mark on samples sent through the
		// resulting gap until the last byte of this write is acknowledged.
		end := seg.sequenceNumber.Add(seqnum.Size(seg.payloadSize()))
		next := seg.Next()
		if (next == nil || next.payloadSize() == 0) && seg.payloadSize() > 0 && !s.inRecovery() &&
			s.Outstanding+s.pCount(seg, s.MaxPayloadSize) < s.SndCwnd &&
			end.Add(seqnum.Size(s.MaxPayloadSize)).LessThanEq(s.SndUna.Add(s.SndWnd)) {
			b.appLimited, b.appLimitedEnd = true, end
			// Earlier segments of this write can be ACKed separately. Mark the
			// unsampled burst back to the most recent delivery or existing mark.
			for prev := seg.Prev(); prev != nil && prev.xmitCount == 1 && prev.delivery.valid &&
				!prev.delivery.appLimited && prev.delivery.bytes == b.delivered; prev = prev.Prev() {
				prev.delivery.appLimited = true
			}
		}
		seg.delivery = deliverySnapshot{appLimited: b.appLimited, bytes: b.delivered, lastACK: b.lastACK, sendElapsed: now.Sub(b.firstSent), sent: now, valid: true}
	} else {
		b.retransmits++
		if b.tuning.conservative && b.mode == "STARTUP" {
			b.feedback.retransmitted += uint64(seg.payloadSize())
		}
	}
	// ACK sampling compares the ACK clock and send clock to resist ACK compression.

	if b.sentData {
		b.gap = now.Sub(b.lastSent)
	}
	b.sentData = true
	b.lastSent = now
	base := now
	if b.settings.PacingBurst > 1 && b.nextSend.After(base) {
		base = b.nextSend
	}
	b.nextSend = base.Add(time.Duration(float64(time.Second) * float64(max(1, seg.payloadSize())) / b.rate))
}
