package tcp

import (
	"log"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// Copies are only worth their traffic on a path that loses packets. A short
// response is too few packets to tell, so all connections of a device share
// one estimate, and a wide band between on and off keeps it from flapping.
const (
	tailEnableLoss  = 0.02
	tailDisableLoss = 0.01
	// A second copy helps only where the first is lost too: at a loss of p,
	// one packet in 1/p². At 10% that pays like a first copy does at 1%.
	tailHeavyLoss = 0.10
	tailLightLoss = 0.07
	// Turning on takes this many packets, and this many of them lost.
	tailEnablePackets = 100
	tailEnableLost    = 5
	// Turning off for want of recent packets.
	tailKeepPackets = 50
	// Old packets fade: half are forgotten every tailHalfLife, and also
	// whenever the sample grows past tailMaxPackets.
	tailHalfLife   = time.Minute
	tailMaxPackets = 4096
	// A device without connections is forgotten after tailForget.
	tailForget = 10 * time.Minute
	tailReport = time.Minute
)

// tailDevice is what the connections of one device know about its path.
type tailDevice struct {
	key     string
	on      atomic.Bool         // lossy enough for copies
	copying atomic.Bool         // on, and copies may be sent now (tail_trial.go)
	heavy   atomic.Bool         // on, and worth more than one copy
	members int                 // guarded by tailDevices.mu
	idle    tcpip.MonotonicTime // when members became 0, guarded by tailDevices.mu

	mu            sync.Mutex
	packets, lost float64 // recent packets, and those whose original was lost
	faded         tcpip.MonotonicTime
	reported      tcpip.MonotonicTime
	unreported    bool
	total         TailCopyMetrics
	trial         tailTrial
	tokens        float64 // bytes of copies MaxRate allows now
	refilled      tcpip.MonotonicTime
}

// TailCopyMetrics compares what copies cost with what they are worth. Counts
// are packets, and cover the device's connections unless marked otherwise.
type TailCopyMetrics struct {
	Device       string
	State        string  // off, on, paused, congested or observe
	Active       bool    // whether copies are sent now
	Loss         float64 // recent loss estimate of the device, 0..1
	Sample       int     // recent packets behind Loss
	Packets      uint64  // sent, each counted once
	Lost         uint64  // of these, lost the first time
	Copies       uint64
	Skipped      uint64 // copies not sent, for ObserveOnly or MaxRate
	Congested    uint64 // times copies were found to cause loss
	Repaired     uint64 // originals whose loss a copy made good
	Switches     uint64 // times copies were turned on or off
	ConnCopies   uint64 // Copies of this connection alone
	ConnRepaired uint64
}

// take asks to send n bytes out of rate, of which a quarter of a second may
// be saved up.
func (d *tailDevice) take(now tcpip.MonotonicTime, n int, rate int64) bool {
	if rate == 0 {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	full := max(float64(rate)/4, 64<<10)
	if d.refilled == (tcpip.MonotonicTime{}) {
		d.tokens = full
	}
	d.tokens = min(full, d.tokens+now.Sub(d.refilled).Seconds()*float64(rate))
	d.refilled = now
	if d.tokens < float64(n) {
		return false
	}
	d.tokens -= float64(n)
	return true
}

func (d *tailDevice) fadeLocked(now tcpip.MonotonicTime) {
	if now.Sub(d.faded) >= 32*tailHalfLife {
		d.packets, d.lost, d.faded = 0, 0, now
	}
	for ; now.Sub(d.faded) >= tailHalfLife; d.faded = d.faded.Add(tailHalfLife) {
		d.packets, d.lost = d.packets/2, d.lost/2
	}
	if d.packets > tailMaxPackets {
		d.packets, d.lost = d.packets/2, d.lost/2
	}
	on := d.on.Load()
	was := on
	if on {
		on = d.packets >= tailKeepPackets && d.lost >= d.packets*tailDisableLoss
	} else {
		on = d.packets >= tailEnablePackets && d.lost >= tailEnableLost && d.lost > d.packets*tailEnableLoss
	}
	heavy := tailHeavyLoss
	if d.heavy.Load() {
		heavy = tailLightLoss
	}
	d.heavy.Store(on && d.lost >= d.packets*heavy)
	if on != was {
		d.on.Store(on)
		d.total.Switches++
	}
	d.trialLocked(now)
}

// active says whether copies may be sent, less what has faded since the last
// ACK.
func (d *tailDevice) active(now tcpip.MonotonicTime) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fadeLocked(now)
	return d.copying.Load()
}

// record adds to the sample. lost is negative when a loss turns
// out not to have been one.
func (d *tailDevice) record(now tcpip.MonotonicTime, packets, lost, repaired int, rtt time.Duration) {
	d.mu.Lock()
	d.trial.add(now, packets, lost, rtt)
	d.packets += float64(packets)
	d.lost = max(0, d.lost+float64(lost))
	d.total.Packets += uint64(packets)
	d.total.Lost += uint64(lost) // wraps back for negative counts
	d.total.Repaired += uint64(repaired)
	d.unreported = true
	d.fadeLocked(now)
	due := now.Sub(d.reported) >= tailReport
	m := d.metricsLocked()
	if due {
		d.reported, d.unreported = now, false
	}
	d.mu.Unlock()
	if due {
		m.log()
	}
}

func (d *tailDevice) metricsLocked() TailCopyMetrics {
	m := d.total
	m.Device, m.Sample = d.key, int(d.packets)
	m.Active, m.State = d.copying.Load() && !d.trial.observe, d.stateLocked()
	if d.packets > 0 {
		m.Loss = d.lost / d.packets
	}
	return m
}

func (m TailCopyMetrics) log() {
	log.Printf("tail_copies device=%q state=%s est_loss=%.2f%% sample=%d packets=%d lost=%d copies=%d skipped=%d repaired=%d switches=%d congested=%d",
		m.Device, m.State, 100*m.Loss, m.Sample, m.Packets, m.Lost, m.Copies, m.Skipped, m.Repaired, m.Switches, m.Congested)
}

// tailDevices outlive their connections, which are often shorter than it
// takes to learn anything.
type tailDevices struct {
	mu    sync.Mutex
	m     map[string]*tailDevice
	swept tcpip.MonotonicTime
}

func (l *tailDevices) join(key string, now tcpip.MonotonicTime) *tailDevice {
	var gone []*tailDevice
	l.mu.Lock()
	if now.Sub(l.swept) >= tailReport {
		l.swept = now
		for k, d := range l.m {
			if d.members == 0 && now.Sub(d.idle) >= tailForget {
				delete(l.m, k)
				gone = append(gone, d)
			}
		}
	}
	d := l.m[key]
	if d == nil {
		if l.m == nil {
			l.m = make(map[string]*tailDevice)
		}
		d = &tailDevice{key: key, faded: now, reported: now}
		l.m[key] = d
	}
	d.members++
	l.mu.Unlock()
	for _, d := range gone {
		d.mu.Lock()
		m, unreported := d.metricsLocked(), d.unreported
		d.mu.Unlock()
		if unreported {
			m.log()
		}
	}
	return d
}

func (l *tailDevices) leave(d *tailDevice, now tcpip.MonotonicTime) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if d.members--; d.members == 0 {
		d.idle = now
	}
}

// tailRecord follows one copied packet until its original is accounted for.
type tailRecord struct {
	start, end seqnum.Value
	at         tcpip.MonotonicTime // when the copy left
	ts         uint32              // no later than the copy's TSVal
	resolved   bool                // delivered, by either one
	lost       bool                // the original was lost
	passed     bool                // below SND.UNA
	resent     bool                // retransmitted besides, and counted as such
	copies     int                 // sent
	duplicates int                 // reported by DSACKs
}

// tailRecords bounds the history kept for late DSACKs.
const tailRecords = 64

func (r *tailRecord) in(b header.SACKBlock) bool {
	return b.Start.LessThanEq(r.start) && r.end.LessThanEq(b.End)
}

func (r *tailRecord) overlaps(b header.SACKBlock) bool {
	return r.start.LessThan(b.End) && b.Start.LessThan(r.end)
}

// tailSample is what this connection has yet to tell its device.
type tailSample struct {
	packets  int // delivered or lost, each counted once
	resent   int // sent again, given up for lost
	lost     int // lost, but made good by a copy before that
	repaired int
	charged  int // resent packets reported as lost so far
	needless int // duplicates that call a resent packet into question
}

// tailSent counts packets, up to end, on their way for the first time. They
// join the sample when their fate shows, as their losses do. Counted on
// sending, a fast flow would fill the sample with a flight whose losses are
// yet to come, and let those of the last flight weigh too much.
type tailSent struct {
	end     seqnum.Value
	packets int
}

// tailKnownTo adds what was sent below end to the sample.
//
// +checklocks:s.ep.mu
func (s *sender) tailKnownTo(end seqnum.Value) {
	t := &s.tail
	n := 0
	for ; n < len(t.unknown) && t.unknown[n].end.LessThanEq(end); n++ {
		t.sample.packets += t.unknown[n].packets
	}
	if t.unknown = t.unknown[n:]; len(t.unknown) == 0 {
		t.unknown = nil
	}
}

// tailObserveACK works out which copied originals were lost. A copy that
// makes a loss good also hides it: nothing is ever retransmitted. Without
// this, copies would lower the estimate that keeps them going.
//
// +checklocks:s.ep.mu
// +checklocksexclude:s.rtt.rttMutex
func (s *sender) tailObserveACK(seg *segment) {
	t := &s.tail
	if !s.tailEligible() {
		return
	}
	blocks := seg.parsedOptions.SACKBlocks
	if checkDSACK(seg) {
		s.tailObserveDSACK(blocks[0])
		blocks = blocks[1:]
	}
	if len(t.records) == 0 {
		return
	}
	// An ACK sooner than a round trip after the copy speaks for the original.
	// If this one is only slow, the DSACK for the copy will correct us.
	rtt := s.rc.minRTT
	if rtt == 0 {
		s.rtt.Lock()
		rtt = s.rtt.TCPRTTState.SRTT
		s.rtt.Unlock()
	}
	advances := (seg.ackNumber - 1).InRange(s.SndUna, s.SndNxt)
	for i := range t.records {
		r := &t.records[i]
		if r.passed {
			continue
		}
		byCopy := seg.rcvdTime.Sub(r.at) >= rtt
		if !r.resolved {
			for _, b := range blocks {
				if r.in(b) {
					r.resolved, r.lost = true, byCopy
					break
				}
			}
		}
		if !advances || !r.end.LessThanEq(seg.ackNumber) {
			continue
		}
		r.passed = true
		if !r.resolved {
			// The echo names the packet that moved the left edge, which is
			// more reliable than timing. It says nothing about SACKed data.
			if s.ep.SendTSOk && seg.parsedOptions.TS && seg.parsedOptions.TSEcr != 0 {
				byCopy = !seqnum.Value(seg.parsedOptions.TSEcr).LessThan(seqnum.Value(r.ts))
			}
			r.resolved, r.lost = true, byCopy
		}
		if r.lost && !r.resent {
			t.sample.lost++
			t.sample.repaired++
		}
	}
}

// tailObserveDSACK takes back losses that a duplicate disproves. As many
// duplicates of a packet as it has copies are the copies themselves, and show
// that the original arrived. Fewer leave open which one was lost.
//
// +checklocks:s.ep.mu
func (s *sender) tailObserveDSACK(b header.SACKBlock) {
	t := &s.tail
	known := false
	for i := range t.records {
		r := &t.records[i]
		if !r.overlaps(b) {
			continue
		}
		known = true
		if !r.in(b) {
			continue
		}
		r.duplicates++
		if r.duplicates > r.copies {
			p := header.SACKBlock{Start: r.start, End: r.end}
			t.sample.needless += s.tailMissing(p)
			s.tailArrived(p)
			continue
		}
		if r.resolved && r.duplicates < r.copies {
			continue
		}
		if r.lost && r.passed && !r.resent {
			t.sample.lost--
			t.sample.repaired--
		}
		r.resolved, r.lost = true, false
	}
	if !known && !s.ownCopy(b) {
		t.sample.needless += s.tailMissing(b)
		s.tailArrived(b)
	}
}

// tailObserveSend counts seg, which is about to be sent, the first time and
// the first time again. Later repairs say little: a timeout sends a whole
// window again, most of which had arrived.
//
// +checklocks:s.ep.mu
func (s *sender) tailObserveSend(seg *segment) {
	t := &s.tail
	if seg.xmitCount > 1 || seg.payloadSize() == 0 || !s.tailEligible() {
		return
	}
	if seg.xmitCount == 0 {
		t.unknown = append(t.unknown, tailSent{seg.sequenceNumber.Add(seqnum.Size(seg.payloadSize())), s.pCount(seg, s.MaxPayloadSize)})
		return
	}
	b := seg.sackBlock()
	s.tailKnownTo(b.End)
	t.sample.resent += s.tailMissing(b)
	for i := range t.records {
		if t.records[i].overlaps(b) {
			t.records[i].resent = true
		}
	}
}

// tailMissing counts the packets of b not known to have arrived.
//
// +checklocks:s.ep.mu
func (s *sender) tailMissing(b header.SACKBlock) int {
	missing := int(b.Start.Size(b.End))
	if board := s.tail.arrived; board != nil {
		for _, r := range board.ranges[board.search(b.Start):] {
			if !r.Start.LessThan(b.End) {
				break
			}
			from, to := r.Start, r.End
			if from.LessThan(b.Start) {
				from = b.Start
			}
			if b.End.LessThan(to) {
				to = b.End
			}
			missing -= int(from.Size(to))
		}
	}
	return (missing + s.MaxPayloadSize - 1) / s.MaxPayloadSize
}

// tailArrived remembers that the original of b arrived, so that neither a
// retransmission nor a DSACK for one is taken as news about it.
//
// +checklocks:s.ep.mu
func (s *sender) tailArrived(blocks ...header.SACKBlock) {
	t := &s.tail
	if t.arrived == nil {
		t.arrived = NewSACKScoreboard(s.ep.scoreboard.SMSS(), s.SndUna)
	}
	t.arrived.Delete(s.SndUna - copyDSACKHistory)
	for _, b := range blocks {
		t.arrived.Insert(b)
	}
}

// tailKeepSACK saves what the receiver holds from being taken for lost when
// it is sent again after a timeout.
//
// +checklocks:s.ep.mu
func (s *sender) tailKeepSACK() {
	if s.tailEligible() && !s.ep.scoreboard.Empty() {
		s.tailArrived(s.ep.scoreboard.ranges...)
	}
}

// tailReportSample passes on what the ACK just handled has shown.
//
// +checklocks:s.ep.mu
// +checklocksexclude:s.rtt.rttMutex
func (s *sender) tailReportSample() {
	t := &s.tail
	if !s.tailEligible() {
		t.sample, t.unknown = tailSample{}, nil
		return
	}
	s.tailKnownTo(s.SndUna)
	if last, ok := s.ep.scoreboard.Last(); ok {
		s.tailKnownTo(last.End)
	}
	n := &t.sample
	needless := min(n.needless, n.charged+n.resent)
	lost := n.resent + n.lost - needless
	if n.packets != 0 || lost != 0 {
		s.rtt.Lock()
		rtt := s.rtt.TCPRTTState.SRTT
		s.rtt.Unlock()
		t.device.record(s.ep.stack.Clock().NowMonotonic(), n.packets, lost, n.repaired, rtt)
	}
	t.repaired += uint64(n.repaired)
	left := n.needless - needless
	if s.SndUna == s.SndNxt {
		left = 0 // whatever these were, they were not retransmissions
	}
	*n = tailSample{charged: n.charged + n.resent - needless, needless: left}
}

// BindTailCopyDevice names the device at the other end, so that all of its
// addresses share one loss estimate. Until then its address stands for it.
func (e *Endpoint) BindTailCopyDevice(key string) {
	e.LockUser()
	defer e.UnlockUser()
	if e.snd == nil || !e.snd.tail.joined || key == "" || e.snd.tail.device.key == key {
		return
	}
	e.snd.tailLeave()
	e.snd.tailJoin(key)
}

func (s *sender) tailJoin(key string) {
	s.tail.device = s.ep.protocol.tailDevices.join(key, s.ep.stack.Clock().NowMonotonic())
	s.tail.joined = true
	s.tail.device.mu.Lock()
	s.tail.device.trial.observe = s.tail.cfg.ObserveOnly
	s.tail.device.mu.Unlock()
}

// tailLeave keeps the device for metrics read after the connection ended.
func (s *sender) tailLeave() {
	if s.tail.joined {
		s.ep.protocol.tailDevices.leave(s.tail.device, s.ep.stack.Clock().NowMonotonic())
		s.tail.joined = false
	}
}

// TailCopyMetrics reports this connection's copies and its device's loss. It
// returns false if copies were not configured when the connection opened.
func (e *Endpoint) TailCopyMetrics() (TailCopyMetrics, bool) {
	e.LockUser()
	defer e.UnlockUser()
	if e.snd == nil || e.snd.tail.device == nil {
		return TailCopyMetrics{}, false
	}
	t := &e.snd.tail
	t.device.mu.Lock()
	t.device.fadeLocked(e.stack.Clock().NowMonotonic())
	m := t.device.metricsLocked()
	t.device.mu.Unlock()
	m.ConnCopies, m.ConnRepaired = t.sent, t.repaired
	return m, true
}
