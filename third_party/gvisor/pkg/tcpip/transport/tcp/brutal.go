// User-space implementation of TCP Brutal v2.0.1 pacing and window behavior.
// Reference: HyNetworks/tcp-brutal, d2397ff8 (brutal.h and brutal_cc.c).
package tcp

import (
	"fmt"
	"log"
	"math"
	"math/bits"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// ConfigureBrutal sets the payload delivery target in bytes/s and cwnd gain
// in tenths. Groups belong to this stack and live until the last socket leaves.
func ConfigureBrutal(st *stack.Stack, rate int64, gain int) error {
	if err := validateBrutal(rate, gain); err != nil {
		return err
	}
	p := protocolFromStack(st)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.brutalRate, p.brutalGain = rate, gain
	return nil
}

func validateBrutal(rate int64, gain int) error {
	if rate < 62500 || rate > 125000000000 || gain < 5 || gain > 80 {
		return fmt.Errorf("invalid Brutal rate %d bytes/s or gain %d/10", rate, gain)
	}
	return nil
}

type brutalGroup struct {
	mu      sync.Mutex
	next    tcpip.MonotonicTime
	bytes   uint64
	members int // protected by protocol.mu
}

type brutalSlot struct {
	second        int64
	acked, losses int64
}

type brutalCopyPolicy uint8

const (
	brutalCopyNone brutalCopyPolicy = iota
	brutalCopyRetransmissions
	brutalCopyAll
)

type brutalController struct {
	copyPolicy    brutalCopyPolicy
	copiedRanges  *SACKScoreboard
	dataCopies    uint64
	s             *sender
	key           string
	group         *brutalGroup
	target, rate  int64
	gain          int
	quiet         bool
	lastLog       tcpip.MonotonicTime
	ackPercent    int64
	sackCredit    int
	rackLossMarks uint64
	dsackReports  uint64
	slots         [4]brutalSlot
	start         tcpip.MonotonicTime
	reserved      time.Duration
}

func newBrutal(s *sender) *brutalController {
	b := &brutalController{s: s, lastLog: s.ep.stack.Clock().NowMonotonic()}
	b.join(s.ep.brutalPeer)
	b.refresh()
	return b
}

func (b *brutalController) join(key string) {
	p := b.s.ep.protocol
	p.mu.Lock()
	defer p.mu.Unlock()
	b.key = key
	b.quiet = p.bbrSettings.Quiet
	b.target, b.gain = p.brutalRate, p.brutalGain
	if b.target == 0 {
		b.target, b.gain = 125000, 20
	}
	if p.brutalGroups == nil {
		p.brutalGroups = make(map[string]*brutalGroup)
	}
	g := p.brutalGroups[key]
	if g == nil {
		g = new(brutalGroup)
		p.brutalGroups[key] = g
	}
	b.group = g
	g.members++
}

func (b *brutalController) leave() {
	if b.group == nil {
		return
	}
	b.settle(0)
	p := b.s.ep.protocol
	p.mu.Lock()
	b.group.members--
	if b.group.members == 0 {
		delete(p.brutalGroups, b.key)
	}
	p.mu.Unlock()
	b.group = nil
}

// BindBrutalPeer assigns the established sender to its overlay peer before any
// application writes. The empty key is shared by all unresolved peers.
func (e *Endpoint) BindBrutalPeer(key string) {
	e.LockUser()
	defer e.UnlockUser()
	e.brutalPeer = key
	if e.snd != nil {
		if b, ok := e.snd.cc.(*brutalController); ok && b.group != nil && b.key != key {
			b.leave()
			b.join(key)
		}
	}
}

// SetBrutal changes this connected sender's pacing group and target.
func (e *Endpoint) SetBrutal(key string, rate int64, gain int) error {
	return e.setBrutal(key, rate, gain, brutalCopyNone)
}

// SetBrutalWithDataCopies selects whether each outgoing TCP payload sends
// an additional copy charged to the same pacing group.
func (e *Endpoint) SetBrutalWithDataCopies(key string, rate int64, gain int, enabled bool) error {
	if enabled {
		return e.setBrutal(key, rate, gain, brutalCopyAll)
	}
	return e.SetBrutal(key, rate, gain)
}

// SetBrutalRepairCopies sends one extra copy only when retransmitting payload.
func (e *Endpoint) SetBrutalRepairCopies(key string, rate int64, gain int) error {
	return e.setBrutal(key, rate, gain, brutalCopyRetransmissions)
}

func (e *Endpoint) setBrutal(key string, rate int64, gain int, policy brutalCopyPolicy) error {
	if err := validateBrutal(rate, gain); err != nil {
		return err
	}
	e.LockUser()
	defer e.UnlockUser()
	if !e.EndpointState().connected() || e.snd == nil || e.closed {
		return fmt.Errorf("Brutal requires a connected sender")
	}
	if old, ok := e.snd.cc.(*brutalController); ok {
		old.leave()
	}
	b := &brutalController{s: e.snd, lastLog: e.stack.Clock().NowMonotonic()}
	b.join(key)
	b.target, b.gain, b.copyPolicy = rate, gain, policy
	e.snd.cc, e.cc, e.brutalPeer = b, "brutal", key
	b.refresh()
	if e.snd.pacingTimer.enabled() {
		e.snd.pacingTimer.enable(0)
	}
	return nil
}

func (b *brutalController) refresh() {
	now := b.s.ep.stack.Clock().NowMonotonic()
	b.ackPercent = b.ackRatio(now.Milliseconds() / 1000)
	b.rate = b.target * 100 / b.ackPercent
	b.s.SndCwnd = brutalWindow(b.rate, b.s.RTTState.SRTT, b.gain, max(1, b.s.MaxPayloadSize))
	b.s.Ssthresh = b.s.SndCwnd
	if !b.quiet && now.Sub(b.lastLog) >= time.Second {
		b.lastLog = now
		m := b.metrics()
		log.Printf("cc=brutal peer=%q group_members=%d group_sent_bytes=%d target_bytes_per_second=%d pacing_bytes_per_second=%d ack_percent=%d cwnd=%d retransmits=%d client_port=%d rack_loss_marks=%d dsack_reports=%d rto=%d", m.Peer, m.Members, m.SentBytes, m.Target, m.Rate, m.AckPercent, m.Cwnd, b.s.ep.stats.SendErrors.Retransmits.Value(),
			b.s.ep.TransportEndpointInfo.ID.RemotePort, b.rackLossMarks, b.dsackReports, b.s.ep.stats.SendErrors.Timeouts.Value())
	}
}

// Match the reference's two integer divisions, including short RTTs where
// rounding the BDP only after applying cwnd_gain changes a packet boundary.
func brutalWindow(rate int64, srtt time.Duration, gain, mss int) int {
	usec := uint64(max(1000, srtt.Microseconds()))
	hi, lo := bits.Mul64(uint64(rate), usec)
	if hi >= 1000000 {
		return math.MaxInt32
	}
	bdp, _ := bits.Div64(hi, lo, 1000000)
	divisor := 10 * uint64(mss)
	if bdp >= math.MaxInt32*divisor/uint64(gain)+1 {
		return math.MaxInt32
	}
	return max(4, int(bdp*uint64(gain)/divisor))
}

func (b *brutalController) ackRatio(second int64) int64 {
	var acked, lost int64
	for _, slot := range b.slots {
		if second-slot.second <= int64(len(b.slots)) && slot.second <= second {
			acked += slot.acked
			lost += slot.losses
		}
	}
	if acked+lost < 50 {
		return 100
	}
	return max(80, acked*100/(acked+lost))
}

// A GSO segment can be partially covered by several overlapping SACKs.
// The scoreboard provides unique covered bytes independently of RACK mode.
func (b *brutalController) sackChange(before, after seqnum.Size) {
	if after <= before {
		return
	}
	packets := b.packetUnits(after) - b.packetUnits(before)
	b.sackCredit += packets
	b.record(packets, 0)
}

func (b *brutalController) packetUnits(bytes seqnum.Size) int {
	return int((uint64(bytes) + uint64(b.s.MaxPayloadSize) - 1) / uint64(b.s.MaxPayloadSize))
}

func (b *brutalController) takeSACKCredit(retired seqnum.Size, acked int) int {
	n := min(b.sackCredit, b.packetUnits(retired), acked)
	b.sackCredit -= n
	return n
}

func (b *brutalController) record(acked, lost int) {
	sec := b.s.ep.stack.Clock().NowMonotonic().Milliseconds() / 1000
	slot := &b.slots[sec%int64(len(b.slots))]
	if slot.second != sec {
		*slot = brutalSlot{second: sec}
	}
	slot.acked += int64(acked)
	slot.losses += int64(lost)
}

func (b *brutalController) Update(int, time.Duration) {}
func (b *brutalController) HandleLossDetected()       { b.refresh() }
func (b *brutalController) HandleRTOExpired()         { b.refresh() }
func (b *brutalController) PostRecovery()             { b.refresh() }

func (b *brutalController) duration(n int) time.Duration {
	return time.Duration(int64(n) * int64(time.Second) / b.rate)
}

// Reserve one transmission on the shared monotonic clock. The bounded lag
// permits timer batching while limiting bursts after an idle period.
func (b *brutalController) ready(now tcpip.MonotonicTime, n int) bool {
	if b.reserved != 0 && now.Sub(b.start) >= 20*time.Millisecond {
		b.settle(0)
	}
	if b.reserved == 0 {
		g := b.group
		g.mu.Lock()
		b.start = g.next
		if floor := now.Add(-2 * time.Millisecond); b.start.Before(floor) {
			b.start = floor
		}
		b.reserved = max(time.Nanosecond, b.duration(n))
		g.next = b.start.Add(b.reserved)
		g.mu.Unlock()
	}
	if delay := b.start.Sub(now); delay > 0 {
		if !b.s.pacingTimer.enabled() {
			b.s.pacingTimer.enable(delay)
		}
		return false
	}
	return true
}

// Charge actual bytes, including exceptional immediate TCP repair probes.
func (b *brutalController) settle(sent int) {
	if b.reserved == 0 && sent == 0 {
		return
	}
	g := b.group
	g.mu.Lock()
	g.next = g.next.Add(b.duration(sent) - b.reserved)
	g.bytes += uint64(sent)
	g.mu.Unlock()
	b.reserved = 0
}

// A DSACK may refer to data an entire advertised window behind UNA. Keep
// one maximum scaled TCP window of history. This and the live send window
// together span less than half the sequence space, including across wrap.
// The board stores at most maxSACKBlocks intervals regardless of byte span.
const copyDSACKHistory = 1 << (16 + header.MaxWndScale)

// Record only payload for which the link accepted both transmissions.
func (b *brutalController) recordDataCopy(seg *segment) {
	s := b.s
	b.dataCopies += uint64(s.pCount(seg, s.MaxPayloadSize))
	if !s.ep.SACKPermitted {
		return
	}
	if b.copiedRanges == nil {
		b.copiedRanges = NewSACKScoreboard(s.ep.scoreboard.SMSS(), s.SndUna)
	}
	b.copiedRanges.Delete(s.SndUna - copyDSACKHistory)
	b.copiedRanges.Insert(seg.sackBlock())
}

// BrutalMetrics reports one sending flow and its peer's aggregate state.
type BrutalMetrics struct {
	DataCopies               uint64 // Additional wire segments sent by this connection.
	Peer                     string
	Members, Cwnd            int
	SentBytes                uint64
	Target, Rate, AckPercent int64
}

func (b *brutalController) metrics() BrutalMetrics {
	p := b.s.ep.protocol
	p.mu.RLock()
	members := b.group.members
	p.mu.RUnlock()
	b.group.mu.Lock()
	sent := b.group.bytes
	b.group.mu.Unlock()
	return BrutalMetrics{DataCopies: b.dataCopies, Peer: b.key, Members: members, Cwnd: b.s.SndCwnd, SentBytes: sent, Target: b.target, Rate: b.rate, AckPercent: b.ackPercent}
}

// BrutalMetrics reports the active sender state, if configured.
func (e *Endpoint) BrutalMetrics() (BrutalMetrics, bool) {
	e.LockUser()
	defer e.UnlockUser()
	if e.snd != nil {
		if b, ok := e.snd.cc.(*brutalController); ok && b.group != nil {
			return b.metrics(), true
		}
	}
	return BrutalMetrics{}, false
}
