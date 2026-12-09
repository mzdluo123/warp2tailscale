package tcp

import (
	"fmt"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
)

// Gains and startup plateau lengths follow Hysteria 2 v2.14.0. The
// measurement and recovery inputs here come from the TCP sender.
type bbrTuning struct {
	startupPacing, startupCwnd, probeCwnd float64
	flatRounds                            int
	conservative, aggressive              bool
}

var bbrProfiles = map[string]bbrTuning{
	"standard":     {startupPacing: 2.885, startupCwnd: 2, probeCwnd: 2, flatRounds: 3},
	"conservative": {startupPacing: 2.25, startupCwnd: 1.75, probeCwnd: 1.75, flatRounds: 2, conservative: true},
	"aggressive":   {startupPacing: 3, startupCwnd: 2.25, probeCwnd: 2.5, flatRounds: 4, aggressive: true},
}

// ParseBBRProfile resolves a profile name, including the default used by tsnet.
func ParseBBRProfile(name string) (string, error) {
	if name == "" {
		return "standard", nil
	}
	profile := strings.ToLower(name)
	if _, ok := bbrProfiles[profile]; !ok {
		return "", fmt.Errorf("unknown BBR profile %q (expected conservative, standard or aggressive)", name)
	}
	return profile, nil
}

type bbrAckPoint struct {
	at        tcpip.MonotonicTime
	delivered uint64
}

type bbrAckHeight struct {
	bytes, extra float64
	elapsed      time.Duration
}

func (h bbrAckHeight) value(bw float64, conservative bool) float64 {
	if conservative {
		// Discount a burst that can now be explained by a higher delivery rate.
		return max(0, min(h.extra, h.bytes-bw*h.elapsed.Seconds()))
	}
	return h.extra
}

type bbrProfileFeedback struct {
	// The start of the current and preceding ACK aggregation epochs. A
	// conservative sample can use an older baseline across a clump of ACKs.
	current, previous  bbrAckPoint
	epochBytes         uint64
	heights            [10]bbrAckHeight // One peak per bandwidth-filter round.
	retransmitted      uint64
	correctedOvershoot bool
}

func (f *bbrProfileFeedback) resetEpoch() {
	f.epochBytes = 0
	f.current, f.previous = bbrAckPoint{}, bbrAckPoint{}
}

func (f *bbrProfileFeedback) limitAckSample(sample float64, now tcpip.MonotonicTime, delivered uint64, snap *deliverySnapshot) float64 {
	point := f.current
	if point.delivered > snap.bytes {
		point = f.previous
	}
	if point.delivered == 0 || point.delivered > snap.bytes || !point.at.Before(snap.lastACK) {
		return sample
	}
	return min(sample, float64(delivered-point.delivered)/now.Sub(point.at).Seconds())
}

func (f *bbrProfileFeedback) observeACK(now tcpip.MonotonicTime, n int, delivered uint64, bw float64, round int, conservative bool) float64 {
	elapsed := now.Sub(f.current.at)
	expected := bw * elapsed.Seconds()
	threshold := expected
	if conservative {
		threshold = 2 * expected
	}
	if f.epochBytes == 0 || float64(f.epochBytes) <= threshold {
		f.previous, f.current = f.current, bbrAckPoint{at: now, delivered: delivered}
		f.epochBytes = uint64(n)
		return 0
	}
	f.epochBytes += uint64(n)
	bytes := float64(f.epochBytes)
	extra := bytes - expected
	height := &f.heights[round%len(f.heights)]
	if extra > height.value(bw, conservative) {
		*height = bbrAckHeight{bytes: bytes, extra: extra, elapsed: elapsed}
	}
	return extra
}

func (f *bbrProfileFeedback) maxHeight(bw float64, conservative bool) float64 {
	var peak float64
	for _, h := range f.heights {
		peak = max(peak, h.value(bw, conservative))
	}
	return peak
}
