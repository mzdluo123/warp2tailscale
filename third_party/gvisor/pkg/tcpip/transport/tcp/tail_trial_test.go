package tcp

import (
	"math/rand"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
)

// tailPathSim feeds a device from a path that loses base of all packets, and
// extra more while copies are sent, in runs of mean length run.
type tailPathSim struct {
	d           *tailDevice
	now         tcpip.MonotonicTime
	rng         *rand.Rand
	pps         int // original packets per second
	base, extra float64
	run         float64
	bad         bool
	copied      time.Duration
}

func (p *tailPathSim) lost() bool {
	loss := p.base
	if p.d.copying.Load() {
		loss += p.extra
	}
	if loss == 0 {
		return false
	}
	if p.bad {
		p.bad = p.rng.Float64() >= 1/p.run
	} else {
		p.bad = p.rng.Float64() < loss/(1-loss)/p.run
	}
	return p.bad
}

func (p *tailPathSim) step(total time.Duration) {
	const tick = 20 * time.Millisecond
	for at := time.Duration(0); at < total; at += tick {
		p.now = p.now.Add(tick)
		n, lost := p.pps/50, 0
		if p.rng.Intn(50) < p.pps%50 {
			n++
		}
		for range n {
			if p.lost() {
				lost++
			}
		}
		if n > 0 {
			p.d.record(p.now, n, lost, 0, 180*time.Millisecond)
		}
		if p.d.active(p.now) {
			p.copied += tick
			p.d.mu.Lock()
			p.d.trial.copies += n
			p.d.mu.Unlock()
		}
	}
}

func newTailPathSim(seed int64, pps int, base, extra, run float64) *tailPathSim {
	return &tailPathSim{d: &tailDevice{reported: tcpip.MonotonicTime{}.Add(1000 * time.Hour)}, rng: rand.New(rand.NewSource(seed)), pps: pps, base: base, extra: extra, run: run}
}

func TestTailTrial(t *testing.T) {
	const runs = 200
	for _, tc := range []struct {
		name        string
		pps         int
		base, extra float64
		run         float64
		congested   [2]float64 // share of devices whose copies are held within 2 minutes
		copied      [2]float64 // share of time with copies
	}{
		{"random 15%", 1500, .15, 0, 1, [2]float64{0, .02}, [2]float64{.85, 1}},
		{"random 5%", 1500, .05, 0, 1, [2]float64{0, .02}, [2]float64{.85, 1}},
		{"random 5%, light traffic", 60, .05, 0, 1, [2]float64{0, .02}, [2]float64{.80, 1}},
		{"runs of 3", 1500, .10, 0, 3, [2]float64{0, .03}, [2]float64{.80, 1}},
		{"copies fill the line", 1500, .03, .13, 3, [2]float64{.99, 1}, [2]float64{0, .20}},
		{"copies fill a full line", 1500, .11, .30, 3, [2]float64{.99, 1}, [2]float64{0, .20}},
		{"copies just fill the line", 1500, .03, .04, 1, [2]float64{.90, 1}, [2]float64{0, .50}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held, copied := 0, 0.
			for seed := range int64(runs) {
				p := newTailPathSim(seed, tc.pps, tc.base, tc.extra, tc.run)
				p.step(2 * time.Minute)
				if p.d.total.Congested > 0 {
					held++
				}
				copied += p.copied.Seconds() / 120 / runs
			}
			share := float64(held) / runs
			t.Logf("held %.3f, copied %.3f of the time", share, copied)
			if share < tc.congested[0] || share > tc.congested[1] || copied < tc.copied[0] || copied > tc.copied[1] {
				t.Errorf("want held within %v, copied within %v", tc.congested, tc.copied)
			}
		})
	}
}
