package tcp

import (
	"math"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
)

// Copies are for packets lost at random. Where packets are lost because the
// line is full, copies fill it further, and the loss they cause would keep
// them going for good. The two look alike from here, except that loss of the
// second kind changes with the copies. So copies are paused now and then to
// compare, and also as soon as loss is higher than it was without them.
const (
	// A pause this long after copies began, then ever less often.
	tailTrialFirst = 20 * time.Second
	tailTrialMax   = 5 * time.Minute
	// Fewer copies than this since the last trial cannot fill a line.
	tailTrialCopies = 500
	// Loss has risen when it exceeds that without copies by this many
	// standard errors, and one more for each trial that acquitted them.
	tailTrialRise    = 2
	tailTrialRiseMax = 5
	// What a device had lost when copies began counts for that only if it
	// had sent this much. A loss shows later than a delivery, so that a
	// device that has just begun to send seems to lose less than it does.
	tailTrialBaseline = 1000
	// What was sent before a change is ignored: its fate, or the queue it
	// left, shows for this long, or 3 round trips.
	tailTrialGuard = time.Second
	// Copies are suspect if loss with them exceeds that in the pause by so
	// many standard errors. Another trial then follows soon, and they are at
	// fault if both together show the greater excess, or either alone twice
	// that.
	tailTrialSuspect = 2
	tailTrialFault   = 3
	tailTrialAgain   = 4 * time.Second
	// A pause lasts for this many packets, or this long.
	tailTrialPackets = 1000
	tailTrialPause   = 3 * time.Second
	// Copies that cause loss are given up for this long, and for twice as
	// long each time that happens again.
	tailHoldFirst = time.Minute
	tailHoldMax   = 16 * time.Minute
)

type tailCount struct{ packets, lost float64 }

// exceeds says whether loss in a is above that in b by z standard errors,
// and by enough to matter. spread allows for losses that come in bursts.
func (a tailCount) exceeds(b tailCount, z, spread float64) bool {
	if a.packets < 100 || b.packets < 50 {
		return false
	}
	pa, pb := a.lost/a.packets, b.lost/b.packets
	p := (a.lost + b.lost) / (a.packets + b.packets)
	return pa-pb > 0.01 && pa > 1.25*pb && pa-pb > z*math.Sqrt(spread*p*(1-p)*(1/a.packets+1/b.packets))
}

type tailTrial struct {
	observe       bool // no copies are sent whatever the state
	running       bool // the device was on
	paused        bool
	with, without tailCount           // loss during copies, and before or between them
	rise          float64             // standard errors that call for a trial
	checked       float64             // with.packets when last compared
	suspect       bool                // the last trial went against copies
	enough        float64             // without.packets that end the pause
	copies        int                 // since the last trial
	since         tcpip.MonotonicTime // the last change
	guard         time.Duration
	next          tcpip.MonotonicTime // regular trial
	interval      time.Duration
	held          tcpip.MonotonicTime // no copies until then
	hold          time.Duration       // how long that was
}

func (t *tailTrial) change(now tcpip.MonotonicTime, paused bool) {
	t.paused, t.since = paused, now
}

func (t *tailTrial) add(now tcpip.MonotonicTime, packets, lost int, rtt time.Duration) {
	t.guard = max(tailTrialGuard, 3*rtt)
	if !t.running || now.Before(t.held) || now.Sub(t.since) < t.guard {
		return
	}
	c := &t.with
	if t.paused {
		c = &t.without
	}
	c.packets += float64(packets)
	c.lost = max(0, c.lost+float64(lost))
	if !t.paused && c.packets > 2000 {
		c.packets, c.lost, t.checked = c.packets/2, c.lost/2, t.checked/2
	}
}

// trialLocked decides whether a device that is on may have copies now.
//
// +checklocks:d.mu
func (d *tailDevice) trialLocked(now tcpip.MonotonicTime) {
	t := &d.trial
	switch {
	case t.observe:
		t.running = false
		d.copying.Store(d.on.Load())
		return
	case !d.on.Load():
		t.running = false
	case now.Before(t.held):
	case !t.running:
		// Begin, or begin again after a hold. What turned the device on was
		// lost without copies.
		t.suspect = false
		t.running, t.interval, t.rise = true, tailTrialFirst, tailTrialRise
		t.with, t.checked, t.copies = tailCount{}, 0, 0
		t.without = tailCount{d.packets, d.lost}
		if d.packets < tailTrialBaseline {
			t.without = tailCount{}
		}
		t.next = now.Add(t.interval)
		t.change(now, false)
	case !t.paused:
		rising := false
		if t.with.packets >= t.checked+100 {
			t.checked = t.with.packets
			rising = !t.suspect && t.with.exceeds(t.without, t.rise, 1)
		}
		if rising || !now.Before(t.next) && t.copies >= tailTrialCopies {
			if !t.suspect {
				t.without = tailCount{}
			}
			t.enough = t.without.packets + tailTrialPackets
			t.change(now, true)
		}
	case t.without.packets >= t.enough || now.Sub(t.since) >= t.guard+tailTrialPause:
		z := 2. * tailTrialFault
		if t.suspect {
			z = tailTrialFault
		}
		if t.with.exceeds(t.without, z, 2) {
			t.hold = min(max(2*t.hold, tailHoldFirst), tailHoldMax)
			t.held = now.Add(t.hold)
			t.running, t.paused = false, false
			d.total.Congested++
			break
		}
		if !t.suspect && t.with.exceeds(t.without, tailTrialSuspect, 2) {
			t.suspect = true
			t.next = now.Add(tailTrialAgain)
		} else {
			t.suspect = false
			t.with = tailCount{}
			t.hold = 0
			t.rise = min(t.rise+1, tailTrialRiseMax)
			t.interval = min(3*t.interval, tailTrialMax)
			t.next = now.Add(t.interval)
		}
		t.checked, t.copies = t.with.packets, 0
		t.change(now, false)
	}
	d.copying.Store(t.running && !t.paused)
}

// +checklocks:d.mu
func (d *tailDevice) stateLocked() string {
	switch t := &d.trial; {
	case t.observe:
		return "observe"
	case !d.on.Load():
		return "off"
	case t.running && t.paused:
		return "paused"
	case !t.running:
		return "congested"
	}
	return "on"
}
