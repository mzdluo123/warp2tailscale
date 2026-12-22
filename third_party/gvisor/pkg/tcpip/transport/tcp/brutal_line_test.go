package tcp

import (
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestBrutalWireBytes(t *testing.T) {
	for _, tc := range []struct{ payload, mss, inner, want int }{
		{0, 0, 52, 144}, // pure ACK with timestamps
		{1228, 0, 52, 1360},
		{1208, 1208, 72, 1360}, // IPv6 + TCP timestamps
		{2456, 1228, 52, 2720},
		{2457, 1228, 52, 2720 + 144}, // short GSO tail gets its own padding and tunnel
	} {
		if got := brutalWireBytes(tc.payload, tc.mss, tc.inner); got != tc.want {
			t.Errorf("%+v: got %d", tc, got)
		}
	}
}

func TestBrutalLineBudgets(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	for _, pair := range [][2]int64{{62499, 0}, {0, 125000000001}} {
		if err := ConfigureBrutalLines(st, pair[0], pair[1]); err == nil {
			t.Fatalf("accepted %v", pair)
		}
	}
	// 120 Mbit/s shared, 80 Mbit/s per device.
	if err := ConfigureBrutalLines(st, 15000000, 10000000); err != nil {
		t.Fatal(err)
	}
	p := protocolFromStack(st)
	flow := func(key string) *brutalController {
		e := &Endpoint{stack: st, protocol: p, brutalPeer: key}
		e.snd = &sender{ep: e}
		e.snd.MaxPayloadSize = 1200
		e.snd.pacingTimer.init(clock, func() {})
		b := newBrutal(e.snd)
		e.snd.cc = b
		t.Cleanup(e.snd.pacingTimer.cleanup)
		return b
	}
	a, b, c := flow("alice"), flow("alice#speed=1250000"), flow("bob#speed=1250000")
	l := p.brutalLimits
	if a.group == b.group || a.client != b.client || a.client == c.client {
		t.Fatal("wrong line sharing across groups")
	}
	now := clock.NowMonotonic()
	// Alice may send after 9 ms and the server after 6 ms. Both times round
	// down to a 4 ms tick.
	l.charge(now, a.client, 90000)
	if b.ready(now, 1200) || b.s.pacingTimer.target.Sub(now) != 8*time.Millisecond {
		t.Fatal("same client missed download cap")
	}
	if c.ready(now, 1200) || c.s.pacingTimer.target.Sub(now) != 4*time.Millisecond {
		t.Fatal("other device missed shared upload cap")
	}
	clock.Advance(4 * time.Millisecond)
	now = clock.NowMonotonic()
	if !c.ready(now, 1200) || b.ready(now, 1200) {
		t.Fatal("download debt leaked between clients")
	}
	c.settle(1200)
	l.charge(now, c.client, 15000)
	a.leave()
	b.leave()
	d := flow("alice#speed=62500")
	if l.delay(now, d.client) != 5*time.Millisecond {
		t.Fatal("reconnect lost download debt")
	}
	d.leave()
	c.leave()
	clock.Advance(time.Second)
	if len(l.clients) != 0 {
		t.Fatal("expired client lines leaked")
	}
}

func TestBrutalIndependentLineLimits(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	for _, tc := range []struct {
		up, down int64
		other    time.Duration
	}{
		{1000000, 0, 10 * time.Millisecond},
		{0, 1000000, 0},
	} {
		if err := ConfigureBrutalLines(st, tc.up, tc.down); err != nil {
			t.Fatal(err)
		}
		l := protocolFromStack(st).brutalLimits
		a, b := l.join("A"), l.join("B")
		now := clock.NowMonotonic()
		l.charge(now, a, 5000)
		l.charge(now, a, 5000)
		if l.delay(now, a) != 10*time.Millisecond || l.delay(now, b) != tc.other {
			t.Fatalf("limits %+v", tc)
		}
	}
	if err := ConfigureBrutalLines(st, 0, 0); err != nil || protocolFromStack(st).brutalLimits != nil {
		t.Fatal("failed to disable limits")
	}
}

// Every Brutal send charges the shared upload line and the device line, and
// every pacing decision reads both, from all processor goroutines at once.
func BenchmarkBrutalLineChargeParallel(b *testing.B) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	if err := ConfigureBrutalLines(st, 125000000, 12500000); err != nil {
		b.Fatal(err)
	}
	l := protocolFromStack(st).brutalLimits
	now := clock.NowMonotonic()
	b.RunParallel(func(pb *testing.PB) {
		c := l.join("peer")
		for pb.Next() {
			if l.delay(now, c) < -time.Hour {
				b.Fatal("impossible delay")
			}
			l.charge(now, c, 1360)
		}
	})
}

// Concurrent charges must not lose bytes: the line's clock advances by
// exactly the sum of all charges once it is past the burst floor.
func TestBrutalLineConcurrentCharges(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, TransportProtocols: []stack.TransportProtocolFactory{NewProtocol}})
	defer st.Close()
	// 1 byte per microsecond keeps every charge an exact duration.
	if err := ConfigureBrutalLines(st, 1000000, 1000000); err != nil {
		t.Fatal(err)
	}
	l := protocolFromStack(st).brutalLimits
	c := l.join("peer")
	clock.Advance(time.Second)
	now := clock.NowMonotonic()
	const workers, charges = 8, 1000
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range charges {
				l.charge(now, c, 100)
			}
		}()
	}
	wg.Wait()
	want := workers*charges*100*time.Microsecond - brutalLineBurst
	if got := l.delay(now, c); got != want {
		t.Fatalf("delay after concurrent charges = %v, want %v", got, want)
	}
	if got := l.upload.nextSend().Sub(now); got != want {
		t.Fatalf("upload clock = %v, want %v", got, want)
	}
}
