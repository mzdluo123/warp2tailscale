package tcp

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// ConfigureBrutalLines sets IP byte budgets for all Brutal senders on this
// stack and for each destination device. Configure before opening connections.
// Zero disables the corresponding limit.
func ConfigureBrutalLines(st *stack.Stack, upload, download int64) error {
	for _, rate := range []int64{upload, download} {
		if rate != 0 && (rate < 62500 || rate > 125000000000) {
			return fmt.Errorf("invalid Brutal line rate %d bytes/s", rate)
		}
	}
	var limits *brutalLimits
	if upload != 0 || download != 0 {
		limits = &brutalLimits{download: download, clients: make(map[string]*brutalLine)}
		limits.upload.rate = upload
	}
	p := protocolFromStack(st)
	p.mu.Lock()
	p.brutalLimits = limits
	p.mu.Unlock()
	return nil
}

const brutalLineBurst = 2 * time.Millisecond

// Separate from the payload pacing groups: every proxy rate and exit flow
// for one device shares its download clock. All devices share the upload clock.
//
// Every send charges and every pacing decision reads these clocks, from all
// processor goroutines at once, so the clocks are atomic. mu only guards the
// client map and membership counts.
type brutalLimits struct {
	mu       sync.Mutex
	upload   brutalLine
	download int64
	clients  map[string]*brutalLine
}

type brutalLine struct {
	rate int64 // immutable after creation
	// next is the line's earliest send time, as nanoseconds since the zero
	// MonotonicTime.
	next    atomic.Int64
	members int // guarded by brutalLimits.mu
}

func monotonicNanos(t tcpip.MonotonicTime) int64 { return int64(t.Sub(tcpip.MonotonicTime{})) }

func (l *brutalLine) nextSend() tcpip.MonotonicTime {
	return tcpip.MonotonicTime{}.Add(time.Duration(l.next.Load()))
}

func (l *brutalLimits) join(key string) *brutalLine {
	if l.download == 0 {
		return nil
	}
	// Proxy groups append #speed=<bytes/s> to the exit's stable node ID.
	peer, _, _ := strings.Cut(key, "#speed=")
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.clients[peer]
	if c == nil {
		c = &brutalLine{rate: l.download}
		l.clients[peer] = c
	}
	c.members++
	return c
}

func (l *brutalLimits) leave(key string, c *brutalLine, clock tcpip.Clock) {
	if c == nil {
		return
	}
	peer, _, _ := strings.Cut(key, "#speed=")
	l.mu.Lock()
	defer l.mu.Unlock()
	c.members--
	if c.members != 0 {
		return
	}
	// A reconnect must not erase a short flow's outstanding pacing debt.
	if delay := c.nextSend().Add(brutalLineBurst).Sub(clock.NowMonotonic()); delay > 0 {
		clock.AfterFunc(delay, func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.clients[peer] == c && c.members == 0 && !c.nextSend().Add(brutalLineBurst).After(clock.NowMonotonic()) {
				delete(l.clients, peer)
			}
		})
	} else {
		delete(l.clients, peer)
	}
}

func (l *brutalLimits) delay(now tcpip.MonotonicTime, client *brutalLine) time.Duration {
	t := monotonicNanos(now)
	d := l.upload.next.Load() - t
	if client != nil {
		d = max(d, client.next.Load()-t)
	}
	return time.Duration(d)
}

// Charge successful sends independently of ACK compensation. Control packets
// and immediate loss probes can borrow against the next paced data batch.
// The two lines are charged independently; neither needs the other's state.
func (l *brutalLimits) charge(now tcpip.MonotonicTime, client *brutalLine, bytes int) {
	t := monotonicNanos(now)
	if l.upload.rate > 0 {
		l.upload.charge(t, bytes)
	}
	if client != nil {
		client.charge(t, bytes)
	}
}

func (l *brutalLine) charge(now int64, bytes int) {
	cost := (int64(bytes)*int64(time.Second) + l.rate - 1) / l.rate
	// Bound accumulated credit across all flows, including after idle time.
	floor := now - int64(brutalLineBurst)
	for {
		old := l.next.Load()
		if l.next.CompareAndSwap(old, max(old, floor)+cost) {
			return
		}
	}
}

// brutalWireBytes prices a direct WireGuard path. The outer address family
// isn't visible to TCP, so budget IPv6 even when the inner packet is IPv4.
// A GSO batch incurs a separate header and 16-byte padding per datagram.
func brutalWireBytes(payload, mss, innerHeader int) int {
	const outer = header.IPv6MinimumSize + header.UDPMinimumSize + 32 // WireGuard transport header + tag
	packet := func(n int) int { return ((innerHeader + n + 15) &^ 15) + outer }
	if mss <= 0 || payload <= mss {
		return packet(payload)
	}
	full := (payload - 1) / mss
	return full*packet(mss) + packet(payload-full*mss)
}
