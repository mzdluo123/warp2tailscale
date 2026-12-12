package tcp

import (
	"fmt"
	"strings"
	"sync"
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
		limits = &brutalLimits{upload: brutalLine{rate: upload}, download: download, clients: make(map[string]*brutalLine)}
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
type brutalLimits struct {
	mu       sync.Mutex
	upload   brutalLine
	download int64
	clients  map[string]*brutalLine
}

type brutalLine struct {
	rate    int64
	next    tcpip.MonotonicTime
	members int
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
	if delay := c.next.Add(brutalLineBurst).Sub(clock.NowMonotonic()); delay > 0 {
		clock.AfterFunc(delay, func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.clients[peer] == c && c.members == 0 && !c.next.Add(brutalLineBurst).After(clock.NowMonotonic()) {
				delete(l.clients, peer)
			}
		})
	} else {
		delete(l.clients, peer)
	}
}

func (l *brutalLimits) delay(now tcpip.MonotonicTime, client *brutalLine) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	d := l.upload.next.Sub(now)
	if client != nil {
		d = max(d, client.next.Sub(now))
	}
	return d
}

// Charge successful sends independently of ACK compensation. Control packets
// and immediate loss probes can borrow against the next paced data batch.
func (l *brutalLimits) charge(now tcpip.MonotonicTime, client *brutalLine, bytes int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.upload.rate > 0 {
		l.upload.charge(now, bytes)
	}
	if client != nil {
		client.charge(now, bytes)
	}
}

func (l *brutalLine) charge(now tcpip.MonotonicTime, bytes int) {
	// Bound accumulated credit across all flows, including after idle time.
	if floor := now.Add(-brutalLineBurst); l.next.Before(floor) {
		l.next = floor
	}
	l.next = l.next.Add(time.Duration((int64(bytes)*int64(time.Second) + l.rate - 1) / l.rate))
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
