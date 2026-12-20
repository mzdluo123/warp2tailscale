//go:build linux && cgo

package kernelexit

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// The kernel bounds neither the queue between an SK_SKB redirect and the
// destination TCP write queue nor the source receive window: the redirect
// consumes source data at once. A fast source and a slow destination then
// hold kernel memory without limit. Every backlogLimit redirected bytes the
// verdict reports the direction, which falls back to splice once more than
// backlogLimit is queued. A direction thus holds at most about twice that.
const backlogShift = 20

const backlogLimit = 1 << backlogShift

// Separate maps let us publish both destinations before enabling redirects.
// Socket cookies distinguish identical tuples even across network namespaces.
type socketRelay struct {
	mu                       sync.RWMutex
	sources, targets, counts *ebpf.Map
	events                   *ebpf.Map
	reports                  *ringbuf.Reader
	reader                   sync.WaitGroup
	flows                    sync.Map // source cookie → *direction
	first, fallback          sync.Once
	kickFailed, overflow     sync.Once
}

func newSocketRelay() (*socketRelay, error) {
	makeMap := func(name string) (*ebpf.Map, error) {
		return ebpf.NewMap(&ebpf.MapSpec{Name: name, Type: ebpf.SockHash, KeySize: 8, ValueSize: 4, MaxEntries: 32768})
	}
	s := new(socketRelay)
	var err error
	if s.targets, err = makeMap("w2_targets"); err != nil {
		return nil, err
	}
	if s.sources, err = makeMap("w2_sources"); err != nil {
		s.targets.Close()
		return nil, err
	}
	s.counts, err = ebpf.NewMap(&ebpf.MapSpec{Name: "w2_bytes", Type: ebpf.Hash, KeySize: 8, ValueSize: 8, MaxEntries: 32768})
	if err != nil {
		s.sources.Close()
		s.targets.Close()
		return nil, err
	}
	// A lost report only defers the check to the next boundary.
	s.events, err = ebpf.NewMap(&ebpf.MapSpec{Name: "w2_backlog", Type: ebpf.RingBuf, MaxEntries: 64 << 10})
	if err != nil {
		s.sources.Close()
		s.targets.Close()
		s.counts.Close()
		return nil, err
	}
	// Consume each available chunk as a stream message. A verdict-only
	// socket wakes the userspace reader even after successful redirects.
	parser, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "w2_chunk", License: "GPL", Type: ebpf.SkSKB, AttachType: ebpf.AttachSkSKBStreamParser,
		Instructions: asm.Instructions{asm.LoadMem(asm.R0, asm.R1, 0, asm.Word), asm.Return()},
	})
	if err == nil {
		defer parser.Close()
		err = link.RawAttachProgram(link.RawAttachProgramOptions{Target: s.sources.FD(), Program: parser, Attach: ebpf.AttachSkSKBStreamParser})
	}
	if err != nil {
		s.close()
		return nil, fmt.Errorf("attach SK_SKB parser: %+v", err)
	}
	// Keep empty FINs local. Count the data queued for asynchronous egress
	// and report the source cookie whenever the count crosses a multiple of
	// backlogLimit. The parser serializes one socket's messages, so the sum
	// read back belongs to this message.
	// sk_redirect_hash(skb, targets, &get_socket_cookie(skb), 0)
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "w2_redirect", License: "GPL", Type: ebpf.SkSKB, AttachType: ebpf.AttachSkSKBStreamVerdict, Instructions: asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R7, asm.R1, 0, asm.Word),
		asm.JEq.Imm(asm.R7, 0, "pass"),
		asm.FnGetSocketCookie.Call(),
		asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
		asm.LoadMapPtr(asm.R1, s.counts.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "pass"),
		asm.StoreXAdd(asm.R0, asm.R7, asm.DWord),
		asm.LoadMem(asm.R8, asm.R0, 0, asm.DWord),
		asm.Mov.Reg(asm.R9, asm.R8),
		asm.Sub.Reg(asm.R9, asm.R7),
		asm.RSh.Imm(asm.R8, backlogShift),
		asm.RSh.Imm(asm.R9, backlogShift),
		asm.JEq.Reg(asm.R8, asm.R9, "redirect"),
		asm.LoadMapPtr(asm.R1, s.events.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.Mov.Imm(asm.R3, 8),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnRingbufOutput.Call(),
		asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("redirect"),
		asm.LoadMapPtr(asm.R2, s.targets.FD()),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, -8),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnSkRedirectHash.Call(),
		asm.Return(),
		asm.Mov.Imm(asm.R0, 1).WithSymbol("pass"),
		asm.Return(),
	}})
	if err == nil {
		defer p.Close()
		err = link.RawAttachProgram(link.RawAttachProgramOptions{Target: s.sources.FD(), Program: p, Attach: ebpf.AttachSkSKBStreamVerdict})
	}
	if err != nil {
		s.close()
		return nil, fmt.Errorf("attach SK_SKB: %+v", err)
	}
	if s.reports, err = ringbuf.NewReader(s.events); err != nil {
		s.close()
		return nil, fmt.Errorf("backlog reports: %w", err)
	}
	s.reader.Add(1)
	go s.readReports()
	return s, nil
}

func (s *socketRelay) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reports != nil {
		s.reports.Close()
		s.reader.Wait()
	}
	s.sources.Close()
	s.targets.Close()
	s.counts.Close()
	s.events.Close()
}

func (s *socketRelay) readReports() {
	defer s.reader.Done()
	var rec ringbuf.Record
	for s.reports.ReadInto(&rec) == nil {
		if len(rec.RawSample) < 8 {
			continue
		}
		if d, ok := s.flows.Load(binary.NativeEndian.Uint64(rec.RawSample)); ok {
			d.(*direction).check()
		}
	}
}

// direction is one redirected half of a socket pair.
type direction struct {
	relay    *socketRelay
	src, dst *net.TCPConn
	// cookie identifies src. base is written(dst) and taken consumed(src)
	// at the attach.
	cookie, base, taken uint64
	stopped             atomic.Bool
}

// check stops the redirect when dst lags too far behind. Removing src from
// sources stops its parser, so the rest of the stream stays in the TCP
// receive queue and its window closes. The removal is final: the kernel
// cannot restart a stopped parser on a live psock. Kernels that also drop
// the verdict switch src back to plain TCP recvmsg, so the watcher's read
// may return the first byte left in the queue. Others fail it with EAGAIN
// until the deadline wakes it.
func (d *direction) check() {
	if d.stopped.Load() {
		return
	}
	var queued, sent uint64
	if d.relay.counts.Lookup(d.cookie, &queued) != nil {
		return
	}
	if socketFD(d.dst, func(fd uint32) error {
		i, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if e == nil {
			sent = written(i) - d.base
		}
		return e
	}) != nil || sent+backlogLimit >= queued || !d.stopped.CompareAndSwap(false, true) {
		return
	}
	if err := d.relay.sources.Delete(d.cookie); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		log.Printf("sockmap backlog: stop redirect: %v", err)
		d.src.Close()
		d.dst.Close()
		return
	}
	d.relay.overflow.Do(func() { log.Printf("sockmap backlog above %d bytes, continuing with splice", backlogLimit) })
	d.src.SetReadDeadline(time.Unix(1, 0))
}

// handOver continues a stopped direction with splice, starting with head,
// the bytes the watcher read after the parser stopped. A parser work item
// that held the socket lock during the removal may still redirect, or drop
// its data if the verdict program is gone. TCP_INFO waits for that lock,
// after which the stream may continue only if every other consumed byte
// was redirected.
func (d *direction) handOver(ctx context.Context, idle time.Duration, head []byte) bool {
	taken, err := consumed(d.src)
	if err != nil || !d.settle(ctx, idle) {
		return false
	}
	var size uint64
	if d.relay.counts.Lookup(d.cookie, &size) != nil {
		return false
	}
	if taken-d.taken != size+uint64(len(head)) {
		log.Printf("sockmap backlog: consumed %d bytes but redirected %d, resetting the connection", taken-d.taken-uint64(len(head)), size)
		d.dst.SetLinger(0)
		return false
	}
	if d.src.SetReadDeadline(time.Time{}) != nil {
		return false
	}
	if _, err = d.dst.Write(head); err != nil {
		return false
	}
	_, err = io.Copy(d.dst, d.src)
	return err == nil && d.dst.CloseWrite() == nil
}

// consumed returns the payload bytes read from the receive queue of c.
// Arrivals move both counters, so retry until none lands in between.
func consumed(c *net.TCPConn) (n uint64, err error) {
	err = socketFD(c, func(fd uint32) error {
		for range 100 {
			i, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if e != nil {
				return e
			}
			inq, e := unix.IoctlGetInt(int(fd), unix.TIOCINQ)
			if e != nil {
				return e
			}
			j, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if e != nil {
				return e
			}
			if i.Bytes_received != j.Bytes_received || i.State != j.State {
				continue
			}
			// bytes_received counts a FIN, the queue length does not.
			n = i.Bytes_received - uint64(inq)
			switch i.State {
			case unix.BPF_TCP_CLOSE_WAIT, unix.BPF_TCP_LAST_ACK, unix.BPF_TCP_CLOSING, unix.BPF_TCP_TIME_WAIT:
				n--
			}
			return nil
		}
		return errors.New("receive queue kept changing")
	})
	return n, err
}

// settle waits until the dst write queue accounts for every byte redirected
// from src. A redirect in flight when the parser stopped can still raise the
// count, so repeat until a drain observes it unchanged.
func (d *direction) settle(ctx context.Context, idle time.Duration) bool {
	for prev := ^uint64(0); ; {
		var size uint64
		if d.relay.counts.Lookup(d.cookie, &size) != nil {
			return false
		}
		if size == prev {
			return true
		}
		if !drain(ctx, d.dst, d.base+size, idle) {
			return false
		}
		prev = size
	}
}

func socketFD(c *net.TCPConn, fn func(uint32) error) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var e error
	if err = raw.Control(func(fd uintptr) { e = fn(uint32(fd)) }); err != nil {
		return err
	}
	return e
}

// A handshake read can stop in the middle of an skb. The stream parser
// would wait for its full length even though part has already been consumed.
// Splice one bounded prefix first. Stay on splice if the queue never empties.
func (n *node) proxyTunnel(ctx context.Context, a, b *net.TCPConn) {
	if n.fast != nil {
		for attempt := 0; ; attempt++ {
			var pending int
			err := socketFD(a, func(fd uint32) error {
				var e error
				pending, e = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
				return e
			})
			if err == nil && pending == 0 {
				break
			}
			if err != nil || attempt > 0 || pending > 64<<10 {
				relay(ctx, a, b, n.idle)
				return
			}
			stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
			b.SetWriteDeadline(time.Now().Add(n.idle))
			_, err = io.CopyN(b, a, int64(pending))
			stop()
			if err != nil || b.SetWriteDeadline(time.Time{}) != nil {
				return
			}
		}
	}
	n.tunnel(ctx, a, b)
}

func (n *node) tunnel(ctx context.Context, a, b *net.TCPConn) {
	if n.fast != nil && n.fast.run(ctx, a, b, n.idle) {
		return
	}
	relay(ctx, a, b, n.idle)
}

func (s *socketRelay) run(ctx context.Context, a, b *net.TCPConn, idle time.Duration) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok, redirected := s.attach(a, b)
	defer t.detach()
	if ok {
		watchSockets(ctx, a, b, idle, t.dirs)
	}
	return redirected
}

// attachment holds the map entries of one socket pair. dirs[i] carries the
// data that pair[i] receives.
type attachment struct {
	dirs [2]*direction
	undo []func()
}

func (t *attachment) detach() {
	for i := len(t.undo) - 1; i >= 0; i-- {
		t.undo[i]()
	}
}

// attach starts redirection in both directions; ok reports success. When it
// fails before any redirect, redirected is false and the caller may use
// splice. A failed second direction leaves the first one live: redirected
// without ok, and the stream must not be replayed.
func (s *socketRelay) attach(a, b *net.TCPConn) (t *attachment, ok, redirected bool) {
	t = new(attachment)
	pair := [2]*net.TCPConn{a, b}
	fail := func(err error) (*attachment, bool, bool) {
		s.fallback.Do(func() { log.Printf("sockmap setup failed before redirect, using splice: %v", err) })
		return t, false, false
	}
	var cookies, base, taken [2]uint64
	for i, c := range pair {
		var err error
		if taken[i], err = consumed(c); err != nil {
			return fail(err)
		}
		err = socketFD(c, func(fd uint32) error {
			info, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if e != nil {
				return e
			}
			base[i] = written(info)
			cookies[i], e = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
			return e
		})
		if err != nil {
			return fail(err)
		}
	}
	for i, c := range pair {
		key := cookies[1-i]
		d := &direction{relay: s, src: pair[1-i], dst: c, cookie: key, base: base[i], taken: taken[1-i]}
		t.dirs[i] = d
		if err := s.counts.Update(key, uint64(0), ebpf.UpdateNoExist); err != nil {
			return fail(err)
		}
		t.undo = append(t.undo, func() { s.counts.Delete(key) })
		if err := socketFD(c, func(fd uint32) error { return s.targets.Update(key, fd, ebpf.UpdateNoExist) }); err != nil {
			return fail(err)
		}
		t.undo = append(t.undo, func() { s.targets.Delete(key) })
		s.flows.Store(key, d)
		t.undo = append(t.undo, func() { s.flows.Delete(key) })
	}
	for i, c := range pair {
		if err := socketFD(c, func(fd uint32) error { return s.sources.Update(cookies[i], fd, ebpf.UpdateNoExist) }); err != nil {
			if i == 0 {
				return fail(err)
			}
			// Never replay a partially redirected stream.
			log.Printf("sockmap second direction: %v", err)
			return t, false, true
		}
		cookie := cookies[i]
		t.undo = append(t.undo, func() { s.sources.Delete(cookie) })
	}
	for _, c := range pair {
		if err := kickParser(c); err != nil {
			s.kickFailed.Do(func() { log.Printf("sockmap: data queued before attach may wait for more data: %v", err) })
		}
	}
	s.first.Do(func() { log.Print("sockmap bidirectional redirect active") })
	return t, true, true
}

// kickParser makes the stream parser consume data that arrived before the
// socket joined the map. The parser runs on data_ready, which only new data
// raises; a client that sent its first request (e.g. a TLS ClientHello)
// before the attach then waits for a reply that never comes. Kernels with
// upstream 6.4 "TCP data stall on recv before accept" do this on recvmsg,
// older ones (e.g. RHEL 9's 5.14) do not. Setting SO_RCVLOWAT raises
// data_ready from tcp_set_rcvlowat on both.
func kickParser(c *net.TCPConn) error {
	return socketFD(c, func(fd uint32) error { return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVLOWAT, 1) })
}

// A read waits for EOF. Payload goes to the other socket via SK_SKB.
// Propagate each FIN independently. A direction whose backlog check stopped
// the redirect wakes up through the read deadline and continues with splice.
func watchSockets(ctx context.Context, a, b *net.TCPConn, idle time.Duration, dirs [2]*direction) {
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	done := make(chan struct{}, 2)
	watch := func(d *direction) {
		var buf [1]byte
		n, err := d.src.Read(buf[:])
		ok := false
		switch {
		case d.stopped.Load() && (err == nil || err == io.EOF || errors.Is(err, os.ErrDeadlineExceeded)):
			ok = d.handOver(ctx, idle, buf[:n])
		case err == io.EOF:
			ok = d.settle(ctx, idle) && d.dst.CloseWrite() == nil
		}
		if !ok {
			a.Close()
			b.Close()
		}
		done <- struct{}{}
	}
	go watch(dirs[0])
	go watch(dirs[1])
	waitRelay(a, b, idle, done)
}

// SK_SKB queues work asynchronously. Do not send FIN until the destination
// TCP write queue accounts for every redirected byte, including unsent data.
func written(i *unix.TCPInfo) uint64 {
	return i.Bytes_sent - i.Bytes_retrans + uint64(i.Notsent_bytes)
}

func drain(ctx context.Context, c *net.TCPConn, want uint64, idle time.Duration) bool {
	until := time.Now().Add(idle)
	delay := time.Millisecond
	for {
		var total uint64
		err := socketFD(c, func(fd uint32) error {
			i, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if e == nil {
				total = written(i)
			}
			return e
		})
		if err != nil {
			return false
		}
		if total >= want {
			return true
		}
		if time.Now().After(until) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
		delay = min(2*delay, 50*time.Millisecond)
	}
}
