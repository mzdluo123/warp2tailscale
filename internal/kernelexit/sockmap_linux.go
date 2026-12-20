//go:build linux && cgo

package kernelexit

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Separate maps let us publish both destinations before enabling redirects.
// Socket cookies distinguish identical tuples even across network namespaces.
type socketRelay struct {
	mu                       sync.RWMutex
	sources, targets, counts *ebpf.Map
	first, fallback          sync.Once
	kickFailed               sync.Once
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
	// Keep empty FINs local. Count the data queued for asynchronous egress.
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
		asm.Mov.Reg(asm.R1, asm.R6),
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
	return s, nil
}

func (s *socketRelay) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sources.Close()
	s.targets.Close()
	s.counts.Close()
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
	if n.ring != nil && n.ring.run(ctx, a, b, n.idle) {
		return
	}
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
		s.watchSockets(ctx, a, b, idle, t.cookies, t.base)
	}
	return redirected
}

// attachment holds the map entries of one socket pair.
type attachment struct {
	cookies, base [2]uint64
	undo          []func()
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
	for i, c := range pair {
		err := socketFD(c, func(fd uint32) error {
			info, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if e != nil {
				return e
			}
			t.base[i] = written(info)
			t.cookies[i], e = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
			return e
		})
		if err != nil {
			return fail(err)
		}
	}
	for i, c := range pair {
		key := t.cookies[1-i]
		if err := s.counts.Update(key, uint64(0), ebpf.UpdateNoExist); err != nil {
			return fail(err)
		}
		t.undo = append(t.undo, func() { s.counts.Delete(key) })
		if err := socketFD(c, func(fd uint32) error { return s.targets.Update(key, fd, ebpf.UpdateNoExist) }); err != nil {
			return fail(err)
		}
		t.undo = append(t.undo, func() { s.targets.Delete(key) })
	}
	for i, c := range pair {
		if err := socketFD(c, func(fd uint32) error { return s.sources.Update(t.cookies[i], fd, ebpf.UpdateNoExist) }); err != nil {
			if i == 0 {
				return fail(err)
			}
			// Never replay a partially redirected stream.
			log.Printf("sockmap second direction: %v", err)
			return t, false, true
		}
		cookie := t.cookies[i]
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
// Propagate each FIN independently.
func (s *socketRelay) watchSockets(ctx context.Context, a, b *net.TCPConn, idle time.Duration, cookies, base [2]uint64) {
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	done := make(chan struct{}, 2)
	watch := func(dst, src *net.TCPConn, i int) {
		var buf [1]byte
		var size uint64
		if _, err := src.Read(buf[:]); err != io.EOF || s.counts.Lookup(cookies[i], &size) != nil || !drain(ctx, dst, base[1-i]+size, idle) || dst.CloseWrite() != nil {
			a.Close()
			b.Close()
		}
		done <- struct{}{}
	}
	go watch(a, b, 1)
	go watch(b, a, 0)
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
