//go:build linux && cgo

package kernelexit

// #include "uring.h"
import "C"

import (
	"container/list"
	"context"
	"encoding/binary"
	"log"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ringEntries = 4096 // default CQ is twice this size
	pipeLimit   = 512
	spliceChunk = 64 << 10
)

// Only the loop touches the ring, the pipe pool and the direction state.
// Control messages share a single eventfd; payload never passes through Go.
type uringRelay struct {
	ring    *C.struct_w2_ring
	wake    int
	done    chan struct{}
	mu      sync.Mutex
	closed  bool
	pending []ringCommand
}

type ringCommand struct {
	flow   *ringFlow
	cancel bool
}

type ringFlow struct {
	dirs      [2]ringDir
	done      chan struct{}
	last      atomic.Int64
	remaining int
	aborted   bool
	handled   bool
}

type ringDir struct {
	flow     *ringFlow
	id       uint64
	src, dst int
	polling  bool
	waiting  *list.Element
	pipe     *[2]int
	buffered int
	paired   int
	first    int
}

func newUringRelay() (*uringRelay, error) {
	r, err := C.w2_ring_open(ringEntries)
	if r == nil {
		return nil, err
	}
	wake, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		C.w2_ring_close(r)
		return nil, err
	}
	u := &uringRelay{ring: r, wake: wake, done: make(chan struct{})}
	go u.loop()
	return u, nil
}

// A nil flow closes admission before waking the loop for shutdown.
func (u *uringRelay) post(cmd ringCommand) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return false
	}
	if cmd.flow == nil {
		u.closed = true
	}
	u.pending = append(u.pending, cmd)
	if len(u.pending) == 1 {
		var b [8]byte
		binary.NativeEndian.PutUint64(b[:], 1)
		for {
			if _, err := unix.Write(u.wake, b[:]); err != unix.EINTR {
				break
			}
		}
	}
	return true
}

func (u *uringRelay) close() {
	u.post(ringCommand{})
	<-u.done
}

var ringEpoch = time.Now()

// Keep both RawConn.Control calls live until the last CQE. In particular the
// kernel can look up splice_fd_in in a worker long after submission. A racing
// TCPConn.Close must not let the descriptor number be reused in the meantime.
func (u *uringRelay) run(ctx context.Context, a, b *net.TCPConn, idle time.Duration) bool {
	var handled bool
	_ = socketFD(a, func(afd uint32) error {
		return socketFD(b, func(bfd uint32) error {
			f := &ringFlow{done: make(chan struct{})}
			f.dirs[0] = ringDir{src: int(afd), dst: int(bfd), flow: f}
			f.dirs[1] = ringDir{src: int(bfd), dst: int(afd), flow: f}
			f.last.Store(int64(time.Since(ringEpoch)))
			if ctx.Err() != nil {
				handled = true
				return nil
			}
			if !u.post(ringCommand{flow: f}) {
				return nil
			}
			timer := time.NewTimer(idle)
			defer timer.Stop()
			for {
				select {
				case <-f.done:
					handled = f.handled
					return nil
				case <-ctx.Done():
				case <-timer.C:
					if left := idle - (time.Since(ringEpoch) - time.Duration(f.last.Load())); left > 0 {
						timer.Reset(left)
						continue
					}
				}
				u.post(ringCommand{flow: f, cancel: true})
				<-f.done
				handled = true
				return nil
			}
		})
	})
	return handled
}

type ringLoop struct {
	ops     []C.struct_w2_op
	dirs    map[uint64]*ringDir
	nextID  uint64
	pipes   int
	free    []*[2]int
	readers list.List // readable directions waiting for a pipe, FIFO
}

func (u *uringRelay) loop() {
	// Keep task-work and the io-wq worker pool on a single submitter.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(u.done)
	defer unix.Close(u.wake)
	l := ringLoop{dirs: make(map[uint64]*ringDir)}
	var batch []ringCommand
	var results [128]C.struct_w2_result
	stopping := false
	l.poll(0, u.wake, unix.POLLIN)
	for !stopping || len(l.dirs) != 0 {
		n := C.w2_ring_wait(u.ring, unsafe.SliceData(l.ops), C.uint(len(l.ops)), &results[0], C.uint(len(results)))
		l.ops = l.ops[:0]
		if n < 0 {
			log.Printf("io_uring enter: %v; closing active flows, using ordinary splice for new flows", unix.Errno(-n))
			for _, d := range l.dirs {
				l.abort(d.flow)
			}
			break
		}
		now := int64(time.Since(ringEpoch))
		for _, cqe := range results[:n] {
			if cqe.id != 0 {
				l.complete(uint64(cqe.id), int(cqe.res), now)
				continue
			}
			u.mu.Lock()
			var b [8]byte
			for {
				if _, err := unix.Read(u.wake, b[:]); err != unix.EINTR {
					break
				}
			}
			batch, u.pending = u.pending, batch[:0]
			stopping = u.closed
			u.mu.Unlock()
			for _, cmd := range batch {
				switch {
				case cmd.flow == nil:
					for _, d := range l.dirs {
						l.abort(d.flow)
					}
				case cmd.cancel:
					l.abort(cmd.flow)
				default:
					l.add(cmd.flow)
				}
			}
			clear(batch)
			if !stopping {
				l.poll(0, u.wake, unix.POLLIN)
			}
		}
		for l.readers.Len() != 0 && l.hasPipe() {
			d := l.readers.Remove(l.readers.Front()).(*ringDir)
			d.waiting = nil
			l.startRead(d)
		}
	}
	C.w2_ring_close(u.ring)
	u.mu.Lock()
	u.closed = true
	for _, cmd := range u.pending {
		if cmd.flow != nil && !cmd.cancel {
			close(cmd.flow.done)
		}
	}
	u.mu.Unlock()
	for _, d := range l.dirs {
		l.finish(d)
	}
	for _, p := range l.free {
		closePipe(p)
	}
}

func (l *ringLoop) add(f *ringFlow) {
	// Reserve a second CQE for each pipe plus the wake poll. Before the
	// first submission ordinary splice is still safe.
	if len(l.dirs)+2+pipeLimit >= 2*ringEntries {
		close(f.done)
		return
	}
	if l.nextID == 0 {
		log.Print("io_uring splice active")
	}
	f.handled = true
	f.remaining = 2
	for i := range f.dirs {
		d := &f.dirs[i]
		l.nextID += 2 // low bit identifies the read in a linked pair
		d.id = l.nextID
		l.dirs[d.id] = d
		l.waitSocket(d)
	}
}

func (l *ringLoop) poll(id uint64, fd, events int) {
	l.ops = append(l.ops, C.struct_w2_op{id: C.uint64_t(id), in: C.int(fd), events: C.ushort(events)})
}

func (l *ringLoop) waitSocket(d *ringDir) {
	d.polling = true
	if d.buffered == 0 {
		l.poll(d.id, d.src, unix.POLLIN)
	} else {
		l.poll(d.id, d.dst, unix.POLLOUT)
	}
}

func (l *ringLoop) write(d *ringDir, size int) {
	l.ops = append(l.ops, C.struct_w2_op{id: C.uint64_t(d.id), in: C.int(d.pipe[0]), out: C.int(d.dst), len: C.uint(size)})
}

// No second read until the destination has accepted the entire first read.
// The two CQEs can arrive in either order; cancellation also waits for both.
func (l *ringLoop) complete(id uint64, n int, now int64) {
	d := l.dirs[id&^1]
	f := d.flow
	if d.paired != 0 {
		d.paired--
		if d.paired != 0 {
			d.first = n
			return
		}
		read, written := d.first, n
		if id&1 != 0 {
			read, written = n, d.first
		}
		if read <= 0 {
			// Empty nonblocking pipe: the linked write has nothing to send.
			n = read
		} else {
			if written < 0 {
				f.last.Store(now)
			}
			d.buffered = read
			n = written
		}
	}
	if f.aborted {
		l.finish(d)
		return
	}
	if n == -int(unix.EAGAIN) || n == -int(unix.EINTR) {
		if d.buffered == 0 && d.pipe != nil {
			l.release(d)
		}
		l.waitSocket(d)
		return
	}
	switch {
	case n < 0:
		l.abort(f)
		l.finish(d)
	case d.polling:
		d.polling = false
		if d.buffered != 0 {
			l.write(d, d.buffered)
		} else if l.readers.Len() == 0 && l.hasPipe() {
			l.startRead(d)
		} else {
			d.waiting = l.readers.PushBack(d)
		}
	case n == 0:
		if d.buffered != 0 || unix.Shutdown(d.dst, unix.SHUT_WR) != nil {
			l.abort(f)
		}
		l.finish(d)
	default:
		f.last.Store(now)
		d.buffered -= n
		if d.buffered > 0 {
			l.write(d, d.buffered)
		} else if n == spliceChunk && l.readers.Len() == 0 {
			// A full transfer may have more data ready. Avoid an extra poll
			// round trip unless another reader needs this pipe.
			l.pair(d)
		} else {
			l.release(d)
			l.waitSocket(d)
		}
	}
}

func (l *ringLoop) hasPipe() bool {
	return len(l.free) != 0 || l.pipes < pipeLimit
}

func (l *ringLoop) startRead(d *ringDir) {
	if n := len(l.free); n > 0 {
		d.pipe, l.free = l.free[n-1], l.free[:n-1]
	} else {
		p := new([2]int)
		if err := unix.Pipe2(p[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
			l.abort(d.flow)
			l.finish(d)
			return
		}
		// Smaller pipes also work when the per-user page limit is hit.
		_, _ = unix.FcntlInt(uintptr(p[0]), unix.F_SETPIPE_SZ, spliceChunk)
		l.pipes++
		d.pipe = p
	}
	l.pair(d)
}

func (l *ringLoop) pair(d *ringDir) {
	// A soft link cancels the write on a short read. Hard-link instead:
	// this pipe is empty and private to d, so even a full-size nonblocking
	// write can transfer at most what the read actually put in the pipe.
	d.paired = 2
	l.ops = append(l.ops, C.struct_w2_op{id: C.uint64_t(d.id | 1), in: C.int(d.src), out: C.int(d.pipe[1]), len: spliceChunk, link: 1})
	l.write(d, spliceChunk)
}

func closePipe(p *[2]int) {
	unix.Close(p[0])
	unix.Close(p[1])
}

func (l *ringLoop) release(d *ringDir) {
	// A canceled read may have produced bytes even if its CQE was ignored.
	if d.flow.aborted || d.buffered != 0 || len(l.free) >= 32 {
		closePipe(d.pipe)
		l.pipes--
	} else {
		l.free = append(l.free, d.pipe)
	}
	d.pipe = nil
}

func (l *ringLoop) finish(d *ringDir) {
	if d.pipe != nil {
		l.release(d)
	}
	delete(l.dirs, d.id)
	d.flow.remaining--
	if d.flow.remaining == 0 {
		close(d.flow.done)
	}
}

func (l *ringLoop) abort(f *ringFlow) {
	if f.aborted || f.remaining == 0 {
		return
	}
	f.aborted = true
	// Shutdown wakes both read and write polls. Keep descriptors pinned
	// until their original CQEs arrive, even when cancellation races EOF.
	for i := range f.dirs {
		unix.Shutdown(f.dirs[i].src, unix.SHUT_RDWR)
	}
	for i := range f.dirs {
		d := &f.dirs[i]
		if d.waiting != nil {
			l.readers.Remove(d.waiting)
			l.finish(d)
		}
	}
}
