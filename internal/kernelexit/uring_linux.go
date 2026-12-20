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

	"golang.org/x/sys/unix"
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
	pipe     *relayPipe
	volume   int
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
	ra, err := a.SyscallConn()
	if err != nil {
		return false
	}
	rb, err := b.SyscallConn()
	if err != nil {
		return false
	}
	var handled bool
	ra.Control(func(afd uintptr) {
		rb.Control(func(bfd uintptr) {
			f := &ringFlow{done: make(chan struct{})}
			f.dirs[0] = ringDir{src: int(afd), dst: int(bfd), flow: f}
			f.dirs[1] = ringDir{src: int(bfd), dst: int(afd), flow: f}
			f.last.Store(int64(time.Since(ringEpoch)))
			if ctx.Err() != nil {
				handled = true
				return
			}
			if !u.post(ringCommand{flow: f}) {
				return
			}
			timer := time.NewTimer(idle)
			defer timer.Stop()
			for {
				select {
				case <-f.done:
					handled = f.handled
					return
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
				return
			}
		})
	})
	return handled
}

type ringLoop struct {
	q       ringQueue
	dirs    [dirLimit + 1]*ringDir // slot zero is the control eventfd
	slots   [dirLimit]uint16
	active  int
	started bool
	pool    pipePool
	readers list.List // directions waiting for a pipe, FIFO
}

func (u *uringRelay) loop() {
	// Keep task-work and the io-wq worker pool on a single submitter.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(u.done)
	defer unix.Close(u.wake)
	l := ringLoop{q: mappedQueue(u.ring)}
	for i := range l.slots {
		l.slots[i] = uint16(i + 1)
	}
	var batch []ringCommand
	stopping := false
	l.q.poll(0, u.wake, unix.POLLIN)
	for !stopping || l.active != 0 {
		tail, err := l.q.enter()
		if err != nil {
			log.Printf("io_uring enter: %v; closing active flows, using ordinary splice for new flows", err)
			l.abortAll()
			break
		}
		now := int64(time.Since(ringEpoch))
		for l.q.cqHead != tail {
			cqe := &l.q.cq[l.q.cqHead&uint32(len(l.q.cq)-1)]
			l.q.cqHead++
			if cqe.user_data != 0 {
				l.complete(uint64(cqe.user_data), int(cqe.res), now)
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
					l.abortAll()
				case cmd.cancel:
					l.abort(cmd.flow)
				default:
					l.add(cmd.flow)
				}
			}
			clear(batch)
			if !stopping {
				l.q.poll(0, u.wake, unix.POLLIN)
			}
		}
		for l.readers.Len() != 0 && l.pool.available() {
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
	for _, d := range &l.dirs {
		if d != nil {
			l.finish(d)
		}
	}
	l.pool.close()
}

func (l *ringLoop) abortAll() {
	for _, d := range &l.dirs {
		if d != nil {
			l.abort(d.flow)
		}
	}
}

func (l *ringLoop) add(f *ringFlow) {
	// Before the first submission ordinary splice is still safe.
	if l.active+2 > dirLimit {
		close(f.done)
		return
	}
	if !l.started {
		l.started = true
		log.Print("io_uring splice active")
	}
	f.handled = true
	f.remaining = 2
	for i := range f.dirs {
		d := &f.dirs[i]
		slot := l.slots[l.active]
		l.active++
		d.id = uint64(slot) << 1 // low bit identifies the read in a linked pair
		l.dirs[slot] = d
	}
	for i := range f.dirs {
		l.read(&f.dirs[i])
	}
}

func (l *ringLoop) waitSocket(d *ringDir) {
	d.polling = true
	if d.buffered == 0 {
		l.q.poll(d.id, d.src, unix.POLLIN)
	} else {
		l.q.poll(d.id, d.dst, unix.POLLOUT)
	}
}

func (l *ringLoop) write(d *ringDir, size int) {
	l.q.splice(d.id, d.pipe.fd[0], d.dst, size, false)
}

// No second read until the destination has accepted the entire first read.
// The two CQEs can arrive in either order; cancellation also waits for both.
func (l *ringLoop) complete(id uint64, n int, now int64) {
	d := l.dirs[id>>1]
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
			d.volume += read
			n = written
		}
	}
	if f.aborted {
		l.finish(d)
		return
	}
	switch {
	case n == -int(unix.EAGAIN):
		if d.buffered == 0 && d.pipe != nil {
			l.release(d)
		}
		l.waitSocket(d)
	case n < 0 && n != -int(unix.EINTR):
		l.abort(f)
		l.finish(d)
	case d.polling || n == -int(unix.EINTR):
		d.polling = false
		if d.buffered != 0 {
			l.write(d, d.buffered)
		} else if d.pipe != nil {
			l.pair(d)
		} else {
			l.read(d)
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
		} else if l.readers.Len() != 0 {
			// Yield the empty pipe to older readers, even on a busy stream.
			l.release(d)
			l.read(d)
		} else {
			// A short read may only mean the pipe ran out of page slots.
			// Keep it hot until the socket actually returns EAGAIN.
			if d.volume >= d.pipe.size {
				l.pool.grow(d.pipe)
				d.volume = 0
			}
			l.pair(d)
		}
	}
}

func (l *ringLoop) read(d *ringDir) {
	if l.readers.Len() != 0 || !l.pool.available() {
		d.waiting = l.readers.PushBack(d)
		return
	}
	l.startRead(d)
}

func (l *ringLoop) startRead(d *ringDir) {
	p, err := l.pool.get()
	if err != nil {
		l.abort(d.flow)
		l.finish(d)
		return
	}
	d.pipe = p
	l.pair(d)
}

func (l *ringLoop) pair(d *ringDir) {
	// A soft link cancels the write on a short read. This empty, private
	// pipe ensures a nonblocking hard-linked write can only send that read.
	d.paired = 2
	l.q.splice(d.id|1, d.src, d.pipe.fd[1], d.pipe.size, true)
	l.write(d, d.pipe.size)
}

func (l *ringLoop) release(d *ringDir) {
	// An aborted read may have produced bytes even if its CQE was ignored.
	l.pool.put(d.pipe, d.flow.aborted || d.buffered != 0)
	d.pipe = nil
	d.volume = 0
}

func (l *ringLoop) finish(d *ringDir) {
	if d.pipe != nil {
		l.release(d)
	}
	// All original completions have arrived, including both halves of a
	// linked pair, so the slot is now safe to reuse without a generation.
	slot := d.id >> 1
	l.dirs[slot] = nil
	l.active--
	l.slots[l.active] = uint16(slot)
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
