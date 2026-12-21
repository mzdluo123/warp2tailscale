//go:build linux && cgo

package kernelexit

import (
	"container/list"
	"context"
	"encoding/binary"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Only the loop touches the ring, the pipe pool and the direction state.
// Control messages share a single eventfd; payload never passes through Go.
type uringRelay struct {
	q       *ringQueue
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
	flow      *ringFlow
	id        uint64
	src, dst  int
	waiting   *list.Element
	pipe      *relayPipe
	volume    int
	buffered  int
	readyNext *ringDir
	readLimit int // zero until the first blocked write
}

func newUringRelay() (*uringRelay, error) {
	q, err := openRingQueue()
	if err != nil {
		return nil, err
	}
	wake, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		q.close()
		return nil, err
	}
	u := &uringRelay{q: q, wake: wake, done: make(chan struct{})}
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

// Keep both descriptors pinned until the loop has retired both directions
// and consumed any pending poll completions, even on concurrent Close.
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
	q                    *ringQueue
	dirs                 [dirLimit + 1]*ringDir // slot zero is the control eventfd
	slots                [dirLimit]uint16
	active               int
	started              bool
	pool                 pipePool
	readers              list.List // directions waiting for a pipe, FIFO
	readyHead, readyTail *ringDir
}

func (u *uringRelay) loop() {
	defer close(u.done)
	defer unix.Close(u.wake)
	l := ringLoop{q: u.q}
	for i := range l.slots {
		l.slots[i] = uint16(i + 1)
	}
	var batch []ringCommand
	stopping := false
	l.q.poll(0, u.wake, unix.POLLIN)
	for !stopping || l.active != 0 {
		tail, err := l.q.enter(l.readyHead == nil)
		if err != nil {
			log.Printf("io_uring enter: %v; closing active flows, using ordinary splice for new flows", err)
			l.abortAll()
			break
		}
		for l.q.cqHead != tail {
			cqe := &l.q.cq[l.q.cqHead&uint32(len(l.q.cq)-1)]
			l.q.cqHead++
			if cqe.user_data != 0 {
				d := l.dirs[cqe.user_data]
				// A submitter thread can exit while this goroutine runs
				// elsewhere. A canceled poll transfers no data: retry I/O.
				if cqe.res < 0 && int(cqe.res) != -int(unix.EINTR) && int(cqe.res) != -int(unix.ECANCELED) {
					l.abort(d.flow)
				}
				l.ready(d)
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
		l.runReady()
	}
	l.q.close()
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
	// No bytes have moved yet, so ordinary splice is still safe.
	if l.active+2 > dirLimit {
		close(f.done)
		return
	}
	if !l.started {
		l.started = true
		log.Print("io_uring splice active (poll only, nonblocking splice)")
	}
	f.handled = true
	f.remaining = 2
	for i := range f.dirs {
		d := &f.dirs[i]
		slot := l.slots[l.active]
		l.active++
		d.id = uint64(slot)
		l.dirs[slot] = d
		l.ready(d)
	}
}

// A live direction is either runnable, queued for a pipe, or waiting for a
// single poll completion. Only the loop moves it between those states.
func (l *ringLoop) ready(d *ringDir) {
	if l.readyTail == nil {
		l.readyHead = d
	} else {
		l.readyTail.readyNext = d
	}
	l.readyTail = d
}

func (l *ringLoop) runReady() {
	// Give at most 32 directions one turn each before checking for new
	// events. Stop at the old tail even if a busy stream requeues itself.
	last := l.readyTail
	for range 32 {
		d := l.readyHead
		if d == nil {
			break
		}
		l.readyHead, d.readyNext = d.readyNext, nil
		if l.readyHead == nil {
			l.readyTail = nil
		}
		if d.flow.aborted {
			l.finish(d)
		} else if d.pipe == nil && (l.readers.Len() != 0 || !l.pool.available()) {
			d.waiting = l.readers.PushBack(d)
		} else {
			l.pump(d)
		}
		if d == last {
			break
		}
	}
	for l.readers.Len() != 0 && l.pool.available() {
		d := l.readers.Remove(l.readers.Front()).(*ringDir)
		d.waiting = nil
		if l.acquire(d) {
			l.ready(d)
		}
	}
}

func (l *ringLoop) acquire(d *ringDir) bool {
	p, err := l.pool.get()
	if err != nil {
		l.abort(d.flow)
		l.finish(d)
		return false
	}
	d.pipe = p
	return true
}

// Splice directly on nonblocking TCP sockets and pipes. The pipe is empty
// for every read and nonempty for every write, so EAGAIN always identifies
// the socket to poll. A short write must drain before another read.
func (l *ringLoop) pump(d *ringDir) {
	if d.pipe == nil && !l.acquire(d) {
		return
	}
	written := 0
	for {
		reading := d.buffered == 0
		in, out, size := d.src, d.pipe.fd[1], d.pipe.size
		if !reading {
			in, out, size = d.pipe.fd[0], d.dst, d.buffered
		} else if d.readLimit != 0 {
			size = min(size, d.readLimit)
		}
		n, err := unix.Splice(in, nil, out, nil, size, unix.SPLICE_F_NONBLOCK)
		switch {
		case err == unix.EINTR:
			continue
		case err == unix.EAGAIN:
			if reading {
				l.release(d)
				l.q.poll(d.id, d.src, unix.POLLIN)
			} else {
				if d.readLimit == 0 {
					d.readLimit = readAheadLimit(d.src, d.dst)
				}
				l.q.poll(d.id, d.dst, unix.POLLOUT)
			}
			return
		case err != nil || n == 0:
			if err != nil || !reading || unix.Shutdown(d.dst, unix.SHUT_WR) != nil {
				l.abort(d.flow)
			}
			l.finish(d)
			return
		}
		d.flow.last.Store(int64(time.Since(ringEpoch)))
		if reading {
			d.buffered = int(n)
			d.volume += int(n)
			continue
		}
		d.buffered -= int(n)
		written += int(n)
		if d.buffered != 0 {
			continue
		}
		if l.readers.Len() != 0 {
			l.release(d)
			d.waiting = l.readers.PushBack(d)
			return
		}
		if d.volume >= d.pipe.size {
			if d.readLimit == 0 || d.pipe.size < d.readLimit {
				l.pool.grow(d.pipe)
			}
			d.volume = 0
		}
		if written >= maxPipe {
			l.ready(d)
			return
		}
	}
}

// Probe once, only on write backpressure. Keep the full pipe for nearby
// consumers. For distant ones bound read-ahead and unsent data, not the TCP
// send buffer: it also holds unacknowledged bytes needed for retransmission.
func readAheadLimit(src, dst int) int {
	const batch = 256 << 10
	peer, err := unix.GetsockoptTCPInfo(dst, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil || peer.Rtt < 10_000 { // TCP_INFO RTTs are in microseconds
		return maxPipe
	}
	// POLLOUT fires below half the low-water mark, leaving a batch of
	// headroom. Respect explicit socket settings. Tuning is best effort.
	if low, err := unix.GetsockoptInt(dst, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT); err == nil && low == 0 {
		unix.SetsockoptInt(dst, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 2*batch)
	}

	// SO_RCVBUF locks Linux receive autotuning. Only shrink an already
	// enlarged window on the short leg; never cap a long-haul producer.
	producer, err := unix.GetsockoptTCPInfo(src, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err == nil && producer.Rtt > 0 && producer.Rtt <= 1_000 {
		// Linux doubles the requested size for socket accounting.
		if size, err := unix.GetsockoptInt(src, unix.SOL_SOCKET, unix.SO_RCVBUF); err == nil && size > 2*batch {
			unix.SetsockoptInt(src, unix.SOL_SOCKET, unix.SO_RCVBUF, batch)
		}
	}
	return batch
}

func (l *ringLoop) release(d *ringDir) {
	l.pool.put(d.pipe, d.buffered != 0)
	d.pipe = nil
	d.volume = 0
}

func (l *ringLoop) finish(d *ringDir) {
	if d.pipe != nil {
		l.release(d)
	}
	// No outstanding poll can still refer to this slot.
	slot := d.id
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
