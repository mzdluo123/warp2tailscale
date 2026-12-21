//go:build linux && cgo

package kernelexit

// #include "uring.h"
import "C"

import (
	"os"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// One outstanding readiness poll per direction, plus the wake eventfd.
const (
	ringEntries = 8192
	dirLimit    = ringEntries - 2
)

type ringQueue struct {
	sq             []C.struct_w2_sqe
	cq             []C.struct_io_uring_cqe
	sqTail, cqHead uint32
	ring           *C.struct_w2_ring
	file           *os.File
	poller         syscall.RawConn
	readable       func(uintptr) bool
}

func openRingQueue() (*ringQueue, error) {
	r, err := C.w2_ring_open(ringEntries)
	if r == nil {
		return nil, err
	}
	q := &ringQueue{
		ring: r, file: os.NewFile(uintptr(r.fd), "io_uring"),
		sq: unsafe.Slice(r.sqes, r.sq_entries),
		cq: unsafe.Slice(r.cqes, r.cq_entries),
	}
	// NewFile can silently fall back to blocking I/O if epoll registration
	// fails. Detect that before a TCP stream is handed to the loop.
	if err := q.file.SetReadDeadline(time.Time{}); err != nil {
		q.close()
		return nil, err
	}
	q.poller, err = q.file.SyscallConn()
	if err != nil {
		q.close()
		return nil, err
	}
	q.readable = func(uintptr) bool { return q.tail() != q.cqHead }
	return q, nil
}

func (q *ringQueue) close() {
	C.w2_ring_free(q.ring)
	q.file.Close()
}

func (q *ringQueue) poll(id uint64, fd, events int) {
	i := q.sqTail & uint32(len(q.sq)-1)
	q.sq[i] = C.struct_w2_sqe{
		opcode: C.IORING_OP_POLL_ADD, fd: C.int32_t(fd),
		poll_events: C.uint16_t(events), user_data: C.uint64_t(id),
	}
	q.sqTail++
}

func (q *ringQueue) tail() uint32 {
	return atomic.LoadUint32((*uint32)(unsafe.Pointer(q.ring.cq_tail)))
}

// Publish polls without blocking an OS thread. Only park the goroutine if
// the ready queue and CQ are both empty. RawConn.Read rechecks after arming.
func (q *ringQueue) enter(wait bool) (uint32, error) {
	r := q.ring
	atomic.StoreUint32((*uint32)(unsafe.Pointer(r.cq_head)), q.cqHead)
	atomic.StoreUint32((*uint32)(unsafe.Pointer(r.sq_tail)), q.sqTail)
	for {
		pending := q.sqTail - atomic.LoadUint32((*uint32)(unsafe.Pointer(r.sq_head)))
		if pending == 0 {
			break
		}
		_, _, err := unix.Syscall6(unix.SYS_IO_URING_ENTER, uintptr(r.fd), uintptr(pending), 0, 0, 0, 0)
		if err != 0 && err != unix.EINTR {
			return 0, err
		}
	}
	if wait && q.tail() == q.cqHead {
		if err := q.poller.Read(q.readable); err != nil {
			return 0, err
		}
	}
	return q.tail(), nil
}
