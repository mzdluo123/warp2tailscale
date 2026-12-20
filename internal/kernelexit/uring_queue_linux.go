//go:build linux && cgo

package kernelexit

// #include "uring.h"
import "C"

import (
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The single submitter owns sqTail and cqHead. Each live direction can
// produce one request, plus a second for each private pipe, plus the wake
// poll. Even a full batch therefore fits without splitting a linked pair.
const (
	ringEntries = 8192
	dirLimit    = ringEntries - pipeLimit - 2
)

type ringQueue struct {
	sq             []C.struct_w2_sqe
	cq             []C.struct_io_uring_cqe
	sqTail, cqHead uint32
	ring           *C.struct_w2_ring
}

func mappedQueue(r *C.struct_w2_ring) ringQueue {
	return ringQueue{ring: r, sq: unsafe.Slice(r.sqes, r.sq_entries), cq: unsafe.Slice(r.cqes, r.cq_entries)}
}

func (q *ringQueue) next() *C.struct_w2_sqe {
	i := q.sqTail & uint32(len(q.sq)-1)
	q.sqTail++
	return &q.sq[i]
}

func (q *ringQueue) poll(id uint64, fd, events int) {
	s := q.next()
	*s = C.struct_w2_sqe{opcode: C.IORING_OP_POLL_ADD, fd: C.int32_t(fd), user_data: C.uint64_t(id)}
	// poll_events is the native 16-bit member of the splice_flags union.
	*(*uint16)(unsafe.Pointer(&s.splice_flags)) = uint16(events)
}

func (q *ringQueue) splice(id uint64, in, out, size int, link bool) {
	s := q.next()
	*s = C.struct_w2_sqe{opcode: C.IORING_OP_SPLICE, fd: C.int32_t(out), splice_fd_in: C.int32_t(in),
		off: ^C.uint64_t(0), splice_off_in: ^C.uint64_t(0), len: C.uint32_t(size),
		splice_flags: unix.SPLICE_F_NONBLOCK, user_data: C.uint64_t(id)}
	if link {
		s.flags = C.IOSQE_IO_HARDLINK
	}
}

// Publish the whole batch and acquire all ready CQEs in place. There are no
// cgo calls or intermediate result buffers on the data path. Recheck the SQ
// head on short submission or EINTR: the kernel may have consumed a prefix.
func (q *ringQueue) enter() (uint32, error) {
	r := q.ring
	atomic.StoreUint32((*uint32)(unsafe.Pointer(r.cq_head)), q.cqHead)
	atomic.StoreUint32((*uint32)(unsafe.Pointer(r.sq_tail)), q.sqTail)
	for {
		pending := q.sqTail - atomic.LoadUint32((*uint32)(unsafe.Pointer(r.sq_head)))
		if pending == 0 {
			tail := atomic.LoadUint32((*uint32)(unsafe.Pointer(r.cq_tail)))
			if tail != q.cqHead {
				return tail, nil
			}
		}
		_, _, err := unix.Syscall6(unix.SYS_IO_URING_ENTER, uintptr(r.fd), uintptr(pending), 1, C.IORING_ENTER_GETEVENTS, 0, 0)
		if err != 0 && err != unix.EINTR {
			return 0, err
		}
	}
}
