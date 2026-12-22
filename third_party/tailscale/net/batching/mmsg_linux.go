// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// mmsgConn batches i/o on a UDP socket like golang.org/x/net/ipv4.PacketConn
// and ipv6.PacketConn, but with raw system calls.
//
// The socket is nonblocking, so neither call sleeps in the kernel. Telling the
// Go scheduler about them anyway is expensive on a paced sender, which goes
// idle between batches: the first ordinary system call after an idle period
// wakes the runtime's monitor thread, which then polls every 20 µs, and a call
// that outlasts one poll loses its P to another thread. On a single slow core
// this costs more than encrypting the packets.
type mmsgConn struct {
	pc  *net.UDPConn
	rc  syscall.RawConn
	ops sync.Pool // of *mmsgOp

	// The following belong to ReadBatch, which must not run concurrently.
	// Message addresses are valid until the next call.
	readAddrs []net.UDPAddr
	zones     map[uint32]string
}

func newMmsgConn(pc *net.UDPConn) (*mmsgConn, error) {
	rc, err := pc.SyscallConn()
	if err != nil {
		return nil, err
	}
	c := &mmsgConn{pc: pc, rc: rc}
	c.ops.New = func() any {
		op := new(mmsgOp)
		op.fn = op.run
		return op
	}
	return c, nil
}

type mmsghdr struct {
	hdr unix.Msghdr
	n   uint32
}

// mmsgOp holds the kernel structures for one call. fn is op.run, bound once so
// that passing it to RawConn does not allocate.
type mmsgOp struct {
	trap  uintptr
	hdrs  []mmsghdr
	iovs  []unix.Iovec
	names []unix.RawSockaddrInet6 // large enough for either family
	fn    func(fd uintptr) bool
	n     int
	errno syscall.Errno
}

func (op *mmsgOp) run(fd uintptr) bool {
	n, _, errno := syscall.RawSyscall6(op.trap, fd, uintptr(unsafe.Pointer(&op.hdrs[0])), uintptr(len(op.hdrs)), unix.MSG_DONTWAIT, 0, 0)
	op.n, op.errno = int(n), errno
	return errno != syscall.EAGAIN
}

func (c *mmsgConn) getOp(trap uintptr, msgs []ipv6.Message) *mmsgOp {
	op := c.ops.Get().(*mmsgOp)
	op.trap, op.n, op.errno = trap, 0, 0
	iovs := 0
	for i := range msgs {
		iovs += len(msgs[i].Buffers)
	}
	if cap(op.hdrs) < len(msgs) {
		op.hdrs = make([]mmsghdr, len(msgs))
		op.names = make([]unix.RawSockaddrInet6, len(msgs))
	}
	if cap(op.iovs) < iovs {
		op.iovs = make([]unix.Iovec, iovs)
	}
	op.hdrs, op.names, op.iovs = op.hdrs[:len(msgs)], op.names[:len(msgs)], op.iovs[:iovs]
	rest := op.iovs
	for i := range msgs {
		m, h := &msgs[i], &op.hdrs[i].hdr
		for j, b := range m.Buffers {
			if len(b) > 0 {
				rest[j].Base = &b[0]
				rest[j].SetLen(len(b))
			}
		}
		if len(m.Buffers) > 0 {
			h.Iov = &rest[0]
			h.SetIovlen(len(m.Buffers))
			rest = rest[len(m.Buffers):]
		}
		if len(m.OOB) > 0 {
			h.Control = &m.OOB[0]
			h.SetControllen(len(m.OOB))
		}
		h.Name = (*byte)(unsafe.Pointer(&op.names[i]))
	}
	return op
}

// putOp drops every reference to packet memory before reuse.
func (c *mmsgConn) putOp(op *mmsgOp) {
	clear(op.hdrs)
	clear(op.iovs)
	clear(op.names)
	c.ops.Put(op)
}

func (c *mmsgConn) opError(op, call string, err error, errno syscall.Errno) error {
	if err == nil {
		if errno == 0 {
			return nil
		}
		err = os.NewSyscallError(call, errno)
	}
	return &net.OpError{Op: op, Net: "udp", Source: c.pc.LocalAddr(), Err: err}
}

func (c *mmsgConn) ReadBatch(msgs []ipv6.Message, _ int) (int, error) {
	if len(msgs) == 0 {
		return 0, nil
	}
	op := c.getOp(unix.SYS_RECVMMSG, msgs)
	defer c.putOp(op)
	for i := range op.hdrs {
		op.hdrs[i].hdr.Namelen = unix.SizeofSockaddrInet6
	}
	err := c.rc.Read(op.fn)
	if err := c.opError("read", "recvmmsg", err, op.errno); err != nil {
		return 0, err
	}
	if len(c.readAddrs) < op.n {
		c.readAddrs = make([]net.UDPAddr, len(msgs))
	}
	for i := range op.n {
		h := &op.hdrs[i]
		msgs[i].N = int(h.n)
		msgs[i].NN = int(h.hdr.Controllen)
		msgs[i].Flags = int(h.hdr.Flags)
		msgs[i].Addr = c.readAddr(&c.readAddrs[i], &op.names[i])
	}
	return op.n, nil
}

func (c *mmsgConn) readAddr(a *net.UDPAddr, name *unix.RawSockaddrInet6) *net.UDPAddr {
	a.Zone = ""
	if name.Family == unix.AF_INET {
		sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(name))
		a.IP = append(a.IP[:0], sa.Addr[:]...)
	} else {
		a.IP = append(a.IP[:0], name.Addr[:]...)
		if name.Scope_id != 0 {
			a.Zone = c.zone(name.Scope_id)
		}
	}
	// The port has the same offset in both families, in network byte order.
	a.Port = int(binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&name.Port))[:]))
	return a
}

func (c *mmsgConn) zone(index uint32) string {
	name, ok := c.zones[index]
	if !ok {
		name = strconv.Itoa(int(index))
		if ifi, err := net.InterfaceByIndex(int(index)); err == nil {
			name = ifi.Name
		}
		if c.zones == nil {
			c.zones = make(map[uint32]string)
		}
		c.zones[index] = name
	}
	return name
}

func (c *mmsgConn) WriteBatch(msgs []ipv6.Message, _ int) (int, error) {
	if len(msgs) == 0 {
		return 0, nil
	}
	op := c.getOp(unix.SYS_SENDMMSG, msgs)
	defer c.putOp(op)
	for i := range msgs {
		n, err := putSockaddr(&op.names[i], msgs[i].Addr.(*net.UDPAddr))
		if err != nil {
			return 0, c.opError("write", "", err, 0)
		}
		op.hdrs[i].hdr.Namelen = n
	}
	err := c.rc.Write(op.fn)
	if err := c.opError("write", "sendmmsg", err, op.errno); err != nil {
		return 0, err
	}
	return op.n, nil
}

func putSockaddr(name *unix.RawSockaddrInet6, a *net.UDPAddr) (uint32, error) {
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&name.Port))[:], uint16(a.Port))
	if ip4 := a.IP.To4(); ip4 != nil {
		sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(name))
		sa.Family = unix.AF_INET
		copy(sa.Addr[:], ip4)
		return unix.SizeofSockaddrInet4, nil
	}
	name.Family = unix.AF_INET6
	copy(name.Addr[:], a.IP)
	if a.Zone != "" {
		index, err := strconv.ParseUint(a.Zone, 10, 32)
		if err != nil {
			ifi, err := net.InterfaceByName(a.Zone)
			if err != nil {
				return 0, err
			}
			index = uint64(ifi.Index)
		}
		name.Scope_id = uint32(index)
	}
	return unix.SizeofSockaddrInet6, nil
}
