//go:build linux && cgo

package kernelexit

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"

	"golang.org/x/sys/unix"
	"tailscale.com/types/key"
)

// TCP_BRUTAL_PARAMS of the tcp-brutal kernel module (HyNetworks/tcp-brutal).
const tcpBrutalParams = 23301

// brutalParams is the module's packed v2 struct: rate (bytes/s), cwnd gain
// in tenths and group id. Connections in one group share the rate.
func brutalParams(rate uint64, gain uint32, group uint64) string {
	var b [20]byte
	binary.LittleEndian.PutUint64(b[0:], rate)
	binary.LittleEndian.PutUint32(b[8:], gain)
	binary.LittleEndian.PutUint64(b[12:], group)
	return string(b[:])
}

// brutalGroup keys a device by node key so its IPv4 and IPv6 flows, exit and
// proxy alike, share one rate. Zero would mean an ungrouped connection.
func brutalGroup(peer key.NodePublic) uint64 {
	raw := peer.Raw32()
	return binary.LittleEndian.Uint64(raw[:8]) | 1
}

// setBrutal applies the device rate to an accepted client socket, which
// inherited brutal from the listener.
//
// The module's destination rules are global, not per network namespace, so a
// locked host rule (e.g. brutalctl add 0.0.0.0/0) also captures these sockets
// and rejects params with EPERM; the rule's rate then governs, as the module
// intends. Other failures fall back to bbr, since brutal without params sends
// at 1 Mbps.
func (n *node) setBrutal(c *net.TCPConn, peer key.NodePublic) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	var setErr error
	raw.Control(func(fd uintptr) {
		setErr = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, tcpBrutalParams, brutalParams(n.cfg.BrutalRate, n.cfg.BrutalGain, brutalGroup(peer)))
		if setErr != nil && !errors.Is(setErr, unix.EPERM) {
			if e := unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr"); e != nil {
				setErr = errors.Join(setErr, fmt.Errorf("bbr fallback: %w", e))
			}
		}
	})
	if setErr == nil || !n.brutalWarned.CompareAndSwap(false, true) {
		return
	}
	if errors.Is(setErr, unix.EPERM) {
		log.Printf("brutal params: a locked host brutalctl rule covers %v; its rate applies (add a more specific nolock rule, e.g. brutalctl add 100.64.0.0/10 <mbps> nolock noroute, for per-device rates)", c.RemoteAddr())
		return
	}
	log.Printf("brutal params (tcp-brutal v2 required): %v; using bbr for affected connections", setErr)
}
