//go:build linux && cgo

package kernelexit

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"tailscale.com/types/ipproto"
	"warp2tailscale/internal/exit"
)

type tuple struct{ src, dst netip.AddrPort }
type association struct {
	upstream net.Conn
	reply    net.PacketConn
}

func (a *association) close() { a.upstream.Close(); a.reply.Close() }

func (n *node) startDatagrams() error {
	for _, v6 := range []bool{false, true} {
		if v6 && !n.dev.v6 {
			continue
		}
		nat := n.nat != nil && (!v6 || n.nat.six)
		if nat && (!n.cfg.BlockQUIC || n.cfg.DNSOnly) {
			continue
		}
		addr := netip.IPv4Unspecified()
		if v6 {
			addr = netip.IPv6Unspecified()
		}
		pc, err := n.udpSocket(netip.AddrPortFrom(addr, 15002), true)
		if err != nil {
			return err
		}
		context.AfterFunc(n.ctx, func() { pc.Close() })
		go n.readUDP(pc)
		if n.cfg.ICMP && !nat {
			if err := n.startEcho(v6); err != nil {
				return err
			}
		}
	}
	context.AfterFunc(n.ctx, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, a := range n.udp {
			a.close()
		}
	})
	return nil
}

// A wildcard listener obtains the original destination via ancillary data.
// Each return socket binds the remote address in the isolated namespace.
func (n *node) udpSocket(addr netip.AddrPort, receive bool) (*net.UDPConn, error) {
	network, level, transparent, orig := "udp4", unix.SOL_IP, unix.IP_TRANSPARENT, unix.IP_RECVORIGDSTADDR
	if addr.Addr().Is6() {
		network, level, transparent, orig = "udp6", unix.SOL_IPV6, unix.IPV6_TRANSPARENT, unix.IPV6_RECVORIGDSTADDR
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var e error
		err := c.Control(func(fd uintptr) {
			if e = unix.SetsockoptInt(int(fd), level, transparent, 1); e != nil {
				return
			}
			if e = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
				return
			}
			if receive {
				e = unix.SetsockoptInt(int(fd), level, orig, 1)
			}
		})
		if err != nil {
			return err
		}
		return e
	}}
	var pc net.PacketConn
	err := n.dev.inside(func() error {
		var e error
		pc, e = lc.ListenPacket(n.ctx, network, addr.String())
		return e
	})
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func originalDestination(oob []byte) netip.AddrPort {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err == nil {
		for i := range messages {
			sa, err := unix.ParseOrigDstAddr(&messages[i])
			if err != nil {
				continue
			}
			switch a := sa.(type) {
			case *unix.SockaddrInet4:
				return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
			case *unix.SockaddrInet6:
				return netip.AddrPortFrom(netip.AddrFrom16(a.Addr), uint16(a.Port))
			}
		}
	}
	return netip.AddrPort{}
}

func (n *node) readUDP(pc *net.UDPConn) {
	var buf [65535]byte
	var oob [256]byte
	for {
		size, m, flags, src, err := pc.ReadMsgUDPAddrPort(buf[:], oob[:])
		if err != nil {
			n.fail(err)
			return
		}
		if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			continue
		}
		dst := originalDestination(oob[:m])
		if !dst.IsValid() || n.cfg.DNSOnly && dst.Port() != 53 || n.cfg.BlockQUIC && dst.Port() == 443 && exit.IsQUICClientLongHeader(buf[:size]) {
			continue
		}
		a := n.getAssociation(tuple{src, dst})
		if a != nil {
			a.upstream.SetDeadline(time.Now().Add(30 * time.Second))
			if _, err := a.upstream.Write(buf[:size]); err != nil {
				a.close()
			}
		}
	}
}

func (n *node) getAssociation(k tuple) *association {
	n.mu.Lock()
	a := n.udp[k]
	s := n.state.Load()
	full := len(n.udp) >= 4096
	n.mu.Unlock()
	if a != nil {
		return a
	}
	if full || !s.permits(k.src.Addr(), k.dst, ipproto.UDP) {
		return nil
	}
	up, err := exit.DialDirectUDP(n.ctx, k.dst)
	if err != nil {
		return nil
	}
	reply, err := n.udpSocket(k.dst, false)
	if err != nil {
		up.Close()
		return nil
	}
	a = &association{up, reply}
	n.mu.Lock()
	defer n.mu.Unlock()
	cur := n.state.Load()
	if n.ctx.Err() != nil || len(n.udp) >= 4096 || !cur.permits(k.src.Addr(), k.dst, ipproto.UDP) || cur.peers[k.src.Addr()] != s.peers[k.src.Addr()] {
		a.close()
		return nil
	}
	n.udp[k] = a
	go n.udpReplies(k, a)
	return a
}

func (n *node) udpReplies(k tuple, a *association) {
	defer func() {
		a.close()
		n.mu.Lock()
		if n.udp[k] == a {
			delete(n.udp, k)
		}
		n.mu.Unlock()
	}()
	dst := net.UDPAddrFromAddrPort(k.src)
	buf := make([]byte, 65535)
	for {
		size, err := a.upstream.Read(buf)
		if err != nil {
			return
		}
		a.upstream.SetDeadline(time.Now().Add(30 * time.Second))
		a.reply.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := a.reply.WriteTo(buf[:size], dst); err != nil {
			return
		}
	}
}
