//go:build linux && cgo

package kernelexit

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"tailscale.com/types/ipproto"
	"warp2tailscale/internal/exit"
)

func (n *node) startEcho(v6 bool) error {
	network, level, opt, proto := "ip4:icmp", unix.SOL_IP, unix.IP_TRANSPARENT, ipproto.ICMPv4
	request, response := byte(8), byte(0)
	if v6 {
		network, level, opt, proto = "ip6:ipv6-icmp", unix.SOL_IPV6, unix.IPV6_TRANSPARENT, ipproto.ICMPv6
		request, response = 128, 129
	}
	if err := exit.CheckPing(v6); err != nil {
		return err
	}
	var c *net.IPConn
	if err := n.dev.inside(func() error {
		var err error
		c, err = net.ListenIP(network, nil)
		return err
	}); err != nil {
		return err
	}
	context.AfterFunc(n.ctx, func() { c.Close() })
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	if err = raw.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), level, opt, 1) }); err != nil {
		return err
	}
	if setErr != nil {
		return setErr
	}
	var pc4 *ipv4.PacketConn
	var pc6 *ipv6.PacketConn
	if v6 {
		pc6 = ipv6.NewPacketConn(c)
		err = pc6.SetControlMessage(ipv6.FlagDst, true)
	} else {
		pc4 = ipv4.NewPacketConn(c)
		err = pc4.SetControlMessage(ipv4.FlagDst, true)
	}
	if err != nil {
		return err
	}
	slots := make(chan struct{}, 32)
	go func() {
		buf := make([]byte, 65535)
		for {
			var dstIP net.IP
			var from net.Addr
			var size int
			var e error
			if v6 {
				var cm *ipv6.ControlMessage
				size, cm, from, e = pc6.ReadFrom(buf)
				if cm != nil {
					dstIP = cm.Dst
				}
			} else {
				var cm *ipv4.ControlMessage
				size, cm, from, e = pc4.ReadFrom(buf)
				if cm != nil {
					dstIP = cm.Dst
				}
			}
			if e != nil {
				n.fail(e)
				return
			}
			if size < 8 || buf[0] != request || buf[1] != 0 {
				continue
			}
			ip, ok := netip.AddrFromSlice(dstIP)
			if !ok {
				continue
			}
			dst := netip.AddrPortFrom(ip.Unmap(), 1)
			addr := from.(*net.IPAddr)
			src, _ := netip.AddrFromSlice(addr.IP)
			src = src.Unmap()
			var initial uint16
			if v6 {
				// Sum the IPv6 pseudo-header, including length and Next Header.
				initial = checksum.Checksum(src.AsSlice(), uint16(size))
				initial = checksum.Checksum(dst.Addr().AsSlice(), initial)
				initial = checksum.Checksum([]byte{0, byte(proto)}, initial)
			}
			if checksum.Checksum(buf[:size], initial) != 0xffff {
				continue
			}
			s := n.state.Load()
			if !s.permits(src, dst, proto) {
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				continue
			}
			reply := append([]byte(nil), buf[:size]...)
			go func() {
				defer func() { <-slots }()
				if !s.local[dst.Addr()] && exit.PingDirect(n.ctx, dst.Addr(), int(binary.BigEndian.Uint16(reply[6:8])), reply[8:]) != nil {
					return
				}
				cur := n.state.Load()
				if !cur.permits(src, dst, proto) || cur.peers[src] != s.peers[src] {
					return
				}
				reply[0], reply[2], reply[3] = response, 0, 0
				if v6 {
					// The kernel computes the ICMPv6 pseudo-header checksum.
					pc6.WriteTo(reply, &ipv6.ControlMessage{Src: dstIP}, addr)
				} else {
					binary.BigEndian.PutUint16(reply[2:4], ^checksum.Checksum(reply, 0))
					pc4.WriteTo(reply, &ipv4.ControlMessage{Src: dstIP}, addr)
				}
			}()
		}
	}()
	return nil
}
