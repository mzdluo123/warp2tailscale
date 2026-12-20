//go:build linux && cgo

package kernelexit

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"

	"golang.org/x/net/bpf"
	"golang.org/x/net/ipv4"
	"tailscale.com/disco"
	"tailscale.com/types/key"
)

// The WireGuard socket owns the UDP port. Only copy IPv4 discovery packets
// to userspace. The filter sees the IP header; ReadFromIP strips it.
func (n *node) startDisco(ep netip.AddrPort, dk key.DiscoPrivate) error {
	c, err := net.ListenIP("ip4:udp", &net.IPAddr{IP: net.IP(ep.Addr().AsSlice())})
	if err != nil {
		return err
	}
	context.AfterFunc(n.ctx, func() { c.Close() })
	ins, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadMemShift{Off: 0},
		bpf.LoadIndirect{Off: 2, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(ep.Port()), SkipFalse: 3},
		bpf.LoadIndirect{Off: 8, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: binary.BigEndian.Uint32([]byte(disco.Magic)), SkipFalse: 1},
		bpf.RetConstant{Val: 2048}, bpf.RetConstant{Val: 0},
	})
	if err != nil {
		return err
	}
	if err := ipv4.NewPacketConn(c).SetBPF(ins); err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			size, src, e := c.ReadFromIP(buf)
			if e != nil {
				n.fail(e)
				return
			}
			s := n.state.Load()
			if s == nil || size < 46 || binary.BigEndian.Uint16(buf[2:]) != ep.Port() || !disco.LooksLikeDiscoWrapper(buf[8:size]) {
				continue
			}
			peer, ok := s.disco[[32]byte(buf[14:46])]
			if !ok {
				continue
			}
			shared := dk.Shared(peer)
			plain, ok := shared.Open(buf[46:size])
			if !ok {
				continue
			}
			msg, err := disco.Parse(plain)
			if err != nil {
				continue
			}
			p, ok := msg.(*disco.Ping)
			if !ok {
				continue
			}
			a, _ := netip.AddrFromSlice(src.IP)
			pong := &disco.Pong{TxID: p.TxID, Src: netip.AddrPortFrom(a.Unmap(), binary.BigEndian.Uint16(buf))}
			b := dk.Public().AppendTo(append(make([]byte, 8), disco.Magic...))
			b = append(b, shared.Seal(pong.AppendMarshal(nil))...)
			copy(b, buf[2:4])
			copy(b[2:], buf[:2])
			binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
			// IPv4 permits a zero UDP checksum. A transient send failure can be
			// retried by the client's next heartbeat.
			_, _ = c.WriteToIP(b, src)
		}
	}()
	return nil
}
