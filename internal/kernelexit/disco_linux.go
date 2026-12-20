//go:build linux && cgo

package kernelexit

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/net/bpf"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"tailscale.com/disco"
	"tailscale.com/net/stun"
	"tailscale.com/types/key"
)

const stunCookie = 0x2112a442

// Linux includes the IPv4 header on raw UDP sockets, but omits IPv6's.
// Filter before copying: only the WG port and disco or STUN binding responses.
func discoveryProgram(v6 bool, port uint16) asm.Instructions {
	ins := asm.Instructions{asm.Mov.Reg(asm.R6, asm.R1), asm.Mov.Imm(asm.R7, 0)}
	if !v6 {
		ins = append(ins, asm.LoadAbs(0, asm.Byte), asm.Mov.Reg(asm.R7, asm.R0), asm.And.Imm(asm.R7, 15), asm.LSh.Imm(asm.R7, 2))
	}
	return append(ins,
		asm.LoadInd(asm.R0, asm.R7, 2, asm.Half),
		asm.JNE.Imm(asm.R0, int32(port), "drop"),
		asm.LoadInd(asm.R0, asm.R7, 8, asm.Word),
		asm.JEq.Imm(asm.R0, int32(binary.BigEndian.Uint32([]byte(disco.Magic))), "accept"),
		asm.LoadInd(asm.R0, asm.R7, 8, asm.Half),
		asm.JNE.Imm(asm.R0, 0x101, "drop"),
		asm.LoadInd(asm.R0, asm.R7, 12, asm.Word),
		asm.JNE.Imm(asm.R0, stunCookie, "drop"),
		asm.Mov.Imm(asm.R0, 2048).WithSymbol("accept"), asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("drop"), asm.Return())
}

func attachDiscovery(c *net.IPConn, v6 bool, port uint16) error {
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "w2_discovery", Type: ebpf.SocketFilter, License: "GPL", Instructions: discoveryProgram(v6, port)})
	if err != nil {
		return err
	}
	defer p.Close()
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var attachErr error
	if err = raw.Control(func(fd uintptr) { attachErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_BPF, p.FD()) }); err != nil {
		return err
	}
	return attachErr
}

func classicDiscovery(v6 bool, port uint16) ([]bpf.RawInstruction, error) {
	var offset bpf.Instruction = bpf.LoadMemShift{Off: 0}
	if v6 {
		offset = bpf.LoadConstant{Dst: bpf.RegX, Val: 0}
	}
	return bpf.Assemble([]bpf.Instruction{
		offset,
		bpf.LoadIndirect{Off: 2, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(port), SkipFalse: 7},
		bpf.LoadIndirect{Off: 8, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: binary.BigEndian.Uint32([]byte(disco.Magic)), SkipTrue: 4},
		bpf.LoadIndirect{Off: 8, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x101, SkipFalse: 3},
		bpf.LoadIndirect{Off: 12, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: stunCookie, SkipFalse: 1},
		bpf.RetConstant{Val: 2048}, bpf.RetConstant{Val: 0},
	})
}

type discoverySocket struct {
	conn   *net.IPConn
	v4     *ipv4.PacketConn
	v6     *ipv6.PacketConn
	filter string
}

func listenDiscovery(v6 bool, port uint16) (*discoverySocket, error) {
	network := "ip4:udp"
	if v6 {
		network = "ip6:udp"
	}
	c, err := net.ListenIP(network, nil)
	if err != nil {
		return nil, err
	}
	s := &discoverySocket{conn: c, filter: "eBPF"}
	if v6 {
		s.v6 = ipv6.NewPacketConn(c)
		if err = s.v6.SetChecksum(true, 6); err == nil {
			err = s.v6.SetControlMessage(ipv6.FlagDst, true)
		}
	} else {
		s.v4 = ipv4.NewPacketConn(c)
		err = s.v4.SetControlMessage(ipv4.FlagDst, true)
	}
	if err == nil {
		if e := attachDiscovery(c, v6, port); e != nil {
			s.filter = "classic BPF"
			ins, e2 := classicDiscovery(v6, port)
			if e2 == nil {
				if v6 {
					e2 = s.v6.SetBPF(ins)
				} else {
					e2 = s.v4.SetBPF(ins)
				}
			}
			if e2 != nil {
				err = fmt.Errorf("discovery filters: %w", errors.Join(e, e2))
			}
		}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return s, nil
}

func (s *discoverySocket) read(b []byte) (int, net.IP, net.Addr, error) {
	if s.v4 != nil {
		n, cm, src, err := s.v4.ReadFrom(b)
		if cm != nil {
			return n, cm.Dst, src, err
		}
		return n, nil, src, err
	}
	n, cm, src, err := s.v6.ReadFrom(b)
	if cm != nil {
		return n, cm.Dst, src, err
	}
	return n, nil, src, err
}

// Source selection is explicit for pongs on multihomed hosts. For active
// probes the route selects the local address. IPv6 checksum is kernel-generated.
func (s *discoverySocket) send(port uint16, local net.IP, to netip.AddrPort, payload []byte) error {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b, port)
	binary.BigEndian.PutUint16(b[2:], to.Port())
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	copy(b[8:], payload)
	dst := &net.IPAddr{IP: to.Addr().AsSlice()}
	if s.v4 != nil {
		_, err := s.v4.WriteTo(b, &ipv4.ControlMessage{Src: local}, dst)
		return err
	}
	_, err := s.v6.WriteTo(b, &ipv6.ControlMessage{Src: local}, dst)
	return err
}

type discovery struct {
	port    uint16
	key     key.DiscoPrivate
	sockets [2]*discoverySocket
	mu      sync.Mutex
	pending map[stun.TxID]stunProbe
	mapped  map[netip.AddrPort]mapping
	changed chan struct{}
}
type stunProbe struct {
	server netip.AddrPort
	sent   time.Time
}
type mapping struct {
	endpoint netip.AddrPort
	seen     time.Time
}

func (d *discovery) close() {
	for _, s := range d.sockets {
		if s != nil {
			s.conn.Close()
		}
	}
}
func (d *discovery) socket(a netip.Addr) *discoverySocket {
	if a.Is6() {
		return d.sockets[1]
	}
	return d.sockets[0]
}
func (d *discovery) seal(peer key.DiscoPublic, msg disco.Message) []byte {
	header := d.key.Public().AppendTo(append([]byte(nil), disco.Magic...))
	return append(header, d.key.Shared(peer).Seal(msg.AppendMarshal(nil))...)
}
func (d *discovery) receive(n *node, s *discoverySocket) {
	buf := make([]byte, 2048)
	for {
		size, local, from, err := s.read(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				n.fail(err)
			}
			return
		}
		if size < 8 || local == nil || local.IsMulticast() || binary.BigEndian.Uint16(buf[2:]) != d.port || int(binary.BigEndian.Uint16(buf[4:])) != size {
			continue
		}
		ip, ok := netip.AddrFromSlice(from.(*net.IPAddr).IP)
		src := netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(buf))
		if !ok || !src.Addr().IsGlobalUnicast() || src.Port() == 0 {
			continue
		}
		payload := buf[8:size]
		if stun.Is(payload) {
			d.handleSTUN(src, payload, time.Now())
			continue
		}
		state := n.state.Load()
		if state == nil || len(payload) < 38 || !disco.LooksLikeDiscoWrapper(payload) {
			continue
		}
		peer, ok := state.disco[[32]byte(payload[6:38])]
		if !ok {
			continue
		}
		plain, ok := d.key.Shared(peer).Open(payload[38:])
		if !ok {
			continue
		}
		msg, err := disco.Parse(plain)
		if err != nil {
			continue
		}
		if ping, ok := msg.(*disco.Ping); ok {
			pong := &disco.Pong{TxID: ping.TxID, Src: src}
			_ = s.send(d.port, local, src, d.seal(peer, pong))
		}
	}
}
