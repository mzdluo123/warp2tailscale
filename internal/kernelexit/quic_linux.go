//go:build linux && cgo

package kernelexit

import (
	"encoding/binary"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	tcActOK   = 0
	tcActShot = 2
	// __sk_buff.protocol, in network byte order.
	skbProtocol = 16
)

// htons converts an EtherType to the value the program reads from
// __sk_buff.protocol on this host.
func htons(v uint16) int32 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return int32(binary.NativeEndian.Uint16(b[:]))
}

// quicProgram drops what exit.IsQUICClientLongHeader matches: QUIC v1/v2
// Initial, 0-RTT and Handshake packets to UDP port 443. It runs at tc
// ingress of wg0, an L3 device, so the IP header starts at l2 = 0. IPv4
// fragments and IPv6 extension headers pass unchanged.
//
// Registers: R6 skb, R7 parse offset, R8 bytes left in the UDP payload,
// R9 1 for an Initial packet. Loads use bpf_skb_load_bytes into fp-8.
func quicProgram(l2 int32) asm.Instructions {
	sizes := map[int32]asm.Size{1: asm.Byte, 2: asm.Half, 4: asm.Word, 8: asm.DWord}
	// load reads size bytes at off+add, big-endian, into R0. off R0 means
	// an absolute offset.
	load := func(off asm.Register, add, size int32) asm.Instructions {
		ins := asm.Instructions{asm.Mov.Imm(asm.R2, add)}
		if off != asm.R0 {
			ins = append(ins, asm.Add.Reg(asm.R2, off))
		} else {
			ins[0] = asm.Mov.Imm(asm.R2, l2+add)
		}
		ins = append(ins,
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, -8),
			asm.Mov.Imm(asm.R4, size),
			asm.FnSkbLoadBytes.Call(),
			asm.JSLT.Imm(asm.R0, 0, "pass"),
			asm.LoadMem(asm.R0, asm.RFP, -8, sizes[size]),
		)
		if size > 1 {
			ins = append(ins, asm.HostTo(asm.BE, asm.R0, sizes[size]))
		}
		return ins
	}
	// varint parses a QUIC variable-length integer at R7 into R0 and
	// advances R7 and R8 past it.
	varint := func(p string) asm.Instructions {
		ins := asm.Instructions{asm.JEq.Imm(asm.R8, 0, "pass")}
		ins = append(ins, load(asm.R7, 0, 1)...)
		ins = append(ins,
			asm.Mov.Reg(asm.R1, asm.R0),
			asm.RSh.Imm(asm.R1, 6),
			asm.JEq.Imm(asm.R1, 1, p+"2"),
			asm.JEq.Imm(asm.R1, 2, p+"4"),
			asm.JEq.Imm(asm.R1, 3, p+"8"),
			asm.And.Imm(asm.R0, 0x3f),
			asm.Add.Imm(asm.R7, 1),
			asm.Add.Imm(asm.R8, -1),
			asm.Ja.Label(p+"done"),
		)
		for _, n := range []int32{2, 4, 8} {
			ins = append(ins, asm.JLT.Imm(asm.R8, n, "pass").WithSymbol(fmt.Sprintf("%s%d", p, n)))
			ins = append(ins, load(asm.R7, 0, n)...)
			// Clear the two length bits.
			ins = append(ins,
				asm.LSh.Imm(asm.R0, 64-8*n+2),
				asm.RSh.Imm(asm.R0, 64-8*n+2),
				asm.Add.Imm(asm.R7, n),
				asm.Add.Imm(asm.R8, -n),
				asm.Ja.Label(p+"done"),
			)
		}
		return append(ins, asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(p+"done"))
	}

	ins := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R0, asm.R6, skbProtocol, asm.Word),
		asm.JEq.Imm(asm.R0, htons(unix.ETH_P_IP), "v4"),
		asm.JEq.Imm(asm.R0, htons(unix.ETH_P_IPV6), "v6"),
		asm.Ja.Label("pass"),
	}
	// IPv4: header length from IHL; skip fragments (offset or MF set).
	v4 := load(asm.R0, 0, 1)
	v4[0] = v4[0].WithSymbol("v4")
	ins = append(ins, v4...)
	ins = append(ins,
		asm.Mov.Reg(asm.R7, asm.R0),
		asm.And.Imm(asm.R7, 15),
		asm.LSh.Imm(asm.R7, 2),
		asm.Add.Imm(asm.R7, l2),
	)
	ins = append(ins, load(asm.R0, 9, 1)...)
	ins = append(ins, asm.JNE.Imm(asm.R0, unix.IPPROTO_UDP, "pass"))
	ins = append(ins, load(asm.R0, 6, 2)...)
	ins = append(ins, asm.JSet.Imm(asm.R0, 0x3fff, "pass"), asm.Ja.Label("udp"))
	// IPv6 without extension headers.
	v6 := load(asm.R0, 6, 1)
	v6[0] = v6[0].WithSymbol("v6")
	ins = append(ins, v6...)
	ins = append(ins, asm.JNE.Imm(asm.R0, unix.IPPROTO_UDP, "pass"), asm.Mov.Imm(asm.R7, l2+40))

	// UDP to port 443; R8 is the payload length from the UDP header.
	udp := load(asm.R7, 2, 2)
	udp[0] = udp[0].WithSymbol("udp")
	ins = append(ins, udp...)
	ins = append(ins, asm.JNE.Imm(asm.R0, 443, "pass"))
	ins = append(ins, load(asm.R7, 4, 2)...)
	ins = append(ins,
		asm.JLT.Imm(asm.R0, 8+7, "pass"),
		asm.Mov.Reg(asm.R8, asm.R0),
		asm.Add.Imm(asm.R8, -8),
		asm.Add.Imm(asm.R7, 8),
	)
	// Long header, then the version decides which packet types count.
	ins = append(ins, load(asm.R7, 0, 1)...)
	ins = append(ins,
		asm.JSet.Imm(asm.R0, 0x80, "long"),
		asm.Ja.Label("pass"),
		asm.Mov.Reg(asm.R9, asm.R0).WithSymbol("long"),
		asm.RSh.Imm(asm.R9, 4),
		asm.And.Imm(asm.R9, 3),
	)
	ins = append(ins, load(asm.R7, 1, 4)...)
	ins = append(ins,
		asm.JEq.Imm(asm.R0, 1, "qv1"),
		asm.JEq.Imm(asm.R0, 0x6b3343cf, "qv2"),
		asm.Ja.Label("pass"),
		// v1: Initial 0, Retry 3.
		asm.JEq.Imm(asm.R9, 3, "pass").WithSymbol("qv1"),
		asm.JEq.Imm(asm.R9, 0, "initial"),
		asm.Ja.Label("other"),
		// v2: Initial 1, Retry 0.
		asm.JEq.Imm(asm.R9, 0, "pass").WithSymbol("qv2"),
		asm.JEq.Imm(asm.R9, 1, "initial"),
		asm.Mov.Imm(asm.R9, 0).WithSymbol("other"),
		asm.Ja.Label("cids"),
		asm.JLT.Imm(asm.R8, 1200, "pass").WithSymbol("initial"),
		asm.Mov.Imm(asm.R9, 1),
	)
	// Destination and source connection IDs, at most 20 bytes each.
	cids := load(asm.R7, 5, 1)
	cids[0] = cids[0].WithSymbol("cids")
	ins = append(ins, cids...)
	ins = append(ins,
		asm.JGT.Imm(asm.R0, 20, "pass"),
		asm.Add.Imm(asm.R0, 6),
		asm.JLE.Reg(asm.R8, asm.R0, "pass"),
		asm.Add.Reg(asm.R7, asm.R0),
		asm.Sub.Reg(asm.R8, asm.R0),
	)
	ins = append(ins, load(asm.R7, 0, 1)...)
	ins = append(ins,
		asm.JGT.Imm(asm.R0, 20, "pass"),
		asm.Add.Imm(asm.R0, 1),
		asm.JLT.Reg(asm.R8, asm.R0, "pass"),
		asm.Add.Reg(asm.R7, asm.R0),
		asm.Sub.Reg(asm.R8, asm.R0),
		asm.JEq.Imm(asm.R9, 0, "length"),
	)
	// Initial: skip the token.
	ins = append(ins, varint("token")...)
	ins = append(ins,
		asm.JGT.Reg(asm.R0, asm.R8, "pass"),
		asm.Add.Reg(asm.R7, asm.R0),
		asm.Sub.Reg(asm.R8, asm.R0),
	)
	// The protected payload must fit and include the header-protection sample.
	length := varint("len")
	length[0] = length[0].WithSymbol("length")
	ins = append(ins, length...)
	return append(ins,
		asm.JLT.Imm(asm.R0, 20, "pass"),
		asm.JGT.Reg(asm.R0, asm.R8, "pass"),
		asm.Mov.Imm(asm.R0, tcActShot),
		asm.Return(),
		asm.Mov.Imm(asm.R0, tcActOK).WithSymbol("pass"),
		asm.Return(),
	)
}

func newQUICFilter(l2 int32) (*ebpf.Program, error) {
	return ebpf.NewProgram(&ebpf.ProgramSpec{Name: "w2_quic", Type: ebpf.SchedCLS, License: "GPL", Instructions: quicProgram(l2)})
}

// attachQUICFilter installs the program at wg0 ingress in the device
// namespace. The filter keeps the program alive until the namespace exits.
func (d *device) attachQUICFilter() error {
	p, err := newQUICFilter(0)
	if err != nil {
		return err
	}
	defer p.Close()
	return d.inside(func() error {
		l, err := netlink.LinkByName("wg0")
		if err != nil {
			return err
		}
		idx := l.Attrs().Index
		if err := netlink.QdiscReplace(&netlink.GenericQdisc{
			QdiscAttrs: netlink.QdiscAttrs{LinkIndex: idx, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT},
			QdiscType:  "clsact",
		}); err != nil {
			return fmt.Errorf("clsact: %w", err)
		}
		return netlink.FilterReplace(&netlink.BpfFilter{
			FilterAttrs:  netlink.FilterAttrs{LinkIndex: idx, Parent: netlink.HANDLE_MIN_INGRESS, Handle: 1, Protocol: unix.ETH_P_ALL, Priority: 1},
			Fd:           p.FD(),
			Name:         "w2_quic",
			DirectAction: true,
		})
	})
}
