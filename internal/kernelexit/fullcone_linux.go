//go:build linux && cgo

package kernelexit

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/types/key"
)

// Full-cone UDP NAT in tc programs. Device datagrams leave the private
// namespace untracked; w2_fc_out on its uplink egress rewrites the source to
// the host's public address and an external port, w2_fc_fwd on the host veth
// ingress sends them out of the public interface, and w2_fc_in on that
// interface's ingress maps any datagram to an external port back to the
// device and hands it to the namespace. The host stack and conntrack never
// see these datagrams, so host routes for Tailscale addresses do not matter.
//
// Mapping and filtering are endpoint-independent (RFC 4787 full cone): one
// external port per device address and port, reachable from any remote.

const (
	ethHdr        = 14
	tcActRedirect = 7
	bpfNoExist    = 1
	csumPseudo    = 0x10 // BPF_F_PSEUDO_HDR
	csumMangled0  = 0x20 // BPF_F_MARK_MANGLED_0
	// fcFilterPrio identifies the filter on the shared public interface.
	fcFilterPrio = 0xc7f1
	// fcProbes bounds the external ports tried per new mapping.
	fcProbes = 16
)

// Stack layout shared by the programs (fp-relative offsets).
const (
	fpScratch = -8
	fpEKey    = -32  // egress key: addr[16], port u16, family u8, pad u8
	fpEVal    = -48  // egress value: external port u16, pad[6], last ns u64
	fpIKey    = -56  // ingress key: external port | family<<16
	fpIVal    = -88  // ingress value: addr[16], port u16, family u8, pad[5], last ns u64
	fpNewAddr = -112 // IPv6 replacement address
)

// Packet offsets after the Ethernet header.
const (
	v4Src, v4Dst, v4Sport, v4Dport, v4Csum = ethHdr + 12, ethHdr + 16, ethHdr + 20, ethHdr + 22, ethHdr + 26
	v6Src, v6Dst, v6Sport, v6Dport, v6Csum = ethHdr + 8, ethHdr + 24, ethHdr + 40, ethHdr + 42, ethHdr + 46
)

type fcParams struct {
	pub4            [4]byte  // zero disables IPv4
	pub6            [16]byte // zero disables IPv6
	lo, hi          uint16
	egress, ingress *ebpf.Map
	eth, veth       int // public interface, host end of the NAT veth
}

func (f *fullCone) params() *fcParams {
	if f == nil {
		return nil
	}
	return &f.p
}

func (p *fcParams) v4() bool { return p != nil && p.pub4 != [4]byte{} }
func (p *fcParams) v6() bool { return p != nil && p.pub6 != [16]byte{} }

// ne reads packet-order bytes the way a BPF load does on this host.
func ne32(b []byte) int32 { return int32(binary.NativeEndian.Uint32(b)) }
func ne64(b []byte) int64 { return int64(binary.NativeEndian.Uint64(b)) }

var sizes = map[int32]asm.Size{1: asm.Byte, 2: asm.Half, 4: asm.Word, 8: asm.DWord}

// fcLoad copies size bytes at off to fp+dst; failure jumps to fail.
func fcLoad(off, size int32, dst int16, fail string) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, off),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, int32(dst)),
		asm.Mov.Imm(asm.R4, size),
		asm.FnSkbLoadBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, fail),
	}
}

// fcRaw leaves size packet bytes at off in R0, in packet byte order.
func fcRaw(off, size int32, fail string) asm.Instructions {
	return append(fcLoad(off, size, fpScratch, fail), asm.LoadMem(asm.R0, asm.RFP, fpScratch, sizes[size]))
}

// fcNum leaves the big-endian number at off in R0.
func fcNum(off, size int32, fail string) asm.Instructions {
	return append(fcRaw(off, size, fail), asm.HostTo(asm.BE, asm.R0, sizes[size]))
}

// fcStore writes size bytes from fp+src to the packet at off.
func fcStore(off, size int32, src int16, fail string) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, off),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, int32(src)),
		asm.Mov.Imm(asm.R4, size),
		asm.Mov.Imm(asm.R5, 0),
		asm.FnSkbStoreBytes.Call(),
		asm.JNE.Imm(asm.R0, 0, fail),
	}
}

// fcCsum calls a checksum helper with R3 (from) and R4 (to) already set.
func fcCsum(fn asm.BuiltinFunc, off, flags int32, fail string) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm(asm.R2, off),
		asm.Mov.Imm(asm.R5, flags),
		fn.Call(),
		asm.JNE.Imm(asm.R0, 0, fail),
	}
}

// fcLabel attaches a symbol to the first instruction of a block.
func fcLabel(name string, ins asm.Instructions) asm.Instructions {
	ins[0] = ins[0].WithSymbol(name)
	return ins
}

// fcDispatch jumps to v4 or v6 by EtherType for the enabled families.
func fcDispatch(p *fcParams) asm.Instructions {
	ins := asm.Instructions{asm.Mov.Reg(asm.R6, asm.R1), asm.LoadMem(asm.R0, asm.R6, skbProtocol, asm.Word)}
	if p.v4() {
		ins = append(ins, asm.JEq.Imm(asm.R0, htons(unix.ETH_P_IP), "v4"))
	}
	if p.v6() {
		ins = append(ins, asm.JEq.Imm(asm.R0, htons(unix.ETH_P_IPV6), "v6"))
	}
	return append(ins, asm.Ja.Label("pass"))
}

// fcPub6Match leaves "pass" unless the 16 bytes at fp+at equal the public
// IPv6 address.
func fcPub6Match(p *fcParams, at int16) asm.Instructions {
	return asm.Instructions{
		asm.LoadMem(asm.R0, asm.RFP, at, asm.DWord),
		asm.LoadImm(asm.R1, ne64(p.pub6[:8]), asm.DWord),
		asm.JNE.Reg(asm.R0, asm.R1, "pass"),
		asm.LoadMem(asm.R0, asm.RFP, at+8, asm.DWord),
		asm.LoadImm(asm.R1, ne64(p.pub6[8:]), asm.DWord),
		asm.JNE.Reg(asm.R0, asm.R1, "pass"),
	}
}

var fcExit = asm.Instructions{
	asm.Mov.Imm(asm.R0, tcActOK).WithSymbol("pass"),
	asm.Return(),
	asm.Mov.Imm(asm.R0, tcActShot).WithSymbol("drop"),
	asm.Return(),
}

// fcPassExit is for programs that never drop: the verifier rejects
// unreachable instructions.
var fcPassExit = fcExit[:2]

// fcOutProgram translates device UDP at the namespace uplink egress.
// Registers: R6 skb, R7 scratch, R8 external port, R9 family (4 or 6).
func fcOutProgram(p *fcParams) asm.Instructions {
	n := int32(p.hi) - int32(p.lo) + 1
	ins := fcDispatch(p)
	// Device addresses only; everything else was masqueraded or is local.
	// Device datagrams that cannot be translated must not leak unmapped.
	if p.v4() {
		ins = append(ins, fcLabel("v4", fcLoad(v4Src, 4, fpEKey, "pass"))...)
		ins = append(ins,
			asm.LoadMem(asm.R0, asm.RFP, fpEKey, asm.Word),
			asm.And.Imm32(asm.R0, ne32([]byte{255, 192, 0, 0})),
			asm.JNE.Imm32(asm.R0, ne32([]byte{100, 64, 0, 0}), "pass"),
		)
		ins = append(ins, fcRaw(ethHdr+9, 1, "drop")...)
		ins = append(ins, asm.JNE.Imm(asm.R0, unix.IPPROTO_UDP, "drop"))
		ins = append(ins, fcRaw(ethHdr, 1, "drop")...)
		ins = append(ins, asm.JNE.Imm(asm.R0, 0x45, "drop")) // no IP options
		ins = append(ins, fcNum(ethHdr+6, 2, "drop")...)
		ins = append(ins, asm.JSet.Imm(asm.R0, 0x3fff, "drop")) // fragments
		ins = append(ins, fcNum(v4Sport, 2, "drop")...)
		ins = append(ins,
			asm.StoreMem(asm.RFP, fpEKey+16, asm.R0, asm.Half),
			asm.Mov.Imm(asm.R9, 4),
			asm.Ja.Label("key"),
		)
	}
	if p.v6() {
		ins = append(ins, fcLabel("v6", fcLoad(v6Src, 16, fpEKey, "pass"))...)
		ins = append(ins,
			asm.LoadMem(asm.R0, asm.RFP, fpEKey, asm.DWord),
			asm.LoadImm(asm.R1, ne64([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0}), asm.DWord),
			asm.And.Reg(asm.R0, asm.R1),
			asm.LoadImm(asm.R1, ne64([]byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0}), asm.DWord),
			asm.JNE.Reg(asm.R0, asm.R1, "pass"),
		)
		ins = append(ins, fcRaw(ethHdr+6, 1, "drop")...)
		ins = append(ins, asm.JNE.Imm(asm.R0, unix.IPPROTO_UDP, "drop")) // no extension headers
		ins = append(ins, fcNum(v6Sport, 2, "drop")...)
		ins = append(ins,
			asm.StoreMem(asm.RFP, fpEKey+16, asm.R0, asm.Half),
			asm.Mov.Imm(asm.R9, 6),
		)
	}
	// Complete the key: v4 addresses use its first four bytes.
	// (cilium/ebpf has no 64-bit immediate store encoding.)
	zeroKey := asm.Instructions{
		asm.StoreImm(asm.RFP, fpEKey+4, 0, asm.Word).WithSymbol("key"),
		asm.StoreImm(asm.RFP, fpEKey+8, 0, asm.Word),
		asm.StoreImm(asm.RFP, fpEKey+12, 0, asm.Word),
	}
	if p.v4() && !p.v6() {
		ins = append(ins, zeroKey...)
	} else if p.v4() {
		ins = append(append(ins, asm.Ja.Label("fam")), zeroKey...)
	}
	ins = append(ins,
		asm.StoreMem(asm.RFP, fpEKey+18, asm.R9, asm.Byte).WithSymbol("fam"),
		asm.StoreImm(asm.RFP, fpEKey+19, 0, asm.Byte),
		asm.LoadMapPtr(asm.R1, p.egress.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, fpEKey),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "alloc"),
		asm.Mov.Reg(asm.R7, asm.R0),
		asm.LoadMem(asm.R8, asm.R7, 0, asm.Half),
		asm.FnKtimeGetNs.Call(),
		asm.StoreMem(asm.R7, 8, asm.R0, asm.DWord),
		asm.Ja.Label("rewrite"),
	)
	// New mapping: claim a free external port in the ingress map, then
	// publish the egress entry. The device port is tried first.
	ins = append(ins,
		asm.LoadMem(asm.R0, asm.RFP, fpEKey, asm.DWord).WithSymbol("alloc"),
		asm.StoreMem(asm.RFP, fpIVal, asm.R0, asm.DWord),
		asm.LoadMem(asm.R0, asm.RFP, fpEKey+8, asm.DWord),
		asm.StoreMem(asm.RFP, fpIVal+8, asm.R0, asm.DWord),
		asm.LoadMem(asm.R0, asm.RFP, fpEKey+16, asm.Half),
		asm.StoreMem(asm.RFP, fpIVal+16, asm.R0, asm.Half),
		asm.StoreMem(asm.RFP, fpIVal+18, asm.R9, asm.Byte),
		asm.StoreImm(asm.RFP, fpIVal+19, 0, asm.Byte),
		asm.StoreImm(asm.RFP, fpIVal+20, 0, asm.Word),
		asm.FnKtimeGetNs.Call(),
		asm.StoreMem(asm.RFP, fpIVal+24, asm.R0, asm.DWord),
		// Spread devices over the range: multiplicative hash of the key.
		asm.LoadMem(asm.R7, asm.RFP, fpEKey, asm.DWord),
		asm.LoadMem(asm.R0, asm.RFP, fpEKey+8, asm.DWord),
		asm.Xor.Reg(asm.R7, asm.R0),
		asm.LoadMem(asm.R0, asm.RFP, fpEKey+16, asm.Half),
		asm.LSh.Imm(asm.R0, 32),
		asm.Xor.Reg(asm.R7, asm.R0),
		asm.LoadImm(asm.R1, -7046029254386353131, asm.DWord), // 0x9e3779b97f4a7c15
		asm.Mul.Reg(asm.R7, asm.R1),
		asm.RSh.Imm(asm.R7, 33),
		asm.LoadMem(asm.R8, asm.RFP, fpEKey+16, asm.Half),
		asm.JLT.Imm(asm.R8, int32(p.lo), "probe1"),
		asm.JGT.Imm(asm.R8, int32(p.hi), "probe1"),
	)
	try := func(next string) asm.Instructions {
		return asm.Instructions{
			asm.Mov.Reg(asm.R1, asm.R9),
			asm.LSh.Imm(asm.R1, 16),
			asm.Or.Reg(asm.R1, asm.R8),
			asm.StoreMem(asm.RFP, fpIKey, asm.R1, asm.Word),
			asm.LoadMapPtr(asm.R1, p.ingress.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, fpIKey),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, fpIVal),
			asm.Mov.Imm(asm.R4, bpfNoExist),
			asm.FnMapUpdateElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "claimed"),
			asm.Ja.Label(next),
		}
	}
	ins = append(ins, try("probe1")...)
	for i := 1; i <= fcProbes; i++ {
		next := fmt.Sprintf("probe%d", i+1)
		if i == fcProbes {
			next = "drop"
		}
		ins = append(ins,
			asm.Mov.Reg(asm.R8, asm.R7).WithSymbol(fmt.Sprintf("probe%d", i)),
			asm.Add.Imm(asm.R8, int32(i)),
			asm.Mod.Imm(asm.R8, n),
			asm.Add.Imm(asm.R8, int32(p.lo)),
		)
		ins = append(ins, try(next)...)
	}
	ins = append(ins,
		asm.StoreImm(asm.RFP, fpEVal, 0, asm.Word).WithSymbol("claimed"),
		asm.StoreImm(asm.RFP, fpEVal+4, 0, asm.Word),
		asm.StoreMem(asm.RFP, fpEVal, asm.R8, asm.Half),
		asm.LoadMem(asm.R0, asm.RFP, fpIVal+24, asm.DWord),
		asm.StoreMem(asm.RFP, fpEVal+8, asm.R0, asm.DWord),
		asm.LoadMapPtr(asm.R1, p.egress.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, fpEKey),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, fpEVal),
		asm.Mov.Imm(asm.R4, bpfNoExist),
		asm.FnMapUpdateElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "rewrite"),
		// Another CPU mapped this device port first: release ours.
		asm.LoadMapPtr(asm.R1, p.ingress.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, fpIKey),
		asm.FnMapDeleteElem.Call(),
		asm.LoadMapPtr(asm.R1, p.egress.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, fpEKey),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "drop"),
		asm.LoadMem(asm.R8, asm.R0, 0, asm.Half),
	)
	// Rewrite the source and fix the IP and UDP checksums.
	portCsum := func(off int32) asm.Instructions {
		return append(asm.Instructions{
			asm.LoadMem(asm.R3, asm.RFP, fpEKey+16, asm.Half),
			asm.HostTo(asm.BE, asm.R3, asm.Half),
			asm.Mov.Reg(asm.R4, asm.R8),
			asm.HostTo(asm.BE, asm.R4, asm.Half),
		}, fcCsum(asm.FnL4CsumReplace, off, csumMangled0|2, "drop")...)
	}
	portStore := func(off int32) asm.Instructions {
		return append(asm.Instructions{
			asm.Mov.Reg(asm.R0, asm.R8),
			asm.HostTo(asm.BE, asm.R0, asm.Half),
			asm.StoreMem(asm.RFP, fpScratch, asm.R0, asm.Half),
		}, fcStore(off, 2, fpScratch, "drop")...)
	}
	ins = append(ins, asm.Mov.Reg(asm.R0, asm.R0).WithSymbol("rewrite"))
	if p.v4() && p.v6() {
		ins = append(ins, asm.JEq.Imm(asm.R9, 6, "rw6"))
	}
	if p.v4() {
		pub := ne32(p.pub4[:])
		ins = append(ins,
			asm.LoadMem(asm.R7, asm.RFP, fpEKey, asm.Word),
			asm.Mov.Reg(asm.R3, asm.R7),
			asm.Mov.Imm(asm.R4, pub),
		)
		ins = append(ins, fcCsum(asm.FnL4CsumReplace, v4Csum, csumPseudo|csumMangled0|4, "drop")...)
		ins = append(ins, portCsum(v4Csum)...)
		ins = append(ins, asm.Mov.Reg(asm.R3, asm.R7), asm.Mov.Imm(asm.R4, pub))
		ins = append(ins, fcCsum(asm.FnL3CsumReplace, ethHdr+10, 4, "drop")...)
		ins = append(ins, asm.StoreImm(asm.RFP, fpScratch, int64(pub), asm.Word))
		ins = append(ins, fcStore(v4Src, 4, fpScratch, "drop")...)
		ins = append(ins, portStore(v4Sport)...)
		ins = append(ins, asm.Ja.Label("pass"))
	}
	if p.v6() {
		ins = append(ins,
			asm.LoadImm(asm.R1, ne64(p.pub6[:8]), asm.DWord).WithSymbol("rw6"),
			asm.StoreMem(asm.RFP, fpNewAddr, asm.R1, asm.DWord),
			asm.LoadImm(asm.R1, ne64(p.pub6[8:]), asm.DWord),
			asm.StoreMem(asm.RFP, fpNewAddr+8, asm.R1, asm.DWord),
		)
		ins = append(ins, fcAddrCsum(fpEKey, v6Csum)...)
		ins = append(ins, portCsum(v6Csum)...)
		ins = append(ins, fcStore(v6Src, 16, fpNewAddr, "drop")...)
		ins = append(ins, portStore(v6Sport)...)
		ins = append(ins, asm.Ja.Label("pass"))
	}
	return append(ins, fcExit...)
}

// fcAddrCsum folds the change of a 16-byte address from fp+from to
// fp+fpNewAddr into the UDP checksum at off.
func fcAddrCsum(from int16, off int32) asm.Instructions {
	return append(asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, int32(from)),
		asm.Mov.Imm(asm.R2, 16),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, fpNewAddr),
		asm.Mov.Imm(asm.R4, 16),
		asm.Mov.Imm(asm.R5, 0),
		asm.FnCsumDiff.Call(),
		asm.Mov.Reg(asm.R4, asm.R0),
		asm.Mov.Imm(asm.R3, 0),
	}, fcCsum(asm.FnL4CsumReplace, off, csumPseudo|csumMangled0, "drop")...)
}

// fcInProgram maps datagrams to an external port back to the device at the
// public interface ingress and hands them to the namespace.
// Registers: R6 skb, R7 ingress value, R8 external port, R9 family.
func fcInProgram(p *fcParams) asm.Instructions {
	ins := fcDispatch(p)
	inRange := asm.Instructions{
		asm.Mov.Reg(asm.R8, asm.R0),
		asm.JLT.Imm(asm.R8, int32(p.lo), "pass"),
		asm.JGT.Imm(asm.R8, int32(p.hi), "pass"),
	}
	if p.v4() {
		ins = append(ins, fcLabel("v4", fcRaw(ethHdr, 1, "pass"))...)
		ins = append(ins, asm.JNE.Imm(asm.R0, 0x45, "pass"))
		ins = append(ins, fcRaw(ethHdr+9, 1, "pass")...)
		ins = append(ins, asm.JNE.Imm(asm.R0, unix.IPPROTO_UDP, "pass"))
		ins = append(ins, fcNum(ethHdr+6, 2, "pass")...)
		ins = append(ins, asm.JSet.Imm(asm.R0, 0x3fff, "pass"))
		ins = append(ins, fcRaw(v4Dst, 4, "pass")...)
		ins = append(ins, asm.JNE.Imm32(asm.R0, ne32(p.pub4[:]), "pass"))
		ins = append(ins, fcNum(v4Dport, 2, "pass")...)
		ins = append(ins, inRange...)
		ins = append(ins, asm.Mov.Imm(asm.R9, 4), asm.Ja.Label("lookup"))
	}
	if p.v6() {
		ins = append(ins, fcLabel("v6", fcRaw(ethHdr+6, 1, "pass"))...)
		ins = append(ins, asm.JNE.Imm(asm.R0, unix.IPPROTO_UDP, "pass"))
		ins = append(ins, fcLoad(v6Dst, 16, fpEKey, "pass")...)
		ins = append(ins, fcPub6Match(p, fpEKey)...)
		ins = append(ins, fcNum(v6Dport, 2, "pass")...)
		ins = append(ins, inRange...)
		ins = append(ins, asm.Mov.Imm(asm.R9, 6))
	}
	ins = append(ins,
		asm.Mov.Reg(asm.R1, asm.R9).WithSymbol("lookup"),
		asm.LSh.Imm(asm.R1, 16),
		asm.Or.Reg(asm.R1, asm.R8),
		asm.StoreMem(asm.RFP, fpIKey, asm.R1, asm.Word),
		asm.LoadMapPtr(asm.R1, p.ingress.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, fpIKey),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "pass"),
		asm.Mov.Reg(asm.R7, asm.R0),
		// Reserved entries (family 0) cover host sockets in the range.
		asm.LoadMem(asm.R0, asm.R7, 18, asm.Byte),
		asm.JNE.Reg(asm.R0, asm.R9, "pass"),
		asm.FnKtimeGetNs.Call(),
		asm.StoreMem(asm.R7, 24, asm.R0, asm.DWord),
		// Device port, packet order, kept at fp+fpEKey+16.
		asm.LoadMem(asm.R0, asm.R7, 16, asm.Half),
		asm.HostTo(asm.BE, asm.R0, asm.Half),
		asm.StoreMem(asm.RFP, fpEKey+16, asm.R0, asm.Half),
	)
	portCsum := func(off int32) asm.Instructions {
		return append(asm.Instructions{
			asm.Mov.Reg(asm.R3, asm.R8),
			asm.HostTo(asm.BE, asm.R3, asm.Half),
			asm.LoadMem(asm.R4, asm.RFP, fpEKey+16, asm.Half),
		}, fcCsum(asm.FnL4CsumReplace, off, csumMangled0|2, "drop")...)
	}
	if p.v4() && p.v6() {
		ins = append(ins, asm.JEq.Imm(asm.R9, 6, "in6"))
	}
	if p.v4() {
		pub := ne32(p.pub4[:])
		ins = append(ins,
			asm.LoadMem(asm.R0, asm.R7, 0, asm.Word),
			asm.StoreMem(asm.RFP, fpEKey, asm.R0, asm.Word),
			asm.Mov.Imm(asm.R3, pub),
			asm.LoadMem(asm.R4, asm.RFP, fpEKey, asm.Word),
		)
		ins = append(ins, fcCsum(asm.FnL4CsumReplace, v4Csum, csumPseudo|csumMangled0|4, "drop")...)
		ins = append(ins, portCsum(v4Csum)...)
		ins = append(ins, asm.Mov.Imm(asm.R3, pub), asm.LoadMem(asm.R4, asm.RFP, fpEKey, asm.Word))
		ins = append(ins, fcCsum(asm.FnL3CsumReplace, ethHdr+10, 4, "drop")...)
		ins = append(ins, fcStore(v4Dst, 4, fpEKey, "drop")...)
		ins = append(ins, fcStore(v4Dport, 2, fpEKey+16, "drop")...)
		ins = append(ins, asm.Ja.Label("redirect"))
	}
	if p.v6() {
		ins = append(ins,
			asm.LoadMem(asm.R0, asm.R7, 0, asm.DWord).WithSymbol("in6"),
			asm.StoreMem(asm.RFP, fpNewAddr, asm.R0, asm.DWord),
			asm.LoadMem(asm.R0, asm.R7, 8, asm.DWord),
			asm.StoreMem(asm.RFP, fpNewAddr+8, asm.R0, asm.DWord),
		)
		ins = append(ins, fcAddrCsum(fpEKey, v6Csum)...)
		ins = append(ins, portCsum(v6Csum)...)
		ins = append(ins, fcStore(v6Dst, 16, fpNewAddr, "drop")...)
		ins = append(ins, fcStore(v6Dport, 2, fpEKey+16, "drop")...)
	}
	ins = append(ins,
		asm.Mov.Imm(asm.R1, int32(p.veth)).WithSymbol("redirect"),
		asm.Mov.Imm(asm.R2, 0),
		asm.FnRedirectPeer.Call(),
		asm.Return(),
	)
	return append(ins, fcExit...)
}

// fcFwdProgram sends translated datagrams from the host veth ingress
// straight out of the public interface, bypassing the host stack.
func fcFwdProgram(p *fcParams) asm.Instructions {
	ins := fcDispatch(p)
	if p.v4() {
		ins = append(ins, fcLabel("v4", fcRaw(ethHdr+9, 1, "pass"))...)
		ins = append(ins, asm.JNE.Imm(asm.R0, unix.IPPROTO_UDP, "pass"))
		ins = append(ins, fcRaw(v4Src, 4, "pass")...)
		ins = append(ins, asm.JNE.Imm32(asm.R0, ne32(p.pub4[:]), "pass"), asm.Ja.Label("redirect"))
	}
	if p.v6() {
		ins = append(ins, fcLabel("v6", fcRaw(ethHdr+6, 1, "pass"))...)
		ins = append(ins, asm.JNE.Imm(asm.R0, unix.IPPROTO_UDP, "pass"))
		ins = append(ins, fcLoad(v6Src, 16, fpEKey, "pass")...)
		ins = append(ins, fcPub6Match(p, fpEKey)...)
	}
	ins = append(ins,
		asm.Mov.Imm(asm.R1, int32(p.eth)).WithSymbol("redirect"),
		asm.Mov.Imm(asm.R2, 0),
		asm.Mov.Imm(asm.R3, 0),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnRedirectNeigh.Call(),
		asm.Return(),
	)
	return append(ins, fcPassExit...)
}

// fullCone owns the maps and the public interface filter.
type fullCone struct {
	p       fcParams
	timeout time.Duration
	// mu orders sweeps before closing the maps.
	mu     sync.Mutex
	closed bool
	out    fcBatch[[20]byte, [16]byte]
	in     fcBatch[uint32, [32]byte]
	recent [2][65536 / 64]uint64 // one bit per family and external port
}

func newFCMaps(p *fcParams) error {
	var err error
	p.egress, err = ebpf.NewMap(&ebpf.MapSpec{Name: "w2_fc_egress", Type: ebpf.Hash, KeySize: 20, ValueSize: 16, MaxEntries: 65536})
	if err != nil {
		return err
	}
	p.ingress, err = ebpf.NewMap(&ebpf.MapSpec{Name: "w2_fc_ingress", Type: ebpf.Hash, KeySize: 4, ValueSize: 32, MaxEntries: 2*(uint32(p.hi)-uint32(p.lo)+1) + 64})
	if err != nil {
		p.egress.Close()
	}
	return err
}

// close releases the maps; natLink.close removes the public filter.
func (f *fullCone) close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.p.egress.Close()
	f.p.ingress.Close()
}

func fcInFilter(eth, fd int) *netlink.BpfFilter {
	return &netlink.BpfFilter{
		FilterAttrs:  netlink.FilterAttrs{LinkIndex: eth, Parent: netlink.HANDLE_MIN_INGRESS, Handle: 1, Protocol: unix.ETH_P_ALL, Priority: fcFilterPrio},
		Fd:           fd,
		Name:         "w2_fc_in",
		DirectAction: true,
	}
}

// fcAttach adds a clsact qdisc if missing and installs prog.
func fcAttach(link string, parent uint32, prio uint16, name string, prog *ebpf.Program) error {
	l, err := netlink.LinkByName(link)
	if err != nil {
		return err
	}
	idx := l.Attrs().Index
	if err := netlink.QdiscAdd(&netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{LinkIndex: idx, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT},
		QdiscType:  "clsact",
	}); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("clsact on %s: %w", link, err)
	}
	return netlink.FilterReplace(&netlink.BpfFilter{
		FilterAttrs:  netlink.FilterAttrs{LinkIndex: idx, Parent: parent, Handle: 1, Protocol: unix.ETH_P_ALL, Priority: prio},
		Fd:           prog.FD(),
		Name:         name,
		DirectAction: true,
	})
}

// fcPublic returns the host's source addresses toward the Internet and the
// interface carrying them. IPv6 needs a global address on the same link.
func fcPublic(six bool) (pub4 [4]byte, pub6 [16]byte, link string, err error) {
	routes, err := netlink.RouteGet(net.IPv4(1, 1, 1, 1))
	if err != nil || len(routes) == 0 || routes[0].Src.To4() == nil {
		return pub4, pub6, "", fmt.Errorf("no IPv4 default route source: %v", err)
	}
	copy(pub4[:], routes[0].Src.To4())
	idx := routes[0].LinkIndex
	if six {
		if r6, e := netlink.RouteGet(net.ParseIP("2606:4700:4700::1111")); e == nil && len(r6) > 0 && r6[0].LinkIndex == idx {
			if a, ok := netip.AddrFromSlice(r6[0].Src); ok && a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() {
				pub6 = a.As16()
			}
		}
	}
	l, err := netlink.LinkByIndex(idx)
	if err != nil {
		return pub4, pub6, "", err
	}
	return pub4, pub6, l.Attrs().Name, nil
}

// hostUDPPorts lists host UDP ports in [lo, hi] from /proc/net/udp{,6}.
func hostUDPPorts(lo, hi uint16) map[uint16]bool {
	ports := map[uint16]bool{}
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		file, err := os.Open(f)
		if err != nil {
			continue
		}
		s := bufio.NewScanner(file)
		for s.Scan() {
			fields := strings.Fields(s.Text())
			if len(fields) < 2 {
				continue
			}
			_, hex, ok := strings.Cut(fields[1], ":")
			if p, err := strconv.ParseUint(hex, 16, 16); ok && err == nil && uint16(p) >= lo && uint16(p) <= hi {
				ports[uint16(p)] = true
			}
		}
		file.Close()
	}
	return ports
}

// setupFullCone loads the programs and attaches them. The namespace side
// runs on the device thread; the host side in the host namespace.
func (n *node) setupFullCone(l *natLink) (*fullCone, error) {
	pub4, pub6, link, err := fcPublic(l.six)
	if err != nil {
		return nil, err
	}
	hostVeth, err := net.InterfaceByName(l.name)
	if err != nil {
		return nil, err
	}
	eth, err := net.InterfaceByName(link)
	if err != nil {
		return nil, err
	}
	f := &fullCone{p: fcParams{pub4: pub4, pub6: pub6, lo: n.cfg.FullConePorts[0], hi: n.cfg.FullConePorts[1], eth: eth.Index, veth: hostVeth.Index}, timeout: n.cfg.FullConeTimeout}
	if err := newFCMaps(&f.p); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			f.close()
		}
	}()
	// Host sockets already bound in the range keep their ports.
	for port := range hostUDPPorts(f.p.lo, f.p.hi) {
		for _, fam := range []uint32{4, 6} {
			if err := f.p.ingress.Put(uint32(port)|fam<<16, make([]byte, 32)); err != nil {
				return nil, err
			}
		}
	}
	load := func(name string, ins asm.Instructions) (*ebpf.Program, error) {
		return ebpf.NewProgram(&ebpf.ProgramSpec{Name: name, Type: ebpf.SchedCLS, License: "GPL", Instructions: ins})
	}
	out, err := load("w2_fc_out", fcOutProgram(&f.p))
	if err != nil {
		return nil, fmt.Errorf("w2_fc_out: %w", err)
	}
	defer out.Close()
	fwd, err := load("w2_fc_fwd", fcFwdProgram(&f.p))
	if err != nil {
		return nil, fmt.Errorf("w2_fc_fwd: %w", err)
	}
	defer fwd.Close()
	in, err := load("w2_fc_in", fcInProgram(&f.p))
	if err != nil {
		return nil, fmt.Errorf("w2_fc_in: %w", err)
	}
	defer in.Close()
	if err := n.dev.inside(func() error { return fcAttach("uplink", netlink.HANDLE_MIN_EGRESS, 1, "w2_fc_out", out) }); err != nil {
		return nil, err
	}
	if err := fcAttach(l.name, netlink.HANDLE_MIN_INGRESS, 1, "w2_fc_fwd", fwd); err != nil {
		return nil, err
	}
	// Record the public filter before it exists so a crash cannot leak it.
	l.filter = eth.Index
	if err := l.writeRecord(l.record); err != nil {
		return nil, err
	}
	if err := fcAttach(link, netlink.HANDLE_MIN_INGRESS, fcFilterPrio, "w2_fc_in", in); err != nil {
		return nil, err
	}
	ok = true
	go f.expire(n.ctx)
	log.Printf("full cone NAT: %s ports %d-%d IPv4=%v IPv6=%v timeout %s", link, f.p.lo, f.p.hi, netip.AddrFrom4(pub4), f.p.v6(), f.timeout)
	return f, nil
}

func monotonic() time.Duration {
	var ts unix.Timespec
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return time.Duration(ts.Nano())
}

func (f *fullCone) expire(ctx context.Context) {
	t := time.NewTicker(min(f.timeout/4, 30*time.Second))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := monotonic()
			f.sweep(func(last time.Duration) bool { return now-last < f.timeout }, nil)
		}
	}
}

// purge drops the mappings of devices that are no longer peers.
func (f *fullCone) purge(peers map[netip.Addr]key.NodePublic) {
	f.sweep(nil, peers)
}

const fcBatchSize = 256

// Both maps are hashes. Their batch cursor advances by bucket, so a
// visitor may delete the current entry without invalidating the cursor.
type fcBatch[K, V any] struct {
	keys   [fcBatchSize]K
	values [fcBatchSize]V
	legacy bool
}

func (b *fcBatch[K, V]) scan(lookup func(*ebpf.MapBatchCursor, any, any, *ebpf.BatchOptions) (int, error), visit func(*K, *V) error) error {
	var cursor ebpf.MapBatchCursor
	keys, values := any(b.keys[:]), any(b.values[:])
	for {
		n, err := lookup(&cursor, keys, values, nil)
		done := errors.Is(err, ebpf.ErrKeyNotExist)
		if err != nil && !done {
			// Older kernels lack the command. A hash bucket larger
			// than our fixed buffers also requires scalar iteration.
			if errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, unix.EINVAL) ||
				errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSPC) {
				b.legacy = true
				return nil
			}
			return err
		}
		// The final batch can contain data even with ErrKeyNotExist.
		for i := range n {
			if err := visit(&b.keys[i], &b.values[i]); err != nil {
				return err
			}
		}
		if done {
			return nil
		}
		if n == 0 {
			return errors.New("empty BPF batch without end of map")
		}
	}
}

func (b *fcBatch[K, V]) walk(m *ebpf.Map, visit func(*K, *V) error) error {
	if !b.legacy {
		if err := b.scan(m.BatchLookup, visit); !b.legacy {
			return err
		}
	}
	// Read one ahead: deleting the iterator's current key would restart
	// the hash walk. Reuse two slots rather than saving all deletions.
	it := m.Iterate()
	i := 0
	for more := it.Next(&b.keys[i], &b.values[i]); more; i ^= 1 {
		more = it.Next(&b.keys[i^1], &b.values[i^1])
		if err := visit(&b.keys[i], &b.values[i]); err != nil {
			return err
		}
	}
	return it.Err()
}

func (f *fullCone) indexIngress(active func(time.Duration) bool) error {
	clear(f.recent[:])
	return f.in.walk(f.p.ingress, func(key *uint32, value *[32]byte) error {
		if value[18] != 0 && active(time.Duration(binary.NativeEndian.Uint64(value[24:]))) {
			fam, port := *key>>16, uint16(*key)
			f.recent[(fam-4)/2][port/64] |= 1 << (port % 64)
		}
		return nil
	})
}

// sweep expires idle mappings, or purges non-peers when active is nil.
func (f *fullCone) sweep(active func(time.Duration) bool, peers map[netip.Addr]key.NodePublic) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	// Most mappings need only the egress timestamp. Scan ingress at
	// most once, only if there is a potentially idle mapping. Keep just
	// a bitmap, not a second copy of the reverse table.
	indexed := false
	var current [16]byte
	var reverse [32]byte
	var ikey uint32
	err := f.out.walk(f.p.egress, func(k *[20]byte, v *[16]byte) error {
		fam := k[18]
		port := binary.NativeEndian.Uint16(v[:2])
		ikey = uint32(port) | uint32(fam)<<16
		if active == nil {
			addr := netip.AddrFrom16([16]byte(k[:16]))
			if fam == 4 {
				addr = netip.AddrFrom4([4]byte(k[:4]))
			}
			if _, ok := peers[addr]; ok {
				return nil
			}
		} else {
			if active(time.Duration(binary.NativeEndian.Uint64(v[8:]))) {
				return nil
			}
			if !indexed {
				if err := f.indexIngress(active); err != nil {
					return fmt.Errorf("scan ingress: %w", err)
				}
				indexed = true
			}
			if f.recent[(fam-4)/2][port/64]&(1<<(port%64)) != 0 {
				return nil
			}
			// Egress may have been refreshed while we indexed ingress.
			if err := f.p.egress.Lookup(k, &current); err != nil {
				return err
			}
			if active(time.Duration(binary.NativeEndian.Uint64(current[8:]))) {
				return nil
			}
		}
		// Recheck only deletion candidates. A packet may have refreshed
		// ingress during the scan; a reserved port has no device key.
		err := f.p.ingress.Lookup(&ikey, &reverse)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		owned := err == nil && [20]byte(reverse[:20]) == *k
		if owned && active != nil && active(time.Duration(binary.NativeEndian.Uint64(reverse[24:]))) {
			return nil
		}
		if err := f.p.egress.Delete(k); err != nil {
			return err
		}
		if owned {
			return f.p.ingress.Delete(&ikey)
		}
		return nil
	})
	if err != nil {
		log.Printf("full cone NAT: sweep: %v", err)
	}
}
