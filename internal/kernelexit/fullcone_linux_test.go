//go:build linux && cgo

package kernelexit

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
	"tailscale.com/types/key"
)

func csumFold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

func csumAdd(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

// udpFrame builds an Ethernet frame with valid IP and UDP checksums.
func udpFrame(src, dst netip.AddrPort, proto byte) []byte {
	payload := []byte("full cone probe")
	udp := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	udp = append(udp, payload...)
	eth := make([]byte, 14)
	var ip []byte
	if src.Addr().Is4() {
		binary.BigEndian.PutUint16(eth[12:], 0x0800)
		ip = make([]byte, 20)
		ip[0], ip[8], ip[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
		s, d := src.Addr().As4(), dst.Addr().As4()
		copy(ip[12:], s[:])
		copy(ip[16:], d[:])
		binary.BigEndian.PutUint16(ip[10:], ^csumFold(csumAdd(0, ip)))
	} else {
		binary.BigEndian.PutUint16(eth[12:], 0x86dd)
		ip = make([]byte, 40)
		ip[0], ip[6], ip[7] = 0x60, proto, 64
		binary.BigEndian.PutUint16(ip[4:], uint16(len(udp)))
		s, d := src.Addr().As16(), dst.Addr().As16()
		copy(ip[8:], s[:])
		copy(ip[24:], d[:])
	}
	frame := append(append(eth, ip...), udp...)
	binary.BigEndian.PutUint16(frame[len(eth)+len(ip)+6:], ^csumFold(udpSum(frame)))
	return frame
}

// udpSum is the UDP checksum sum over the pseudo header and datagram,
// with the checksum field included; a valid datagram folds to 0xffff.
func udpSum(f []byte) uint32 {
	var sum uint32
	var l4 []byte
	if binary.BigEndian.Uint16(f[12:]) == 0x0800 {
		l4 = f[34:]
		sum = csumAdd(sum, f[26:34])
	} else {
		l4 = f[54:]
		sum = csumAdd(sum, f[22:54])
	}
	sum += 17 + uint32(len(l4))
	return csumAdd(sum, l4)
}

func frameAddrs(t *testing.T, f []byte) (src, dst netip.AddrPort) {
	t.Helper()
	if binary.BigEndian.Uint16(f[12:]) == 0x0800 {
		if csumFold(csumAdd(0, f[14:34])) != 0xffff {
			t.Fatal("bad IPv4 header checksum")
		}
		s, d := netip.AddrFrom4([4]byte(f[26:30])), netip.AddrFrom4([4]byte(f[30:34]))
		src, dst = netip.AddrPortFrom(s, binary.BigEndian.Uint16(f[34:])), netip.AddrPortFrom(d, binary.BigEndian.Uint16(f[36:]))
	} else {
		s, d := netip.AddrFrom16([16]byte(f[22:38])), netip.AddrFrom16([16]byte(f[38:54]))
		src, dst = netip.AddrPortFrom(s, binary.BigEndian.Uint16(f[54:])), netip.AddrPortFrom(d, binary.BigEndian.Uint16(f[56:]))
	}
	if csumFold(udpSum(f)) != 0xffff {
		t.Fatalf("bad UDP checksum %v -> %v", src, dst)
	}
	return src, dst
}

func TestFullConePrograms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	p := &fcParams{
		pub4: netip.MustParseAddr("203.0.113.5").As4(),
		pub6: netip.MustParseAddr("2001:db8::5").As16(),
		lo:   40000, hi: 40007, eth: 2, veth: 3,
	}
	if err := newFCMaps(p); err != nil {
		t.Fatal(err)
	}
	defer p.egress.Close()
	defer p.ingress.Close()
	load := func(ins asm.Instructions) *ebpf.Program {
		prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, License: "GPL", Instructions: ins})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { prog.Close() })
		return prog
	}
	out, in, fwd := load(fcOutProgram(p)), load(fcInProgram(p)), load(fcFwdProgram(p))
	// Single-family hosts get programs without the other branch.
	for _, single := range []fcParams{{pub4: p.pub4}, {pub6: p.pub6}} {
		single.lo, single.hi, single.egress, single.ingress = p.lo, p.hi, p.egress, p.ingress
		load(fcOutProgram(&single))
		load(fcInProgram(&single))
		load(fcFwdProgram(&single))
	}
	run := func(prog *ebpf.Program, f []byte) (uint32, []byte) {
		t.Helper()
		res := make([]byte, len(f)+64)
		ret, err := prog.Run(&ebpf.RunOptions{Data: f, DataOut: res})
		if err != nil {
			t.Fatal(err)
		}
		return ret, res[:len(f)]
	}
	ap := netip.MustParseAddrPort
	for _, tc := range []struct {
		name                    string
		dev, dev2, remote, rem2 netip.AddrPort
		pub                     netip.Addr
	}{
		{"v4", ap("100.64.1.2:5555"), ap("100.100.7.9:5555"), ap("1.1.1.1:53"), ap("8.8.8.8:3478"), netip.AddrFrom4(p.pub4)},
		{"v6", ap("[fd7a:115c:a1e0::1]:5555"), ap("[fd7a:115c:a1e0::2]:5555"), ap("[2606:4700::1111]:53"), ap("[2001:4860::8888]:3478"), netip.AddrFrom16(p.pub6)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ret, f := run(out, udpFrame(tc.dev, tc.remote, 17))
			if ret != tcActOK {
				t.Fatalf("out returned %d", ret)
			}
			ext, dst := frameAddrs(t, f)
			if ext.Addr() != tc.pub || ext.Port() < p.lo || ext.Port() > p.hi || dst != tc.remote {
				t.Fatalf("out rewrote to %v -> %v", ext, dst)
			}
			// Endpoint-independent mapping: same external port to any remote.
			if _, f := run(out, udpFrame(tc.dev, tc.rem2, 17)); func() netip.AddrPort { s, _ := frameAddrs(t, f); return s }() != ext {
				t.Fatal("mapping depends on the remote")
			}
			if ret, f := run(fwd, f); ret != tcActRedirect {
				t.Fatalf("fwd returned %d for %x", ret, f[:20])
			}
			// Endpoint-independent filtering: any remote reaches the device.
			for _, r := range []netip.AddrPort{tc.remote, netip.AddrPortFrom(tc.rem2.Addr(), 9)} {
				ret, f := run(in, udpFrame(r, ext, 17))
				src, dst := frameAddrs(t, f)
				if ret != tcActRedirect || src != r || dst != tc.dev {
					t.Fatalf("in: %d %v -> %v", ret, src, dst)
				}
			}
			// A second device gets its own port.
			_, f = run(out, udpFrame(tc.dev2, tc.remote, 17))
			ext2, _ := frameAddrs(t, f)
			if ext2.Port() == ext.Port() {
				t.Fatal("two devices share an external port")
			}
			// A device port inside the range is kept when free.
			for port := p.lo; port <= p.hi; port++ {
				if port == ext.Port() || port == ext2.Port() {
					continue
				}
				_, f = run(out, udpFrame(netip.AddrPortFrom(tc.dev.Addr(), port), tc.remote, 17))
				if s, _ := frameAddrs(t, f); s.Port() != port {
					t.Fatalf("device port %d mapped to %d", port, s.Port())
				}
				break
			}
			// Untranslatable device traffic never leaks; other traffic passes.
			if ret, _ := run(out, udpFrame(tc.dev, tc.remote, 6)); ret != tcActShot {
				t.Fatalf("device TCP: %d", ret)
			}
			other := ap("10.0.0.1:5555")
			if tc.name == "v6" {
				other = ap("[2001:db8::9]:5555")
			}
			if ret, f := run(out, udpFrame(other, tc.remote, 17)); ret != tcActOK || string(f) != string(udpFrame(other, tc.remote, 17)) {
				t.Fatal("non-device traffic modified")
			}
			// Unmapped ports and reserved host ports stay with the host.
			unmapped := udpFrame(tc.remote, netip.AddrPortFrom(tc.pub, p.lo-1), 17)
			if ret, f := run(in, unmapped); ret != tcActOK || string(f) != string(unmapped) {
				t.Fatal("port outside the range taken")
			}
		})
	}
	// Exhaustion drops instead of leaking the device address.
	for port := p.lo; port <= p.hi; port++ {
		p.ingress.Put(uint32(port)|4<<16, make([]byte, 32))
	}
	if ret, _ := run(out, udpFrame(ap("100.64.9.9:1234"), ap("1.1.1.1:53"), 17)); ret != tcActShot {
		t.Fatalf("exhausted range: %d", ret)
	}
	reserved := udpFrame(ap("1.1.1.1:53"), netip.AddrPortFrom(netip.AddrFrom4(p.pub4), p.lo), 17)
	if ret, _ := run(in, reserved); ret != tcActOK {
		t.Fatalf("reserved port: %d", ret)
	}
	// Expiry and purge remove both directions.
	f := &fullCone{p: *p}
	f.purge(nil)
	var k [20]byte
	var v [16]byte
	it := p.egress.Iterate()
	if it.Next(&k, &v) {
		t.Fatal("purge left mappings")
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	var iv [32]byte
	if err := p.ingress.Lookup(uint32(p.lo)|4<<16, &iv); err != nil || iv != [32]byte{} {
		t.Fatalf("purge changed reserved port: %x, %v", iv, err)
	}
}

func TestFullConeBatch(t *testing.T) {
	var b fcBatch[int, int]
	calls, count := 0, 0
	err := b.scan(func(_ *ebpf.MapBatchCursor, keys, values any, _ *ebpf.BatchOptions) (int, error) {
		calls++
		if calls == 1 {
			for i := range fcBatchSize {
				keys.([]int)[i], values.([]int)[i] = i, -i
			}
			return fcBatchSize, nil
		}
		keys.([]int)[0], values.([]int)[0] = fcBatchSize, -fcBatchSize
		return 1, ebpf.ErrKeyNotExist
	}, func(k, v *int) error {
		if *k != count || *v != -count {
			t.Fatalf("entry %d: got %d, %d", count, *k, *v)
		}
		count++
		return nil
	})
	if err != nil || count != fcBatchSize+1 {
		t.Fatalf("processed %d entries: %v", count, err)
	}
	for _, failure := range []error{unix.EIO, unix.EINVAL, unix.ENOSPC, ebpf.ErrNotSupported} {
		var b fcBatch[int, int]
		err := b.scan(func(*ebpf.MapBatchCursor, any, any, *ebpf.BatchOptions) (int, error) {
			return 1, failure
		}, func(*int, *int) error {
			t.Fatal("processed invalid batch")
			return nil
		})
		if failure == unix.EIO {
			if !errors.Is(err, failure) || b.legacy {
				t.Fatalf("lost batch error: %v", err)
			}
		} else if err != nil || !b.legacy {
			t.Fatalf("no fallback for %v: %v", failure, err)
		}
	}
}

func TestFullConeSweep(t *testing.T) {
	for _, mode := range []string{"batch", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			f := &fullCone{p: fcParams{lo: 40000, hi: 40500}}
			f.out.legacy, f.in.legacy = mode == "legacy", mode == "legacy"
			if err := newFCMaps(&f.p); err != nil {
				if errors.Is(err, unix.EPERM) {
					t.Skip("requires BPF map permissions")
				}
				t.Fatal(err)
			}
			defer f.close()
			dev4 := netip.MustParseAddr("100.64.1.2")
			dev6 := netip.MustParseAddr("fd7a:115c:a1e0::1")
			put := func(dev netip.Addr, port uint16, out, in uint64) ([20]byte, uint32) {
				t.Helper()
				var k [20]byte
				copy(k[:], dev.AsSlice())
				binary.NativeEndian.PutUint16(k[16:], port)
				k[18] = 6
				if dev.Is4() {
					k[18] = 4
				}
				var v [16]byte
				binary.NativeEndian.PutUint16(v[:], port)
				binary.NativeEndian.PutUint64(v[8:], out)
				if err := f.p.egress.Put(&k, &v); err != nil {
					t.Fatal(err)
				}
				ik := uint32(port) | uint32(k[18])<<16
				var iv [32]byte
				copy(iv[:], k[:])
				binary.NativeEndian.PutUint64(iv[24:], in)
				if err := f.p.ingress.Put(&ik, &iv); err != nil {
					t.Fatal(err)
				}
				return k, ik
			}
			check := func(k [20]byte, ik uint32, want bool) {
				t.Helper()
				for _, err := range []error{f.p.egress.Lookup(&k, new([16]byte)), f.p.ingress.Lookup(&ik, new([32]byte))} {
					if (want && err != nil) || (!want && !errors.Is(err, ebpf.ErrKeyNotExist)) {
						t.Fatalf("mapping %x: want present=%t, lookup: %v", ik, want, err)
					}
				}
			}
			k4, i4 := put(dev4, 40000, 1, 11)
			k6, i6 := put(dev6, 40000, 1, 10)
			ko, io := put(dev6, 40001, 11, 1)
			for i := range fcBatchSize {
				put(dev4, uint16(40002+i), 1, 1)
			}
			f.sweep(func(last time.Duration) bool { return last > 10 }, nil)
			check(k4, i4, true)
			check(k6, i6, false)
			check(ko, io, true)
			f.purge(map[netip.Addr]key.NodePublic{dev4: {}})
			check(k4, i4, true)
			check(ko, io, false)
			f.sweep(func(last time.Duration) bool { return last > 11 }, nil)
			check(k4, i4, false)
			for _, m := range []*ebpf.Map{f.p.ingress, f.p.egress} {
				if k, err := m.NextKeyBytes(nil); err != nil || k != nil {
					t.Fatalf("leftover key %x: %v", k, err)
				}
			}
		})
	}
}

// A mix of active senders and receive-only mappings exercises both maps.
func BenchmarkFullConeSweep(b *testing.B) {
	f := &fullCone{p: fcParams{lo: 40000, hi: 41023}}
	if err := newFCMaps(&f.p); err != nil {
		if errors.Is(err, unix.EPERM) {
			b.Skip("requires BPF map permissions")
		}
		b.Fatal(err)
	}
	defer f.close()
	for port := f.p.lo; port <= f.p.hi; port++ {
		k := [20]byte{100, 64, 1, 2, 18: 4}
		binary.NativeEndian.PutUint16(k[16:], port)
		var v [16]byte
		binary.NativeEndian.PutUint16(v[:], port)
		binary.NativeEndian.PutUint64(v[8:], uint64(port%2))
		if err := f.p.egress.Put(&k, &v); err != nil {
			b.Fatal(err)
		}
		var iv [32]byte
		copy(iv[:], k[:])
		binary.NativeEndian.PutUint64(iv[24:], 1)
		if err := f.p.ingress.Put(uint32(port)|4<<16, &iv); err != nil {
			b.Fatal(err)
		}
	}
	for _, mode := range []string{"legacy", "batch"} {
		b.Run(mode, func(b *testing.B) {
			f.out.legacy, f.in.legacy = mode == "legacy", mode == "legacy"
			b.ReportAllocs()
			for b.Loop() {
				f.sweep(func(last time.Duration) bool { return last > 0 }, nil)
			}
			if mode == "batch" && (f.out.legacy || f.in.legacy) {
				b.Skip("batch lookup unavailable")
			}
		})
	}
}

func TestFullConeRules(t *testing.T) {
	n := &node{cfg: Config{}, dev: &device{}}
	l := &natLink{fc: &fullCone{p: fcParams{pub4: [4]byte{203, 0, 113, 5}}}}
	rules := n.natSetupRules(l)
	for _, want := range []string{"ip saddr 100.64.0.0/10 meta l4proto udp notrack", "ct state untracked jump udpout", "udpout ip daddr 203.0.113.5 drop", "udpout jump udpacl"} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q in\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "fd7a:115c:a1e0::/48 meta l4proto udp notrack") {
		t.Fatal("IPv6 untracked without IPv6 full cone")
	}
}
