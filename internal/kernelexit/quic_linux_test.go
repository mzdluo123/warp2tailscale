//go:build linux && cgo

package kernelexit

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"warp2tailscale/internal/exit"
)

// quicPacket builds a long-header payload: first byte, version, connection
// ID lengths, then raw token and length fields, padded to size.
func quicPacket(first byte, version uint32, dcid, scid int, rest []byte, size int) []byte {
	b := []byte{first, 0, 0, 0, 0, byte(dcid)}
	binary.BigEndian.PutUint32(b[1:], version)
	b = append(b, make([]byte, dcid)...)
	b = append(b, byte(scid))
	b = append(b, make([]byte, scid)...)
	b = append(b, rest...)
	if len(b) < size {
		b = append(b, make([]byte, size-len(b))...)
	}
	return b
}

// frame wraps a UDP payload in Ethernet, IP and UDP headers. BPF test runs
// of tc programs start at the Ethernet header, hence quicProgram(14).
func frame(v6 bool, port uint16, payload []byte, mutate func(ip []byte)) []byte {
	udp := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], port)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	udp = append(udp, payload...)
	eth := make([]byte, 14)
	var ip []byte
	if v6 {
		binary.BigEndian.PutUint16(eth[12:], 0x86dd)
		ip = make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(len(udp)))
		ip[6], ip[7] = 17, 64
	} else {
		binary.BigEndian.PutUint16(eth[12:], 0x0800)
		ip = make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
		ip[8], ip[9] = 64, 17
	}
	if mutate != nil {
		mutate(ip)
	}
	return append(append(eth, ip...), udp...)
}

func TestQUICFilterProgram(t *testing.T) {
	p, err := newQUICFilter(14)
	if errors.Is(err, os.ErrPermission) {
		t.Skip("loading BPF programs needs CAP_BPF or root")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	const v1, v2 = 1, 0x6b3343cf
	// Token length 0, then a 2-byte length covering the rest of 1200 bytes.
	initial := func(first byte, version uint32, size int) []byte {
		hdr := 7 + 8 + 1 + 2
		return quicPacket(first, version, 8, 0, []byte{0, 0x40 | byte((size-hdr)>>8), byte(size - hdr)}, size)
	}
	handshake := quicPacket(0xe0, v1, 8, 8, []byte{0x40, 60}, 100)
	cases := map[string]struct {
		payload []byte
		drop    bool
	}{
		"v1 initial":          {initial(0xc3, v1, 1200), true},
		"v1 initial short":    {initial(0xc3, v1, 1199), false},
		"v1 retry":            {quicPacket(0xf0, v1, 8, 8, nil, 100), false},
		"v1 handshake":        {handshake, true},
		"v1 0-rtt 4-byte len": {quicPacket(0xd0, v1, 4, 4, []byte{0x80, 0, 0, 40}, 100), true},
		"v2 initial":          {initial(0xd3, v2, 1250), true},
		"v2 retry":            {quicPacket(0xc0, v2, 8, 8, nil, 1200), false},
		"unknown version":     {initial(0xc3, 0x0a0a0a0a, 1200), false},
		"short header":        {initial(0x43, v1, 1200), false},
		"dcid too long":       {quicPacket(0xe0, v1, 21, 0, []byte{0x40, 60}, 100), false},
		"length too small":    {quicPacket(0xe0, v1, 8, 8, []byte{19}, 100), false},
		"length past end":     {quicPacket(0xe0, v1, 8, 8, []byte{0x40, 200}, 100), false},
		"8-byte token":        {quicPacket(0xc0, v1, 8, 0, []byte{0xc0, 0, 0, 0, 0, 0, 0, 0, 0x44, 0}, 1200), true},
		"token past end":      {quicPacket(0xc0, v1, 8, 0, []byte{0x7f, 0xff}, 1200), false},
		"tiny":                {[]byte{0xc0, 0, 0, 0, 1, 0}, false},
	}
	run := func(name string, pkt []byte, want bool) {
		t.Helper()
		ret, err := p.Run(&ebpf.RunOptions{Data: pkt})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := ret == tcActShot; got != want {
			t.Errorf("%s: drop=%v want %v (ret %d)", name, got, want, ret)
		}
	}
	for name, c := range cases {
		if got := exit.IsQUICClientLongHeader(c.payload); got != c.drop {
			t.Fatalf("%s: userspace matcher says %v", name, got)
		}
		for _, v6 := range []bool{false, true} {
			run(name, frame(v6, 443, c.payload, nil), c.drop)
		}
	}
	q := initial(0xc3, v1, 1200)
	run("other port", frame(false, 444, q, nil), false)
	run("IPv4 fragment", frame(false, 443, q, func(ip []byte) { ip[6] = 0x20 }), false)
	run("IPv6 extension header", frame(true, 443, q, func(ip []byte) { ip[6] = 0 }), false)
}
