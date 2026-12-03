package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

func field(r io.Reader) ([]byte, error) {
	n, err := readBytes(r, 1)
	if err != nil {
		return nil, err
	}
	if n[0] == 0 {
		return nil, errors.New("empty SOCKS field")
	}
	return readBytes(r, int(n[0]))
}

func readTarget(r io.Reader) (target, error) {
	var t target
	kind, err := readBytes(r, 1)
	if err != nil {
		return t, err
	}
	var b []byte
	switch kind[0] {
	case 1:
		b, err = readBytes(r, 4)
	case 4:
		b, err = readBytes(r, 16)
	case 3:
		b, err = field(r)
	default:
		return t, errors.New("invalid address type")
	}
	if err != nil {
		return t, err
	}
	if kind[0] == 3 {
		t.host = string(b)
	} else {
		ip, _ := netip.AddrFromSlice(b)
		t.host = ip.String()
	}
	p, err := readBytes(r, 2)
	if err == nil {
		t.port = binary.BigEndian.Uint16(p)
	}
	return t, err
}

func appendAddress(b []byte, ap netip.AddrPort) []byte {
	ip := ap.Addr().Unmap()
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	}
	if ip.Is4() {
		b = append(b, 1)
	} else {
		b = append(b, 4)
	}
	b = append(b, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, ap.Port())
}
func (f *session) reply(code byte, bind netip.AddrPort) error {
	_, err := f.Write(appendAddress([]byte{5, code, 0}, bind))
	return err
}

func (f *session) socks(ctx context.Context) {
	var zero netip.AddrPort
	if _, err := readBytes(f, 1); err != nil {
		return
	}
	methods, err := field(f)
	if err != nil {
		return
	}
	method := byte(255)
	if bytes.IndexByte(methods, 2) >= 0 {
		method = 2
	} else if bytes.IndexByte(methods, 0) >= 0 {
		method = 0
		if err := f.selectCongestionControl(ctx, "", ""); err != nil {
			method = 255
		}
	}
	if _, err = f.Write([]byte{5, method}); err != nil || method == 255 {
		return
	}
	if method == 2 {
		ver, err := readBytes(f, 1)
		if err != nil || ver[0] != 1 {
			return
		}
		user, err := field(f)
		if err != nil {
			return
		}
		pass, err := field(f)
		if err != nil || f.selectCongestionControl(ctx, string(user), string(pass)) != nil {
			f.Write([]byte{1, 1})
			return
		}
		if _, err = f.Write([]byte{1, 0}); err != nil {
			return
		}
	}
	h, err := readBytes(f, 3)
	if err != nil || h[0] != 5 || h[2] != 0 {
		return
	}
	t, err := readTarget(f)
	if err != nil {
		f.reply(8, zero)
		return
	}
	switch h[1] {
	case 1:
		c, dst, err := f.dial(ctx, t, f.DialTCP)
		if err != nil {
			f.reply(4, zero)
			return
		}
		defer c.Close()
		bind, _ := addrPort(c.LocalAddr())
		if f.reply(0, bind) == nil {
			f.tunnel(ctx, f.peekConn, c, dst)
		}
	case 3:
		f.associate(ctx, t)
	default:
		f.reply(7, zero)
	}
}
