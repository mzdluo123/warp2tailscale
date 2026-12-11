package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A dedicated length-prefixed DNS exchange, just like the selected egress.
// Include a private address and an unrelated public RR in the reply.
func dnsDial(t *testing.T) Dial {
	return func(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
		if dst.String() != "1.1.1.1:53" {
			t.Errorf("unexpected DNS destination %v", dst)
			return nil, errors.New("wrong resolver")
		}
		c, u := net.Pipe()
		go func() {
			defer u.Close()
			size, err := readBytes(u, 2)
			if err != nil {
				return
			}
			b, err := readBytes(u, int(binary.BigEndian.Uint16(size)))
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if err = q.Unpack(b); err != nil {
				t.Error(err)
				return
			}
			q.Response = true
			question := q.Questions[0]
			hdr := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET}
			if question.Type == dnsmessage.TypeA {
				q.Answers = append(q.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AResource{A: [4]byte{10, 0, 0, 1}}})
				if question.Name.String() == "public.test." {
					q.Answers = append(q.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AResource{A: [4]byte{8, 8, 8, 8}}})
				}
				hdr.Name = dnsmessage.MustNewName("unrelated.test.")
				q.Answers = append(q.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AResource{A: [4]byte{9, 9, 9, 9}}})
			} else if question.Name.String() == "public.test." {
				q.Answers = append(q.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2606:4700::1111").As16()}})
			}
			b, err = q.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			u.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
		}()
		return c, nil
	}
}

func TestDestination(t *testing.T) {
	s := Server{DialTCP: dnsDial(t), Ready: func() bool { return true }}
	var mu sync.Mutex
	var attempts []netip.Addr
	dial := func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		mu.Lock()
		attempts = append(attempts, dst.Addr())
		mu.Unlock()
		if dst.Addr().Is6() {
			return nil, errors.New("no v6 route")
		}
		return echoDial(ctx, dst)
	}
	// IPv6 is tried first; its failure starts IPv4 at once.
	c, ap, err := s.dial(t.Context(), target{"public.test", 443}, dial)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if ap.String() != "8.8.8.8:443" || len(attempts) != 2 || attempts[0].String() != "2606:4700::1111" {
		t.Fatal(ap, attempts)
	}
	// Datagram destinations keep IPv4 first.
	c, ap, err = s.dialDatagram(t.Context(), target{"public.test", 53}, dial)
	if err != nil || ap.String() != "8.8.8.8:53" {
		t.Fatal(ap, err)
	}
	c.Close()
	attempts = nil
	for _, host := range []string{"private.test", "::1", "100.64.0.1", "127.0.0.1", "::ffff:8.8.8.8", "bad host", "a..test"} {
		if _, _, err = s.dial(t.Context(), target{host, 443}, dial); err == nil {
			t.Error("allowed", host)
		}
	}
	if len(attempts) != 0 {
		t.Fatal("dialed denied address", attempts)
	}
}

// staticDNS answers A and AAAA after the given delays.
func staticDNS(v4, v6 []string, delay4, delay6 time.Duration) func(context.Context, []byte) ([]byte, error) {
	return func(ctx context.Context, wire []byte) ([]byte, error) {
		var m dnsmessage.Message
		if err := m.Unpack(wire); err != nil {
			return nil, err
		}
		q := m.Questions[0]
		m.Response = true
		ips, delay := v4, delay4
		if q.Type == dnsmessage.TypeAAAA {
			ips, delay = v6, delay6
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		for _, ip := range ips {
			a := netip.MustParseAddr(ip)
			hdr := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET}
			if a.Is4() {
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AResource{A: a.As4()}})
			} else {
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
			}
		}
		return m.Pack()
	}
}

func TestHappyEyeballs(t *testing.T) {
	type attempt struct {
		ip string
		at time.Duration
	}
	run := func(t *testing.T, dns func(context.Context, []byte) ([]byte, error), works func(netip.Addr) bool) (netip.AddrPort, []attempt, error) {
		t.Helper()
		s := &Server{DNS: dns, Ready: func() bool { return true }}
		var mu sync.Mutex
		var log []attempt
		start := time.Now()
		c, dst, err := s.dial(t.Context(), target{"public.test", 443}, func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			mu.Lock()
			log = append(log, attempt{dst.Addr().String(), time.Since(start)})
			mu.Unlock()
			if works(dst.Addr()) {
				return echoDial(ctx, dst)
			}
			<-ctx.Done() // blackholed: only the race or the attempt timeout ends it
			return nil, ctx.Err()
		})
		if c != nil {
			c.Close()
		}
		mu.Lock()
		defer mu.Unlock()
		return dst, append([]attempt(nil), log...), err
	}
	v4 := []string{"8.8.8.8", "8.8.4.4"}
	v6 := []string{"2606:4700::1111", "2606:4700::1001"}

	t.Run("blackholed IPv6 falls back after the attempt delay", func(t *testing.T) {
		dst, log, err := run(t, staticDNS(v4, v6, 0, 0), func(a netip.Addr) bool { return a.Is4() })
		if err != nil || dst.Addr().String() != "8.8.8.8" {
			t.Fatal(dst, err, log)
		}
		if len(log) != 2 || log[0].ip != v6[0] || log[1].at < attemptDelay || log[1].at > attemptDelay+time.Second {
			t.Fatal(log)
		}
	})
	t.Run("IPv4 answer waits briefly for AAAA", func(t *testing.T) {
		dst, log, err := run(t, staticDNS(v4, v6, 0, 20*time.Millisecond), func(netip.Addr) bool { return true })
		if err != nil || !dst.Addr().Is6() || len(log) != 1 {
			t.Fatal(dst, err, log)
		}
	})
	t.Run("slow AAAA does not hold IPv4 back", func(t *testing.T) {
		dst, log, err := run(t, staticDNS(v4, v6, 0, 2*time.Second), func(netip.Addr) bool { return true })
		if err != nil || !dst.Addr().Is4() || log[0].at > resolutionDelay+time.Second {
			t.Fatal(dst, err, log)
		}
	})
	t.Run("families interleave", func(t *testing.T) {
		_, log, err := run(t, staticDNS(v4, v6, 0, 0), func(a netip.Addr) bool { return a.String() == "8.8.4.4" })
		if err != nil || len(log) != 4 {
			t.Fatal(err, log)
		}
		for i, want := range []string{v6[0], v4[0], v6[1], v4[1]} {
			if log[i].ip != want {
				t.Fatal(log)
			}
		}
	})
}

func associateTest(t *testing.T, c net.Conn) *net.UDPAddr {
	t.Helper()
	c.Write([]byte{5, 1, 0})
	expect(t, c, []byte{5, 0})
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	expect(t, c, []byte{5, 0, 0})
	target, err := readTarget(c)
	if err != nil {
		t.Fatal(err)
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(target.host), target.port))
}

func TestUDPAssociate(t *testing.T) {
	for _, dnsOnly := range []bool{false, true} {
		name := "all"
		if dnsOnly {
			name = "dns-only"
		}
		t.Run(name, func(t *testing.T) {
			closed := make(chan struct{}, 8)
			f := serveTest(t, &Server{DialTCP: dnsDial(t), DNSOnly: dnsOnly, BlockQUIC: true, DialUDP: func(_ context.Context, _ netip.AddrPort) (net.Conn, error) {
				c, u := net.Pipe()
				go func() { io.Copy(u, u); u.Close(); closed <- struct{}{} }()
				return c, nil
			}})
			control := f.connect(t)
			relay := associateTest(t, control)
			udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			if e != nil {
				t.Fatal(e)
			}
			defer udp.Close()
			ip4 := netip.MustParseAddrPort("8.8.8.8:53")
			plain := append(appendAddress([]byte{0, 0, 0}, ip4), "dns"...)
			foreign, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.2")})
			if e != nil {
				t.Fatal(e)
			}
			defer foreign.Close()
			foreign.WriteToUDP(plain, relay)
			frag := bytes.Clone(plain)
			frag[2] = 1
			udp.WriteToUDP(frag, relay)
			quic := append([]byte{0xd0, 0, 0, 0, 1, 0, 0, 20}, make([]byte, 20)...)
			port443 := netip.MustParseAddrPort("8.8.8.8:443")
			udp.WriteToUDP(append(appendAddress([]byte{0, 0, 0}, port443), quic...), relay)
			if dnsOnly {
				udp.WriteToUDP(append(appendAddress([]byte{0, 0, 0}, port443), "plain"...), relay)
			}
			domain := append([]byte{0, 0, 0, 3, 11}, "public.test"...)
			udp.WriteToUDP(append(domain, 0, 53, 'd', 'n', 's'), relay)
			recv := func(want []byte) {
				t.Helper()
				udp.SetReadDeadline(time.Now().Add(time.Second))
				b := make([]byte, 512)
				n, _, err := udp.ReadFromUDP(b)
				if err != nil || !bytes.Equal(b[:n], want) {
					t.Fatalf("got %x, want %x (%v)", b[:n], want, err)
				}
			}
			recv(plain)
			v6 := append(appendAddress([]byte{0, 0, 0}, netip.MustParseAddrPort("[2606:4700::1111]:53")), "v6"...)
			udp.WriteToUDP(v6, relay)
			recv(v6)
			if !dnsOnly {
				ok := append(appendAddress([]byte{0, 0, 0}, port443), "allowed"...)
				udp.WriteToUDP(ok, relay)
				recv(ok)
			}
			control.Close()
			count := 2
			if !dnsOnly {
				count++
			}
			for range count {
				select {
				case <-closed:
				case <-time.After(time.Second):
					t.Fatal("upstream survived control close")
				}
			}
		})
	}
}
func TestUDPIdle(t *testing.T) {
	f := serveTest(t, &Server{IdleTimeout: 50 * time.Millisecond})
	control := f.connect(t)
	relay := associateTest(t, control)
	if _, err := control.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("expected idle close", err)
	}
	// The idle association must release its listener while the proxy keeps serving.
	deadline := time.Now().Add(time.Second)
	for {
		pc, err := net.ListenUDP("udp", relay)
		if err == nil {
			pc.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
}
