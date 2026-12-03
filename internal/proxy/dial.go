package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"warp2tailscale/internal/exit"
	"warp2tailscale/internal/policy"
)

type target struct {
	host string
	port uint16
}

func validDomain(host string) bool {
	name := strings.TrimSuffix(host, ".")
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Query absolute names directly, bypassing the host's resolver, hosts file and search domains.
func (s *Server) lookup(ctx context.Context, host string, typ dnsmessage.Type) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, err
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	wire, err = exit.PeerDNS(ctx, wire, s.DialTCP)
	if err != nil {
		return nil, err
	}
	var reply dnsmessage.Message
	if err = reply.Unpack(wire); err != nil {
		return nil, err
	}
	if reply.RCode != dnsmessage.RCodeSuccess || reply.Truncated {
		return nil, errors.New("DNS lookup failed")
	}
	aliases := map[string]string{}
	for _, r := range reply.Answers {
		if cn, ok := r.Body.(*dnsmessage.CNAMEResource); ok && r.Header.Class == dnsmessage.ClassINET {
			aliases[strings.ToLower(r.Header.Name.String())] = strings.ToLower(cn.CNAME.String())
		}
	}
	owner := strings.ToLower(name.String())
	for i := 0; aliases[owner] != ""; i++ {
		if i >= len(aliases) {
			return nil, errors.New("DNS alias loop")
		}
		owner = aliases[owner]
	}
	var ips []netip.Addr
	for _, r := range reply.Answers {
		if !strings.EqualFold(r.Header.Name.String(), owner) || r.Header.Type != typ || r.Header.Class != dnsmessage.ClassINET {
			continue
		}
		switch v := r.Body.(type) {
		case *dnsmessage.AResource:
			ips = append(ips, netip.AddrFrom4(v.A))
		case *dnsmessage.AAAAResource:
			ips = append(ips, netip.AddrFrom16(v.AAAA))
		}
	}
	return ips, nil
}

func (s *Server) dial(ctx context.Context, t target, dial Dial) (net.Conn, netip.AddrPort, error) {
	var zero netip.AddrPort
	if !s.Ready() || t.port == 0 {
		return nil, zero, errors.New("egress unavailable or invalid port")
	}
	try := func(ctx context.Context, ip netip.Addr) (net.Conn, netip.AddrPort, error) {
		dst := netip.AddrPortFrom(ip, t.port)
		if !policy.Allowed(dst) {
			return nil, zero, errors.New("destination denied")
		}
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		c, err := dial(attempt, dst)
		return c, dst, err
	}
	if ip, err := netip.ParseAddr(t.host); err == nil {
		return try(ctx, ip)
	}
	if !validDomain(t.host) {
		return nil, zero, errors.New("invalid destination name")
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	last := errors.New("no allowed addresses")
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		// Reserve time for the other family if the first has unreachable addresses.
		family, finish := context.WithTimeout(ctx, handshakeTimeout/2)
		query, cancel := context.WithTimeout(family, 5*time.Second)
		ips, err := s.lookup(query, t.host, typ)
		cancel()
		if err != nil {
			last = err
			finish()
			continue
		}
		for _, ip := range ips {
			if family.Err() != nil {
				break
			}
			c, dst, err := try(family, ip)
			if err == nil {
				finish()
				return c, dst, nil
			}
			last = err
		}
		finish()
	}
	return nil, zero, last
}
