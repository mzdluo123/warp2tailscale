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
	if s.DNS != nil {
		wire, err = s.DNS(ctx, wire)
	} else {
		wire, err = exit.PeerDNS(ctx, wire, s.DialTCP)
	}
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

// Happy Eyeballs v2 timings (RFC 8305 sections 3 and 5).
var (
	resolutionDelay = 50 * time.Millisecond
	attemptDelay    = 250 * time.Millisecond
)

const attemptTimeout = 5 * time.Second

var errDenied = errors.New("destination denied")

type family struct {
	ips []netip.Addr
	err error
	v6  bool
}

// resolve queries AAAA and A concurrently. Each answer arrives on the channel.
func (s *Server) resolve(ctx context.Context, host string) <-chan family {
	answers := make(chan family, 2)
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeA} {
		go func() {
			query, cancel := context.WithTimeout(ctx, 5*time.Second)
			ips, err := s.lookup(query, host, typ)
			cancel()
			answers <- family{ips, err, typ == dnsmessage.TypeAAAA}
		}()
	}
	return answers
}

func (s *Server) check(t target) (netip.Addr, bool, error) {
	if !s.Ready() || t.port == 0 {
		return netip.Addr{}, false, errors.New("egress unavailable or invalid port")
	}
	if ip, err := netip.ParseAddr(t.host); err == nil {
		return ip, true, nil
	}
	if !validDomain(t.host) {
		return netip.Addr{}, false, errors.New("invalid destination name")
	}
	return netip.Addr{}, false, nil
}

func (s *Server) attempt(ctx context.Context, ip netip.Addr, port uint16, dial Dial) (net.Conn, netip.AddrPort, error) {
	dst := netip.AddrPortFrom(ip, port)
	if !policy.Allowed(dst) {
		return nil, dst, errDenied
	}
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	c, err := dial(ctx, dst)
	return c, dst, err
}

// dial connects a stream to t. Names resolve over both families at once and
// connection attempts race with Happy Eyeballs: IPv6 first, families
// interleaved, a new attempt every 250 ms or as soon as one fails.
func (s *Server) dial(ctx context.Context, t target, dial Dial) (net.Conn, netip.AddrPort, error) {
	ip, literal, err := s.check(t)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	if literal {
		return s.attempt(ctx, ip, t.port, dial)
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	answers := s.resolve(ctx, t.host)

	type outcome struct {
		c   net.Conn
		dst netip.AddrPort
		err error
	}
	results := make(chan outcome)
	inflight, pending := 0, 2
	defer func() {
		// Close connections that finish after a winner or a timeout.
		go func(n int) {
			for range n {
				if r := <-results; r.c != nil {
					r.c.Close()
				}
			}
		}(inflight)
	}()
	var queue [2][]netip.Addr // [0] IPv6, [1] IPv4
	nextV6, ready := true, false
	last := errors.New("no allowed addresses")
	var delay, next <-chan time.Time
	start := func() {
		next = nil
		if !ready {
			return
		}
		for range 2 {
			f := 1
			if nextV6 {
				f = 0
			}
			if len(queue[f]) == 0 {
				nextV6 = !nextV6
				continue
			}
			ip := queue[f][0]
			queue[f] = queue[f][1:]
			nextV6 = !nextV6
			inflight++
			go func() {
				c, dst, err := s.attempt(ctx, ip, t.port, dial)
				results <- outcome{c, dst, err}
			}()
			next = time.After(attemptDelay)
			return
		}
	}
	for {
		if pending == 0 && inflight == 0 && len(queue[0])+len(queue[1]) == 0 {
			return nil, netip.AddrPort{}, last
		}
		select {
		case a := <-answers:
			pending--
			if a.err != nil {
				last = a.err
			}
			f := 1
			if a.v6 {
				f = 0
			}
			for _, ip := range a.ips {
				if policy.Allowed(netip.AddrPortFrom(ip, t.port)) {
					queue[f] = append(queue[f], ip)
				} else {
					last = errDenied
				}
			}
			switch {
			case !ready && (a.v6 || pending == 0):
				ready = true
				start()
			case !ready:
				// IPv4 answered first: give AAAA a moment before dialing.
				delay = time.After(resolutionDelay)
			case inflight == 0 || next == nil:
				start()
			}
		case <-delay:
			delay = nil
			if !ready {
				ready = true
				start()
			}
		case <-next:
			start()
		case r := <-results:
			inflight--
			if r.err == nil {
				return r.c, r.dst, nil
			}
			last = r.err
			start()
		case <-ctx.Done():
			return nil, netip.AddrPort{}, ctx.Err()
		}
	}
}

// dialDatagram picks a UDP destination. Without a handshake there is nothing to
// race, so it keeps the earlier order: every IPv4 address, then IPv6.
func (s *Server) dialDatagram(ctx context.Context, t target, dial Dial) (net.Conn, netip.AddrPort, error) {
	ip, literal, err := s.check(t)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	if literal {
		return s.attempt(ctx, ip, t.port, dial)
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	var families [2][]netip.Addr // [0] IPv4, [1] IPv6
	last := errors.New("no allowed addresses")
	answers := s.resolve(ctx, t.host)
	for range 2 {
		select {
		case a := <-answers:
			if a.err != nil {
				last = a.err
			}
			if a.v6 {
				families[1] = a.ips
			} else {
				families[0] = a.ips
			}
		case <-ctx.Done():
			return nil, netip.AddrPort{}, ctx.Err()
		}
	}
	for _, ips := range families {
		for _, ip := range ips {
			c, dst, err := s.attempt(ctx, ip, t.port, dial)
			if err == nil {
				return c, dst, nil
			}
			last = err
		}
	}
	return nil, netip.AddrPort{}, last
}
