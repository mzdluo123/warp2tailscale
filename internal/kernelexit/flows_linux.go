//go:build linux && cgo

package kernelexit

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine/filter"
	"warp2tailscale/internal/exit"
	"warp2tailscale/internal/policy"
	"warp2tailscale/internal/proxy"
)

type snapshot struct {
	randomizePort bool
	servers       []netip.AddrPort
	targets       []punchTarget
	local         map[netip.Addr]bool
	filtered      []string
	proxyPort     uint16
	peers         map[netip.Addr]key.NodePublic
	disco         map[[32]byte]key.DiscoPublic
	acl           *filter.Filter
	expires       time.Time
}

func (s *snapshot) allowed(src netip.Addr, dst netip.AddrPort) bool {
	return s.permits(src, dst, ipproto.TCP)
}

func (s *snapshot) permits(src netip.Addr, dst netip.AddrPort, proto ipproto.Proto) bool {
	if s == nil || src.Is4() != dst.Addr().Is4() {
		return false
	}
	if _, ok := s.peers[src]; !ok {
		return false
	}
	if s.local[dst.Addr()] {
		switch {
		case proto == ipproto.TCP && dst.Port() == peerAPIPort:
			// Same internet-access probe as Tailscale's exit-node PeerAPI.
			probe := netip.IPv4Unspecified()
			if src.Is6() {
				probe = netip.MustParseAddr("2000::")
			}
			return s.acl.CheckTCP(src, probe, 53) == filter.Accept
		case proto == ipproto.TCP && dst.Port() != 0 && dst.Port() == s.proxyPort:
		case proto == ipproto.ICMPv4 || proto == ipproto.ICMPv6:
		default:
			return false
		}
	} else if !policy.Allowed(dst) {
		return false
	}
	return s.acl.Check(src, dst.Addr(), dst.Port(), proto) == filter.Accept
}

type flow struct {
	src    netip.Addr
	dst    netip.AddrPort
	cancel context.CancelFunc
}

type node struct {
	probe    chan struct{}
	nat      *natLink
	ring     *uringRelay
	cfg      Config
	resolver *exit.Resolver
	proxy    *proxy.Server
	udp      map[tuple]*association
	idle     time.Duration
	ctx      context.Context
	fail     context.CancelCauseFunc
	dev      *device
	public   key.NodePublic
	state    atomic.Pointer[snapshot]
	mu       sync.Mutex
	flows    map[*flow]bool
	latest   *netmap.NetworkMap
	// brutalWarned limits the brutal fallback warning to one log line.
	brutalWarned atomic.Bool
	// quic is where UDP/443 QUIC is dropped: eBPF, userspace or off.
	quic string
}

func buildSnapshot(nm *netmap.NetworkMap, now time.Time) (*snapshot, string, error) {
	if nm.TKAEnabled {
		return nil, "", errors.New("tailnet lock is unsupported")
	}
	s := &snapshot{peers: make(map[netip.Addr]key.NodePublic), disco: make(map[[32]byte]key.DiscoPublic), expires: nm.SelfKeyExpiry()}
	if !s.expires.IsZero() && !now.Before(s.expires) {
		return nil, "", errors.New("expired self key")
	}
	s.randomizePort = nm.SelfNode.Valid() && nm.SelfNode.CapMap().Contains(nodecap.RandomizeClientPort)
	s.filtered = nm.DNS.ExitNodeFilteredSet
	s.local = make(map[netip.Addr]bool)
	for _, a := range nm.GetAddresses().All() {
		if a.IsSingleIP() && tsaddr.IsTailscaleIP(a.Addr()) {
			s.local[a.Addr()] = true
		}
	}
	var nets netipx.IPSetBuilder
	all := netip.MustParsePrefix("0.0.0.0/0")
	nets.AddPrefix(all)
	nets.AddPrefix(tsaddr.AllIPv6())
	local, err := nets.IPSet()
	if err != nil {
		return nil, "", err
	}
	s.acl = filter.New(nm.PacketFilter, nil, local, nil, nil, log.Printf)
	var entries []string
	if nm.GetMachineStatus() != tailcfg.MachineAuthorized || nm.SelfNode.Expired() {
		return s, "", nil
	}
	s.servers = stunServers(nm.DERPMap)
	approved := nm.SelfNode.AllowedIPs().AsSlice()
	v4, v6 := slices.Contains(approved, all), slices.Contains(approved, tsaddr.AllIPv6())
	for _, p := range nm.Peers {
		exp := p.KeyExpiry()
		// Control sets MachineAuthorized only on the self node; peers it sends
		// are already authorized.
		if p.Expired() || p.UnsignedPeerAPIOnly() || p.Key().IsZero() || p.DiscoKey().IsZero() || (!exp.IsZero() && !now.Before(exp)) {
			continue
		}
		var ips []string
		for _, a := range p.Addresses().All() {
			if a.Addr().Is4() && !v4 || a.Addr().Is6() && !v6 {
				continue
			}
			if !a.IsSingleIP() || !tsaddr.IsTailscaleIP(a.Addr()) || a.Addr().Is4In6() || s.local[a.Addr()] || !slices.Contains(p.AllowedIPs().AsSlice(), a) {
				continue
			}
			if _, used := s.peers[a.Addr()]; used {
				return nil, "", fmt.Errorf("duplicate peer address %v", a)
			}
			if !exp.IsZero() && (s.expires.IsZero() || exp.Before(s.expires)) {
				s.expires = exp
			}
			s.peers[a.Addr()] = p.Key()
			s.disco[p.DiscoKey().Raw32()] = p.DiscoKey()
			ips = append(ips, a.String())
		}
		if len(ips) > 0 {
			added := 0
			for _, ep := range p.Endpoints().All() {
				if added >= 4 || len(s.targets) >= 256 {
					break
				}
				if policy.Allowed(ep) {
					s.targets = append(s.targets, punchTarget{p.DiscoKey(), ep})
					added++
				}
			}
			raw := p.Key().Raw32()
			entries = append(entries, fmt.Sprintf("[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", base64.StdEncoding.EncodeToString(raw[:]), strings.Join(ips, ", ")))
		}
	}
	sort.Strings(entries)
	return s, strings.Join(entries, ""), nil
}

func (n *node) UpdateFullNetmap(nm *netmap.NetworkMap) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.latest = nm
	n.applyLocked(nm, time.Now())
}

// A peer can expire even if the control stream sends no map update. Rebuild
// from the last immutable map so other devices retain their live flows.
func (n *node) expire(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if s := n.state.Load(); s != nil && !s.expires.IsZero() && !now.Before(s.expires) {
		n.applyLocked(n.latest, now)
	}
}

func (n *node) applyLocked(nm *netmap.NetworkMap, now time.Time) {
	if nm.NodeKey != n.public {
		n.fail(errors.New("unexpected node key"))
		return
	}
	s, cfg, err := buildSnapshot(nm, now)
	if err != nil {
		n.fail(err)
		return
	}
	s.proxyPort = n.cfg.ProxyPort
	old := n.state.Load()
	if n.dev.jobs != nil && old == nil {
		if err := n.dev.inside(func() error {
			for addr := range s.local {
				if addr.Is6() && !n.dev.v6 {
					continue
				}
				args := []string{"addr", "replace", netip.PrefixFrom(addr, addr.BitLen()).String(), "dev", "wg0"}
				if addr.Is6() {
					args = append(args, "nodad")
				}
				if _, err := command(n.ctx, "", "ip", args...); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			n.fail(err)
			return
		}
	} else if old != nil && !maps.Equal(old.local, s.local) {
		n.fail(errors.New("local addresses changed; restart required"))
		return
	}
	for k, u := range n.udp {
		if !s.permits(k.src.Addr(), k.dst, ipproto.UDP) || old.peers[k.src.Addr()] != s.peers[k.src.Addr()] {
			u.close()
			delete(n.udp, k)
		}
	}
	for f := range n.flows {
		if !s.allowed(f.src, f.dst) || old.peers[f.src] != s.peers[f.src] {
			f.cancel()
		}
	}
	var grants string
	var changed bool
	if n.nat != nil {
		grants = natGrants(nm, s, n.nat.fc.params())
		changed = grants != n.nat.rules || old == nil || !maps.Equal(old.peers, s.peers)
		if changed {
			// Block forwarding during a peer or grant transition.
			if err := n.dev.inside(func() error {
				flush := "flush chain inet w2 acl\nflush chain inet w2 localping\n"
				if n.nat.fc != nil {
					flush += "flush chain inet w2 udpacl\n"
				}
				_, e := command(n.ctx, flush, "nft", "-f", "-")
				return e
			}); err != nil {
				n.fail(err)
				return
			}
			if n.nat.fc != nil {
				n.nat.fc.purge(s.peers)
			}
		}
	}
	select {
	case n.dev.updates <- cfg:
	case <-n.ctx.Done():
		return
	}
	select {
	case <-n.dev.applied:
	case <-n.ctx.Done():
		return
	}
	if changed {
		n.nat.epoch++
		head := fmt.Sprintf("add rule inet w2 acl ct direction reply ct mark != %d drop\nadd rule inet w2 acl ct direction original ct mark set %d\n", n.nat.epoch, n.nat.epoch)
		if err := n.dev.inside(func() error { _, e := command(n.ctx, head+grants, "nft", "-f", "-"); return e }); err != nil {
			n.fail(err)
			return
		}
		n.nat.rules = grants
	}
	n.state.Store(s)
	if old == nil || old.randomizePort != s.randomizePort || n.cfg.HolePunch && (!slices.Equal(old.targets, s.targets) || !slices.Equal(old.servers, s.servers)) {
		select {
		case n.probe <- struct{}{}:
		default:
		}
	}
	if old == nil || len(old.peers) != len(s.peers) {
		log.Printf("node=%v eligible peer addresses=%d", nm.GetAddresses().AsSlice(), len(s.peers))
	}
}

func (n *node) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			n.fail(err)
			return
		}
		src := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		dst := c.LocalAddr().(*net.TCPAddr).AddrPort()
		n.mu.Lock()
		state := n.state.Load()
		if !state.allowed(src, dst) {
			n.mu.Unlock()
			c.Close()
			continue
		}
		ctx, cancel := context.WithCancel(n.ctx)
		f := &flow{src, dst, cancel}
		if n.flows == nil {
			n.flows = make(map[*flow]bool)
		}
		n.flows[f] = true
		n.mu.Unlock()
		go func() {
			defer func() {
				cancel()
				c.Close()
				n.mu.Lock()
				delete(n.flows, f)
				n.mu.Unlock()
			}()
			if n.cfg.CC == "brutal" {
				n.setBrutal(c.(*net.TCPConn), state.peers[src])
			}
			if state.local[dst.Addr()] {
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				if dst.Port() == peerAPIPort {
					n.peerDNS(ctx, c)
				} else {
					n.proxy.ServeConn(ctx, c)
				}
				return
			}
			out, err := exit.DialDirectTCP(ctx, dst)
			if err != nil {
				return
			}
			defer out.Close()
			n.tunnel(ctx, c.(*net.TCPConn), out.(*net.TCPConn))
		}()
	}
}

func (n *node) tunnel(ctx context.Context, a, b *net.TCPConn) {
	if n.ring != nil && n.ring.run(ctx, a, b, n.idle) {
		return
	}
	relay(ctx, a, b, n.idle)
}

// Keep both endpoints as TCPConn so Go can splice on Linux.
func relay(ctx context.Context, a, b *net.TCPConn, idle time.Duration) {
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	done := make(chan struct{}, 1)
	copyHalf := func(dst, src *net.TCPConn) {
		if _, err := io.Copy(dst, src); err != nil || dst.CloseWrite() != nil {
			a.Close()
			b.Close()
		}
	}
	go func() { copyHalf(a, b); done <- struct{}{} }()
	go func() { copyHalf(b, a); done <- struct{}{} }()
	waitRelay(a, b, idle, done)
}

func waitRelay(a, b *net.TCPConn, idle time.Duration, done <-chan struct{}) {
	ticker := time.NewTicker(idle / 4)
	defer ticker.Stop()
	last := time.Now()
	var previous uint64
	for remaining := 2; remaining > 0; {
		select {
		case <-done:
			remaining--
		case now := <-ticker.C:
			count, err := progress(a)
			if count != previous {
				previous = count
				last = now
			}
			if err != nil || now.Sub(last) >= idle {
				a.Close()
				b.Close()
				ticker.Stop()
			}
		}
	}
}
