//go:build linux && cgo

package kernelexit

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine/filter"

	"warp2tailscale/internal/policy"
)

type snapshot struct {
	peers   map[netip.Addr]key.NodePublic
	disco   map[[32]byte]key.DiscoPublic
	acl     *filter.Filter
	expires time.Time
}

func (s *snapshot) allowed(src netip.Addr, dst netip.AddrPort) bool {
	if s == nil || !dst.Addr().Is4() || !policy.Allowed(dst) {
		return false
	}
	_, ok := s.peers[src]
	return ok && s.acl.CheckTCP(src, dst.Addr(), dst.Port()) == filter.Accept
}

type flow struct {
	src    netip.Addr
	dst    netip.AddrPort
	cancel context.CancelFunc
}

type node struct {
	idle   time.Duration
	ctx    context.Context
	fail   context.CancelCauseFunc
	dev    *device
	public key.NodePublic
	state  atomic.Pointer[snapshot]
	mu     sync.Mutex
	flows  map[*flow]bool
	latest *netmap.NetworkMap
}

var overlay = netip.MustParsePrefix("100.64.0.0/10")

func buildSnapshot(nm *netmap.NetworkMap, now time.Time) (*snapshot, string, error) {
	if nm.TKAEnabled {
		return nil, "", errors.New("tailnet lock is unsupported")
	}
	s := &snapshot{peers: make(map[netip.Addr]key.NodePublic), disco: make(map[[32]byte]key.DiscoPublic), expires: nm.SelfKeyExpiry()}
	if !s.expires.IsZero() && !now.Before(s.expires) {
		return nil, "", errors.New("expired self key")
	}
	var nets netipx.IPSetBuilder
	all := netip.MustParsePrefix("0.0.0.0/0")
	nets.AddPrefix(all)
	local, err := nets.IPSet()
	if err != nil {
		return nil, "", err
	}
	s.acl = filter.New(nm.PacketFilter, nil, local, nil, nil, log.Printf)
	var entries []string
	if nm.GetMachineStatus() != tailcfg.MachineAuthorized || nm.SelfNode.Expired() || !slices.Contains(nm.SelfNode.AllowedIPs().AsSlice(), all) {
		return s, "", nil
	}
	for _, p := range nm.Peers {
		exp := p.KeyExpiry()
		if !p.MachineAuthorized() || p.Expired() || p.UnsignedPeerAPIOnly() || p.Key().IsZero() || p.DiscoKey().IsZero() || (!exp.IsZero() && !now.Before(exp)) {
			continue
		}
		for _, a := range p.Addresses().All() {
			if a.Bits() != 32 || !overlay.Contains(a.Addr()) || !slices.Contains(p.AllowedIPs().AsSlice(), a) {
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
			raw := p.Key().Raw32()
			entries = append(entries, fmt.Sprintf("[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", base64.StdEncoding.EncodeToString(raw[:]), a))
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
	old := n.state.Load()
	for f := range n.flows {
		if !s.allowed(f.src, f.dst) || old.peers[f.src] != s.peers[f.src] {
			f.cancel()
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
	n.state.Store(s)
	if old == nil || len(old.peers) != len(s.peers) {
		log.Printf("node=%v eligible IPv4 peers=%d", nm.GetAddresses().AsSlice(), len(s.peers))
	}
}

func (n *node) serve() {
	for {
		c, err := n.dev.listener.Accept()
		if err != nil {
			n.fail(err)
			return
		}
		src := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		dst := c.LocalAddr().(*net.TCPAddr).AddrPort()
		n.mu.Lock()
		if !n.state.Load().allowed(src, dst) {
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
			dial := net.Dialer{Timeout: 10 * time.Second}
			out, err := dial.DialContext(ctx, "tcp4", dst.String())
			if err != nil {
				return
			}
			defer out.Close()
			relay(ctx, c.(*net.TCPConn), out.(*net.TCPConn), n.idle)
		}()
	}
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
