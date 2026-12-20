//go:build linux && cgo

package kernelexit

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"tailscale.com/disco"
	"tailscale.com/net/stun"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"warp2tailscale/internal/policy"
)

type endpointPublisher interface {
	SetEndpoints([]tailcfg.Endpoint) bool
	SetNetInfo(*tailcfg.NetInfo) bool
	SendUpdate(context.Context) error
}

func (n *node) openDiscovery(port uint16, dk key.DiscoPrivate) (*discovery, error) {
	d := &discovery{port: port, key: dk, pending: make(map[stun.TxID]stunProbe), mapped: make(map[netip.AddrPort]mapping), changed: make(chan struct{}, 1)}
	for i := range d.sockets {
		if i == 1 && !n.dev.v6 {
			continue
		}
		s, err := listenDiscovery(i == 1, port)
		if err != nil {
			d.close()
			return nil, err
		}
		d.sockets[i] = s
	}
	return d, nil
}

func (d *discovery) start(n *node) {
	for _, s := range d.sockets {
		if s != nil {
			go d.receive(n, s)
		}
	}
}

func (n *node) localIPs() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || n.nat != nil && iface.Name == n.nat.name {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := p.Addr().Unmap()
			if ip.IsGlobalUnicast() && !tsaddr.IsTailscaleIP(ip) {
				ips = append(ips, ip)
			}
		}
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	return slices.Compact(ips), nil
}

func (d *discovery) endpoints(explicit string, local []netip.Addr, now time.Time) []tailcfg.Endpoint {
	var out []tailcfg.Endpoint
	seen := map[netip.AddrPort]bool{}
	add := func(a netip.AddrPort, t tailcfg.EndpointType) {
		if !seen[a] && d.socket(a.Addr()) != nil {
			seen[a] = true
			out = append(out, tailcfg.Endpoint{Addr: a, Type: t})
		}
	}
	if ip, err := netip.ParseAddr(explicit); err == nil {
		add(netip.AddrPortFrom(ip, d.port), tailcfg.EndpointExplicitConf)
	}
	d.mu.Lock()
	var mapped []netip.AddrPort
	for server, m := range d.mapped {
		if now.Sub(m.seen) > 90*time.Second {
			delete(d.mapped, server)
			continue
		}
		mapped = append(mapped, m.endpoint)
	}
	d.mu.Unlock()
	slices.SortFunc(mapped, netip.AddrPort.Compare)
	for _, a := range mapped {
		add(a, tailcfg.EndpointSTUN)
	}
	for _, ip := range local {
		add(netip.AddrPortFrom(ip, d.port), tailcfg.EndpointLocal)
	}
	return out
}

// netInfo summarizes the STUN results the way netcheck reports them, so the
// control plane shows UDP, IPv6 and mapping behavior. No home DERP is set:
// this node cannot be reached through DERP.
func (d *discovery) netInfo(now time.Time) *tailcfg.NetInfo {
	ni := &tailcfg.NetInfo{}
	ni.OSHasIPv6.Set(d.sockets[1] != nil)
	var v4, v6 []netip.AddrPort
	d.mu.Lock()
	for _, m := range d.mapped {
		if now.Sub(m.seen) > 90*time.Second {
			continue
		}
		if m.endpoint.Addr().Is4() {
			v4 = append(v4, m.endpoint)
		} else {
			v6 = append(v6, m.endpoint)
		}
	}
	d.mu.Unlock()
	if len(v4)+len(v6) == 0 {
		return ni
	}
	ni.WorkingUDP.Set(true)
	ni.WorkingIPv6.Set(len(v6) > 0)
	if len(v4) > 1 || len(v6) > 1 {
		varies := slices.ContainsFunc(v4, func(a netip.AddrPort) bool { return a != v4[0] }) ||
			slices.ContainsFunc(v6, func(a netip.AddrPort) bool { return a != v6[0] })
		ni.MappingVariesByDestIP.Set(varies)
	}
	return ni
}

func publish(ctx context.Context, cl endpointPublisher, eps []tailcfg.Endpoint, ni *tailcfg.NetInfo, force bool) error {
	if len(eps) == 0 {
		return errors.New("no usable UDP endpoints")
	}
	changed := cl.SetEndpoints(eps)
	if changed {
		log.Printf("endpoints=%v", eps)
	}
	if cl.SetNetInfo(ni) {
		changed = true
	}
	if !changed && !force {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return cl.SendUpdate(ctx)
}

func (n *node) startDiscovery(cl endpointPublisher, dk key.DiscoPrivate) error {
	d, err := n.openDiscovery(n.dev.port, dk)
	if err != nil {
		return err
	}
	local, err := n.localIPs()
	if err != nil {
		d.close()
		return err
	}
	eps := d.endpoints(n.cfg.Endpoint, local, time.Now())
	d.start(n)
	if err = publish(n.ctx, cl, eps, d.netInfo(time.Now()), true); err != nil {
		d.close()
		return err
	}
	interval := n.cfg.PortRotation
	if n.cfg.Port != 0 {
		interval = 0
	}
	log.Printf("kernel exit endpoint=%s cc=%s endpoints=%v discovery=%s quic=%s rotation=%s", eps[0].Addr, n.cfg.CC, eps, d.sockets[0].filter, n.quic, interval)
	go n.maintainDiscovery(cl, d, local, interval)
	return nil
}

// Keep endpoint HTTP requests off the netmap/expiry and namespace threads.
func (n *node) maintainDiscovery(cl endpointPublisher, d *discovery, local []netip.Addr, interval time.Duration) {
	defer func() { d.close() }()
	var rotate <-chan time.Time
	if interval > 0 {
		t := time.NewTicker(interval)
		defer t.Stop()
		rotate = t.C
	}
	refresh := time.NewTicker(25 * time.Second)
	defer refresh.Stop()
	preferred := n.cfg.Port
	var retry bool
	// Coalesce rapid netmap changes without losing the last peer update.
	// Repeat once after a port change while peers learn the new endpoint.
	var followup <-chan time.Time
	for {
		timed := false
		select {
		case <-n.ctx.Done():
			return
		case <-rotate:
			timed = true
		case <-refresh.C:
			if ips, err := n.localIPs(); err == nil && len(ips) > 0 {
				local = ips
			}
		case <-n.probe:
			if followup != nil && preferred == n.preferredPort() {
				continue
			}
			if n.cfg.HolePunch {
				followup = time.After(2 * time.Second)
			}
		case <-followup:
			followup = nil
		case <-d.changed:
			// Publish a mapping without triggering another round of probes.
			retry = n.updateEndpoints(cl, d, local, retry)
			continue
		}
		want := n.preferredPort()
		if timed || want != preferred {
			if want != d.port {
				next, err := n.rotateDiscovery(cl, d, local, want)
				if err != nil {
					log.Printf("port change: %v", err)
					retry = true
				} else {
					d = next
					preferred = want
					retry = false
					if n.cfg.HolePunch {
						followup = time.After(2 * time.Second)
					}
					continue
				}
			} else {
				preferred = want
			}
		}
		if n.cfg.HolePunch {
			d.probe(n.state.Load(), n.public, local)
		}
		retry = n.updateEndpoints(cl, d, local, retry)
	}
}

func (n *node) updateEndpoints(cl endpointPublisher, d *discovery, local []netip.Addr, retry bool) bool {
	now := time.Now()
	err := publish(n.ctx, cl, d.endpoints(n.cfg.Endpoint, local, now), d.netInfo(now), retry)
	if err != nil {
		log.Printf("refresh endpoints: %v", err)
	}
	return err != nil
}

// Compare preferences, not the assigned port: repeated maps with :0
// must not trigger another rebind.
func (n *node) preferredPort() uint16 {
	if s := n.state.Load(); s != nil && s.randomizePort {
		return 0
	}
	return n.cfg.Port
}

func (d *device) setPort(port uint16) (uint16, error) {
	var actual uint16
	err := d.inside(func() error {
		if _, err := command(d.ctx, "", "wg", "set", "wg0", "listen-port", strconv.Itoa(int(port))); err != nil {
			return err
		}
		if port == 0 {
			if err := d.readPort(d.ctx); err != nil {
				return err
			}
		} else {
			d.port = port
		}
		actual = d.port
		return nil
	})
	return actual, err
}

func (n *node) rotateDiscovery(cl endpointPublisher, old *discovery, local []netip.Addr, preferred uint16) (*discovery, error) {
	// Ask Linux WireGuard to choose the ephemeral port, then attach the
	// discovery filters to the actual port. Keep the old filters for rollback.
	rollback := func() {
		if _, err := n.dev.setPort(old.port); err != nil {
			n.fail(fmt.Errorf("restore WireGuard port: %w", err))
		}
	}
	port, err := n.dev.setPort(preferred)
	if err != nil {
		rollback()
		return nil, err
	}
	next, err := n.openDiscovery(port, old.key)
	if err != nil {
		rollback()
		return nil, err
	}
	next.start(n)
	if n.cfg.HolePunch {
		next.probe(n.state.Load(), n.public, local)
		// If STUN was in use, give the new mapping a chance to be
		// included in the first update instead of advertising only LAN IPs.
		old.mu.Lock()
		hadMapping := len(old.mapped) > 0
		old.mu.Unlock()
		if hadMapping {
			select {
			case <-next.changed:
			case <-time.After(750 * time.Millisecond):
			case <-n.ctx.Done():
			}
		}
	}
	now := time.Now()
	eps := next.endpoints(n.cfg.Endpoint, local, now)
	if err = publish(n.ctx, cl, eps, next.netInfo(now), true); err != nil {
		next.close()
		rollback()
		now = time.Now()
		if restore := publish(n.ctx, cl, old.endpoints(n.cfg.Endpoint, local, now), old.netInfo(now), true); restore != nil {
			log.Printf("will retry restoring endpoints: %v", restore)
		}
		return nil, err
	}
	old.close()
	log.Printf("kernel port rotated old=%d new=%d endpoints=%v", old.port, port, eps)
	return next, nil
}

type punchTarget struct {
	peer     key.DiscoPublic
	endpoint netip.AddrPort
}

// Use numeric STUN addresses supplied by the coordination server. Bound
// fanout and avoid probing internal addresses supplied by other devices.
func stunServers(dm *tailcfg.DERPMap) []netip.AddrPort {
	if dm == nil {
		return nil
	}
	var out []netip.AddrPort
	count := map[bool]int{}
	for _, id := range dm.RegionIDs() {
		for _, node := range dm.Regions[id].Nodes {
			if node == nil || node.STUNPort < 0 || node.STUNPort > 65535 {
				continue
			}
			port := node.STUNPort
			if port == 0 {
				port = 3478
			}
			for _, ip := range []string{node.IPv4, node.IPv6} {
				a, err := netip.ParseAddr(ip)
				if err != nil {
					continue
				}
				ap := netip.AddrPortFrom(a, uint16(port))
				if policy.Allowed(ap) && count[a.Is6()] < 2 && !slices.Contains(out, ap) {
					count[a.Is6()]++
					out = append(out, ap)
				}
			}
		}
		if len(out) == 4 {
			break
		}
	}
	return out
}

func (d *discovery) probe(s *snapshot, public key.NodePublic, local []netip.Addr) {
	if s == nil {
		return
	}
	now := time.Now()
	d.mu.Lock()
	for id, q := range d.pending {
		if now.Sub(q.sent) > 10*time.Second {
			delete(d.pending, id)
		}
	}
	d.mu.Unlock()
	for _, server := range s.servers {
		sock := d.socket(server.Addr())
		if sock == nil || slices.Contains(local, server.Addr()) {
			continue
		}
		id := stun.NewTxID()
		d.mu.Lock()
		d.pending[id] = stunProbe{server, now}
		d.mu.Unlock()
		_ = sock.send(d.port, nil, server, stun.Request(id))
	}
	for _, t := range s.targets {
		sock := d.socket(t.endpoint.Addr())
		if sock == nil || slices.Contains(local, t.endpoint.Addr()) {
			continue
		}
		ping := &disco.Ping{NodeKey: public}
		rand.Read(ping.TxID[:])
		_ = sock.send(d.port, nil, t.endpoint, d.seal(t.peer, ping))
	}
}

func (d *discovery) handleSTUN(from netip.AddrPort, payload []byte, now time.Time) {
	id, addr, err := stun.ParseResponse(payload)
	if err != nil || !policy.Allowed(addr) || addr.Addr().Is4() != from.Addr().Is4() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	q, ok := d.pending[id]
	if !ok || q.server != from || now.Sub(q.sent) > 10*time.Second {
		return
	}
	delete(d.pending, id)
	old := d.mapped[from]
	d.mapped[from] = mapping{addr, now}
	if old.endpoint != addr {
		select {
		case d.changed <- struct{}{}:
		default:
		}
	}
}
