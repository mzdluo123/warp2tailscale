//go:build linux && cgo

package kernelexit

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Diniboy1123/usque/bridge/destination"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/netmap"
)

// Never flush another application's firewall. Host forwarding that was off
// is turned on for the NAT link only and restored on exit (restore).
type natLink struct {
	name  string
	six   bool
	rules string
	epoch uint32
	// restore holds host sysctls (relative to /proc/sys/net) and the values
	// to write back, in order.
	restore [][2]string
}

func (l *natLink) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Closing the private network namespace also destroys both veth ends.
	if _, err := net.InterfaceByName(l.name); err == nil {
		_, _ = command(ctx, "", "ip", "link", "del", l.name)
	}
	// Turn forwarding off before the guard rules disappear.
	for i := len(l.restore) - 1; i >= 0; i-- {
		if err := writeNetSysctl(l.restore[i][0], l.restore[i][1]); err != nil {
			log.Printf("NAT cleanup: %v", err)
		}
	}
	if _, err := command(ctx, "", "nft", "delete", "table", "inet", l.name); err != nil {
		log.Printf("NAT cleanup: %v", err)
	}
}

func readNetSysctl(path string) string {
	b, _ := os.ReadFile("/proc/sys/net/" + path)
	return strings.TrimSpace(string(b))
}

func writeNetSysctl(path, value string) error {
	if err := os.WriteFile("/proc/sys/net/"+path, []byte(value), 0); err != nil {
		return fmt.Errorf("sysctl net/%s=%s: %w", path, value, err)
	}
	return nil
}

// enableForwarding turns on the host forwarding the caller found off and
// records how to undo it. IPv6 forwarding makes interfaces ignore router
// advertisements, so interfaces that accept them switch to accept_ra=2 first.
func (l *natLink) enableForwarding(four, six bool) error {
	set := func(path, value string) error {
		old := readNetSysctl(path)
		if err := writeNetSysctl(path, value); err != nil {
			return err
		}
		l.restore = append(l.restore, [2]string{path, old})
		return nil
	}
	if four {
		if err := set("ipv4/ip_forward", "1"); err != nil {
			return err
		}
	}
	if !six {
		return nil
	}
	dirs, err := os.ReadDir("/proc/sys/net/ipv6/conf")
	if err != nil {
		return err
	}
	for _, d := range dirs {
		if p := "ipv6/conf/" + d.Name() + "/accept_ra"; d.Name() != "all" && d.Name() != l.name && readNetSysctl(p) == "1" {
			if err := set(p, "2"); err != nil {
				return err
			}
		}
	}
	return set("ipv6/conf/all/forwarding", "1")
}

func (n *node) setupNAT() error {
	var id [6]byte
	rand.Read(id[:])
	l := &natLink{name: fmt.Sprintf("w2%x", id), six: n.dev.v6}
	// A random point-to-point link, with only connected routes on the host.
	v4 := netip.AddrFrom4([4]byte{169, 254, 1 + id[0]%100, id[1]&252 | 1})
	v6 := netip.MustParseAddr(fmt.Sprintf("fd%02x:%x:%x:%x::1", id[0], id[1:3], id[3:5], id[5]))
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if subnet, ok := a.(*net.IPNet); ok && (subnet.Contains(v4.AsSlice()) || l.six && subnet.Contains(v6.AsSlice())) {
			return fmt.Errorf("NAT transit address conflicts with %s", a)
		}
	}
	ctx := n.ctx
	if _, err = command(ctx, "", "ip", "link", "add", l.name, "type", "veth", "peer", "name", "uplink", "netns", n.dev.path); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			l.close()
		}
	}()
	// Forwarding this program turns on carries only the NAT link's traffic;
	// the guard is in place before forwarding starts.
	four := readNetSysctl("ipv4/ip_forward") != "1"
	six := l.six && readNetSysctl("ipv6/conf/all/forwarding") != "1"
	var guard string
	for family, on := range map[string]bool{"ipv4": four, "ipv6": six} {
		if on {
			guard += fmt.Sprintf("  meta nfproto %s iifname != \"%s\" oifname != \"%s\" drop\n", family, l.name, l.name)
		}
	}
	// Host-side packets may never terminate on a host service, even when a
	// public address belongs to the host. Permit only neighbor discovery.
	host := fmt.Sprintf(`create table inet %[1]s
table inet %[1]s {
 chain input {
  type filter hook input priority -10; policy accept;
  iifname "%[1]s" icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
  iifname "%[1]s" drop
 }
 chain forward {
  type filter hook forward priority -10; policy accept;
%[2]s  iifname "%[1]s" ct status dnat drop
  oifname "%[1]s" ct state != { established, related } drop
 }
 chain post {
  type nat hook postrouting priority srcnat - 1; policy accept;
  iifname "%[1]s" masquerade
 }
}
`, l.name, guard)
	if _, err = command(ctx, host, "nft", "-f", "-"); err != nil {
		return err
	}
	if err = l.enableForwarding(four, six); err != nil {
		return fmt.Errorf("host forwarding: %w", err)
	}
	hostCmds := []string{"addr add " + v4.String() + "/30 dev " + l.name, "link set " + l.name + " up"}
	inner := []string{"addr add " + v4.Next().String() + "/30 dev uplink", "link set uplink up", "route add default via " + v4.String()}
	if l.six {
		hostCmds = append(hostCmds, "-6 addr add "+v6.String()+"/126 dev "+l.name+" nodad")
		inner = append(inner, "-6 addr add "+v6.Next().String()+"/126 dev uplink nodad", "-6 route add default via "+v6.String())
	}
	run := func(cmds []string) error {
		for _, args := range cmds {
			if _, e := command(ctx, "", "ip", strings.Fields(args)...); e != nil {
				return e
			}
		}
		return nil
	}
	if err = run(hostCmds); err != nil {
		return err
	}
	err = n.dev.inside(func() error {
		settings := []string{"-qw", "net.ipv4.ip_forward=1"}
		if l.six {
			settings = append(settings, "net.ipv6.conf.all.forwarding=1")
		}
		if n.cfg.ICMP {
			settings = append(settings, "net.ipv4.icmp_echo_ignore_all=0")
			if l.six {
				settings = append(settings, "net.ipv6.icmp.echo_ignore_all=0")
			}
		}
		if _, e := command(ctx, "", "sysctl", settings...); e != nil {
			return e
		}
		if e := run(inner); e != nil {
			return e
		}
		_, e := command(ctx, n.natSetupRules(l.six), "nft", "-f", "-")
		return e
	})
	if err != nil {
		return err
	}
	n.nat = l
	ok = true
	log.Printf("kernel NAT link=%s IPv4=true IPv6=%t host forwarding enabled IPv4=%t IPv6=%t", l.name, l.six, four, six)
	return nil
}

func (n *node) natSetupRules(six bool) string {
	// Local UDP is for authorized SOCKS associations. UDP/443 goes to the
	// userspace QUIC check only when the eBPF filter could not be attached.
	rules := `flush chain inet w2 pre
add chain inet w2 localping
add chain inet w2 outbound
add chain inet w2 acl
add chain inet w2 post { type nat hook postrouting priority srcnat; policy accept; }
add rule inet w2 post oifname "uplink" masquerade
add rule inet w2 pre iifname "wg0" meta l4proto tcp tproxy to :15001 meta mark set 1 accept
add rule inet w2 pre iifname "wg0" meta l4proto udp fib daddr type local accept
add rule inet w2 pre iifname "wg0" udp dport 0 drop
`
	if n.cfg.DNSOnly {
		rules += `add rule inet w2 pre iifname "wg0" udp dport != 53 drop
`
	} else if n.quic == "userspace" {
		rules += `add rule inet w2 pre iifname "wg0" udp dport 443 tproxy to :15002 meta mark set 1 accept
`
	}
	if !six && n.dev.v6 {
		rules += `add rule inet w2 pre iifname "wg0" meta nfproto ipv6 meta l4proto udp tproxy ip6 to :15002 meta mark set 1 accept
`
	}
	rules += `add rule inet w2 pre iifname "wg0" meta l4proto udp accept
`
	if n.cfg.ICMP {
		rules += `add rule inet w2 pre iifname "wg0" icmp type echo-request fib daddr type local jump localping
add rule inet w2 pre iifname "wg0" icmp type echo-request fib daddr type local drop
add rule inet w2 pre iifname "wg0" icmp type echo-request accept
`
		if six {
			rules += `add rule inet w2 pre iifname "wg0" icmpv6 type echo-request fib daddr type local jump localping
add rule inet w2 pre iifname "wg0" icmpv6 type echo-request fib daddr type local drop
add rule inet w2 pre iifname "wg0" icmpv6 type echo-request accept
`
		} else if n.dev.v6 {
			rules += `add rule inet w2 pre iifname "wg0" icmpv6 type echo-request meta mark set 1 accept
`
		}
	}
	rules += `add rule inet w2 pre iifname "wg0" drop
add rule inet w2 forward iifname "wg0" oifname "uplink" ct direction original jump outbound
add rule inet w2 forward iifname "uplink" oifname "wg0" ct direction reply ct state established jump acl
`
	// Match destination.Allowed before evaluating any Tailnet grants.
	deny4 := []string{"10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4"}
	var deny6 []string
	for _, p := range destination.ExcludedPrefixes() {
		if p.Addr().Is4() {
			deny4 = append(deny4, p.String())
		} else {
			deny6 = append(deny6, p.String())
		}
	}
	return rules + fmt.Sprintf(`add rule inet w2 outbound ip daddr { %s } drop
add rule inet w2 outbound ip6 daddr != 2000::/3 drop
add rule inet w2 outbound ip6 daddr { %s } drop
add rule inet w2 outbound jump acl
`, strings.Join(deny4, ", "), strings.Join(deny6, ", "))
}

// Match the original flow in both directions. The peer list is already
// restricted to approved host prefixes. No implicit accept for established UDP.
func natGrants(nm *netmap.NetworkMap, s *snapshot) string {
	var lines []string
	for dst := range s.local {
		family, proto := "ip", ipproto.ICMPv4
		if dst.Is6() {
			family, proto = "ip6", ipproto.ICMPv6
		}
		for src := range s.peers {
			if s.permits(src, netip.AddrPortFrom(dst, 1), proto) {
				lines = append(lines, fmt.Sprintf("add rule inet w2 localping %s saddr %s %s daddr %s accept\n", family, src, family, dst))
			}
		}
	}
	for _, m := range nm.PacketFilter {
		for _, d := range m.Dsts {
			var src []string
			for ip := range s.peers {
				if ip.Is4() != d.Net.Addr().Is4() {
					continue
				}
				for _, p := range m.Srcs {
					if p.Contains(ip) {
						src = append(src, ip.String())
						break
					}
				}
			}
			if len(src) == 0 {
				continue
			}
			slices.Sort(src)
			family, icmp := "ip", "icmp"
			if d.Net.Addr().Is6() {
				family, icmp = "ip6", "58" // ICMPv6, including hosts without /etc/protocols
			}
			match := fmt.Sprintf("add rule inet w2 acl ct original %s saddr { %s } ct original %s daddr %s", family, strings.Join(src, ", "), family, d.Net.Masked())
			// Tailscale permits ping if any destination port is granted.
			lines = append(lines, match+" meta l4proto "+icmp+" counter accept\n")
			if slices.Contains(m.IPProto.AsSlice(), ipproto.UDP) {
				ports := fmt.Sprint(d.Ports.First)
				if d.Ports.First != d.Ports.Last {
					ports += fmt.Sprintf("-%d", d.Ports.Last)
				}
				lines = append(lines, match+" meta l4proto udp ct original proto-dst "+ports+" counter accept\n")
			}
		}
	}
	slices.Sort(lines)
	return strings.Join(slices.Compact(lines), "")
}
