// Package kernelexit runs a direct-only Linux dual-stack exit.
package kernelexit

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

const peerAPIPort = 52525

const DefaultControl = "https://controlplane.tailscale.com"

type Config struct {
	Sockmap, NAT             bool
	Endpoint                 string
	Hostname                 string
	Port                     uint16
	State                    string
	Control                  string
	Idle                     time.Duration
	CC                       string
	DNS                      []netip.AddrPort
	CacheEntries             int
	DNSOnly, BlockQUIC, ICMP bool
	ProxyPort                uint16
	ProxyIdle                time.Duration
	Quiet                    bool
}

func (c Config) Validate() error {
	ip, err := netip.ParseAddr(c.Endpoint)
	if err != nil || ip.Is4In6() || ip.Zone() != "" || !ip.IsGlobalUnicast() {
		return errors.New("kernel.endpoint must be an IP address assigned to this host")
	}
	if c.ProxyPort == peerAPIPort || c.ProxyIdle < 0 {
		return errors.New("invalid proxy settings or reserved PeerAPI port")
	}
	if c.CC != "bbr" && c.CC != "cubic" {
		return errors.New("kernel.cc must be bbr or cubic")
	}
	if c.Idle < time.Second {
		return errors.New("kernel TCP idle timeout must be at least one second")
	}
	if c.Hostname == "" || c.State == "" || c.Control == "" {
		return errors.New("kernel mode requires hostname, state file and control URL")
	}
	return nil
}

func Run(ctx context.Context, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	return run(ctx, cfg)
}
