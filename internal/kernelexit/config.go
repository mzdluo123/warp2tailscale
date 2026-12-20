// Package kernelexit runs a direct-only Linux dual-stack exit.
package kernelexit

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

const DefaultPortRotation time.Duration = 0

const peerAPIPort = 52525

const DefaultControl = "https://controlplane.tailscale.com"

type Config struct {
	PortRotation time.Duration
	HolePunch    bool
	IOUring      bool
	Sockmap, NAT bool
	// FullCone translates UDP from devices with eBPF instead of the two
	// masquerades: endpoint-independent mapping and filtering on the host's
	// public address, external ports in FullConePorts, idle mappings expire
	// after FullConeTimeout. Requires NAT.
	FullCone        bool
	FullConePorts   [2]uint16
	FullConeTimeout time.Duration
	Endpoint        string
	Hostname        string
	Port            uint16
	State           string
	Control         string
	Idle            time.Duration
	CC              string
	// BrutalRate (bytes/s) and BrutalGain (tenths) apply per device when CC
	// is brutal; all flows of one device share the rate.
	BrutalRate               uint64
	BrutalGain               uint32
	DNS                      []netip.AddrPort
	CacheEntries             int
	DNSOnly, BlockQUIC, ICMP bool
	ProxyPort                uint16
	ProxyIdle                time.Duration
	Quiet                    bool
}

func (c Config) Validate() error {
	if c.IOUring && c.Sockmap {
		return errors.New("kernel.io_uring and kernel.sockmap are mutually exclusive")
	}
	if c.PortRotation < 0 || c.PortRotation > 0 && c.PortRotation < 10*time.Second {
		return errors.New("kernel.port_rotation must be 0 or at least 10s")
	}
	if c.Endpoint != "" && c.Endpoint != "auto" {
		ip, err := netip.ParseAddr(c.Endpoint)
		if err != nil || ip.Is4In6() || ip.Zone() != "" || !ip.IsGlobalUnicast() {
			return errors.New("kernel.endpoint must be auto or a unicast IP address")
		}
	}
	if c.ProxyPort == peerAPIPort || c.ProxyIdle < 0 {
		return errors.New("invalid proxy settings or reserved PeerAPI port")
	}
	if c.FullCone {
		if !c.NAT {
			return errors.New("kernel.fullcone requires kernel.nat")
		}
		if p := c.FullConePorts; p[0] < 1024 || p[1] < p[0] {
			return errors.New("kernel.fullcone_ports must be a range like 40000-49999 above 1023")
		}
		if c.FullConeTimeout < 30*time.Second {
			return errors.New("kernel.fullcone_timeout must be at least 30s")
		}
	}
	switch c.CC {
	case "bbr", "cubic":
	case "brutal":
		// 0.5 Mbps to 1 Tbps, gain 0.5x to 8x as in userspace mode.
		if c.BrutalRate < 62500 || c.BrutalRate > 125e9 || c.BrutalGain < 5 || c.BrutalGain > 80 {
			return errors.New("kernel.cc brutal needs congestion.brutal.client_download_mbps 0.5..1000000 and cwnd_gain 0.5..8.0")
		}
	default:
		return errors.New("kernel.cc must be bbr, cubic or brutal")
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
