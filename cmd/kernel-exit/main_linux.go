//go:build linux && cgo

// Command kernel-exit runs an experimental direct-only Linux dual-stack exit.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"warp2tailscale/internal/kernelexit"
)

func main() {
	endpoint := flag.String("endpoint", "auto", "additional advertised IP or auto")
	rotation := flag.Duration("port-rotation", kernelexit.DefaultPortRotation, "rotate a random UDP port at this interval (0 disables)")
	punch := flag.Bool("hole-punch", true, "probe STUN servers and peer endpoints")
	port := flag.Uint("port", 0, "WireGuard UDP port (0 selects a random port)")
	host := flag.String("hostname", "w2-kernel", "tailnet node name")
	state := flag.String("state", "./state/kernel.json", "private identity file")
	control := flag.String("control", kernelexit.DefaultControl, "coordination server")
	idle := flag.Duration("idle", time.Hour, "TCP idle timeout")
	cc := flag.String("cc", "bbr", "Linux TCP congestion control (bbr, cubic or brutal)")
	brutalMbps := flag.Float64("brutal-mbps", 80, "per-device rate with -cc brutal (tcp-brutal v2 module)")
	brutalGain := flag.Uint("brutal-gain", 20, "brutal cwnd gain in tenths")
	nat := flag.Bool("nat", false, "route UDP and ping through a host veth and nftables NAT")
	ioUring := flag.Bool("io-uring", false, "use io_uring splice for TCP tunnels (incompatible with -sockmap)")
	sockmap := flag.Bool("sockmap", false, "use eBPF SOCKHASH for TCP tunnels (OOM risk with slow receivers)")
	icmp := flag.Bool("icmp", true, "relay echo requests")
	proxyPort := flag.Uint("proxy-port", 0, "tailnet HTTP/SOCKS5 port (0 disables)")
	flag.Parse()

	if *port > 65535 || *proxyPort > 65535 {
		log.Fatal("-port must be 0..65535")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg := kernelexit.Config{
		PortRotation: *rotation, HolePunch: *punch, Endpoint: *endpoint, Port: uint16(*port),
		IOUring: *ioUring, Sockmap: *sockmap, NAT: *nat, ICMP: *icmp, ProxyPort: uint16(*proxyPort),
		Hostname: *host, State: *state, Control: *control, Idle: *idle, Quiet: true,
		CC: *cc, BrutalRate: uint64(*brutalMbps * 125000), BrutalGain: uint32(*brutalGain),
	}
	if err := kernelexit.Run(ctx, cfg); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}
