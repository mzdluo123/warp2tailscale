//go:build linux && cgo

package kernelexit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/atomicfile"
	"tailscale.com/control/controlclient"
	"tailscale.com/health"
	"tailscale.com/hostinfo"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
	"tailscale.com/util/eventbus"
	"warp2tailscale/internal/exit"
	"warp2tailscale/internal/proxy"
)

type identity struct {
	Machine key.MachinePrivate
	Persist persist.Persist
	Control string
}

func run(parent context.Context, cfg Config) error {
	ip := netip.MustParseAddr(cfg.Endpoint)
	ctx, fail := context.WithCancelCause(parent)
	defer fail(nil)
	id := identity{Control: cfg.Control}
	data, err := os.ReadFile(cfg.State)
	if errors.Is(err, os.ErrNotExist) {
		id.Machine = key.NewMachine()
	} else if err != nil {
		return err
	} else if json.Unmarshal(data, &id) != nil || id.Control != cfg.Control || id.Machine.IsZero() {
		return errors.New("invalid identity or control server mismatch")
	}
	auth := os.Getenv("TS_AUTHKEY")
	os.Unsetenv("TS_AUTHKEY")
	bus := eventbus.New()
	defer bus.Close()
	dial := tsdial.NewDialer(netmon.NewStatic())
	dial.SetBus(bus)
	defer dial.Close()
	hi := hostinfo.New()
	hi.BackendLogID = fmt.Sprintf("%x", sha256.Sum256([]byte(id.Machine.Public().String())))
	hi.Hostname = cfg.Hostname
	hi.NoLogsNoSupport = true
	hi.RoutableIPs = tsaddr.ExitRoutes()
	hi.Services = []tailcfg.Service{{Proto: tailcfg.PeerAPI4, Port: peerAPIPort}, {Proto: tailcfg.PeerAPI6, Port: peerAPIPort}, {Proto: tailcfg.PeerAPIDNS, Port: 1}}
	dk := key.NewDisco()
	cl, err := controlclient.NewDirect(controlclient.Options{
		KernelWireGuard: true,
		ServerURL:       cfg.Control,
		AuthKey:         auth,
		Hostinfo:        hi,
		DiscoPublicKey:  dk.Public(),
		Logf: func(format string, args ...any) {
			if !strings.HasPrefix(format, "[v") {
				log.Printf(format, args...)
			}
		},
		Bus:                  bus,
		HealthTracker:        health.NewTracker(bus),
		Dialer:               dial,
		Persist:              id.Persist,
		GetMachinePrivateKey: func() (key.MachinePrivate, error) { return id.Machine, nil },
	})
	if err != nil {
		return err
	}
	defer cl.Close()
	url, err := cl.TryLogin(ctx, controlclient.LoginDefault)
	for err == nil && url != "" {
		log.Printf("Authenticate at %s", url)
		url, err = cl.WaitLoginURL(ctx, url)
	}
	if err != nil {
		return err
	}
	id.Persist = *cl.GetPersist().AsStruct()
	if id.Persist.PrivateNodeKey.IsZero() {
		return errors.New("no registered node key")
	}
	if err := saveIdentity(cfg.State, id); err != nil {
		return err
	}
	dev, err := startDevice(ctx, id.Persist.PrivateNodeKey, cfg.Port, cfg.CC, fail)
	if err != nil {
		return err
	}
	resolver := exit.NewResolver(exit.DialDirectTCP, cfg.DNS, cfg.CacheEntries)
	defer resolver.Close()
	ep := netip.AddrPortFrom(ip, dev.port)
	n := &node{cfg: cfg, resolver: resolver, udp: make(map[tuple]*association), idle: cfg.Idle, ctx: ctx, fail: fail, dev: dev, public: id.Persist.PublicNodeKey()}
	if cfg.NAT {
		if err := n.setupNAT(); err != nil {
			return fmt.Errorf("kernel.nat: %w", err)
		}
		defer n.nat.close()
	}
	if cfg.Sockmap {
		n.fast, err = newSocketRelay()
		if err != nil {
			return fmt.Errorf("sockmap: %w", err)
		}
		defer n.fast.close()
	}
	// Cancel every relay before waiting for active sockmap users on shutdown.
	defer fail(nil)
	n.proxy = &proxy.Server{
		Tunnel:  n.proxyTunnel,
		DialTCP: exit.DialDirectTCP, DialUDP: exit.DialDirectUDP,
		DNS: n.exchange, Ready: func() bool { return ctx.Err() == nil },
		ListenPacket: func(network, address string) (pc net.PacketConn, err error) {
			err = dev.inside(func() error {
				var e error
				pc, e = net.ListenPacket(network, address)
				return e
			})
			return
		},
		IdleTimeout: cfg.ProxyIdle, TCPIdleTimeout: cfg.Idle, DNSOnly: cfg.DNSOnly, BlockQUIC: cfg.BlockQUIC, Quiet: cfg.Quiet, DefaultCC: cfg.CC,
	}
	if err := n.startDatagrams(); err != nil {
		return err
	}
	if err := n.startDisco(ep, dk); err != nil {
		return err
	}
	cl.SetEndpoints([]tailcfg.Endpoint{{Addr: ep, Type: tailcfg.EndpointExplicitConf}})
	if err := cl.SendUpdate(ctx); err != nil {
		return err
	}
	log.Printf("kernel exit endpoint=%s cc=%s", ep, cfg.CC)
	for _, ln := range dev.listeners {
		go n.serve(ln)
	}
	go func() {
		for ctx.Err() == nil {
			if err := cl.PollNetMap(ctx, n); err != nil {
				fail(fmt.Errorf("control map: %w", err))
				return
			}
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case now := <-ticker.C:
			n.expire(now)
		}
	}
}

func saveIdentity(path string, id identity) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(id)
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(path, data, 0600)
}
