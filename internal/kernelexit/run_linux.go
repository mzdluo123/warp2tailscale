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
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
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

// The identity and NAT record are replaced atomically, so lock a stable
// sibling inode. Closing the descriptor releases the lock even on a crash.
func lockState(state string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(state), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(state+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock kernel state %s: %w", state, err)
	}
	return f, nil
}

func run(parent context.Context, cfg Config) error {
	lock, err := lockState(cfg.State)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := recoverNAT(natRecordPath(cfg.State)); err != nil {
		return fmt.Errorf("recover NAT %s: %w", natRecordPath(cfg.State), err)
	}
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
	if id.Persist.PrivateNodeKey.IsZero() {
		// Save the node key before interactive login so an approval granted
		// after an auth URL expires or the process restarts still applies.
		id.Persist.PrivateNodeKey = key.NewNode()
		if err := saveIdentity(cfg.State, id); err != nil {
			return err
		}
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
		if url, err = cl.WaitLoginURL(ctx, url); err != nil && ctx.Err() == nil {
			// The control server drops idle auth URLs; register the saved key
			// again to pick up an approval or obtain a fresh URL.
			log.Printf("login wait: %v; retrying", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
			url, err = cl.TryLogin(ctx, controlclient.LoginDefault)
		}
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
	n := &node{probe: make(chan struct{}, 1), cfg: cfg, resolver: resolver, udp: make(map[tuple]*association), idle: cfg.Idle, ctx: ctx, fail: fail, dev: dev, public: id.Persist.PublicNodeKey()}
	// Drop QUIC in the kernel so UDP/443 can stay on the NAT path; without
	// eBPF the datagram reader checks it.
	n.quic = "off"
	if cfg.BlockQUIC && !cfg.DNSOnly {
		n.quic = "eBPF"
		if err := dev.attachQUICFilter(); err != nil {
			n.quic = "userspace"
			log.Printf("QUIC filter: eBPF tc unavailable, checking UDP/443 in userspace: %v", err)
		}
	}
	if cfg.NAT {
		if err := n.setupNAT(); err != nil {
			return fmt.Errorf("kernel.nat: %w", err)
		}
		defer n.nat.close()
	}
	if cfg.IOUring {
		n.ring, err = newUringRelay()
		if err != nil {
			log.Printf("io_uring unavailable, using ordinary splice: %v", err)
		} else {
			defer n.ring.close()
		}
	}
	// Cancel every relay before waiting for active transfers on shutdown.
	defer fail(nil)
	n.proxy = &proxy.Server{
		Tunnel:  n.tunnel,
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
		IdleTimeout: cfg.ProxyIdle, TCPIdleTimeout: cfg.Idle, DNSOnly: cfg.DNSOnly, BlockQUIC: cfg.BlockQUIC, Quiet: cfg.Quiet,
	}
	if err := n.startDatagrams(); err != nil {
		return err
	}
	if err := n.startDiscovery(cl, dk); err != nil {
		return err
	}
	for _, ln := range dev.listeners {
		go n.serve(ln)
	}
	go func() {
		// Keep the device and port across control stream drops, e.g. when
		// the address the stream used disappears; reconnect with backoff.
		delay := time.Second
		for ctx.Err() == nil {
			start := time.Now()
			err := cl.PollNetMap(ctx, n)
			if ctx.Err() != nil {
				return
			}
			if time.Since(start) > time.Minute {
				delay = time.Second
			}
			log.Printf("control map: %v; reconnecting in %v", err, delay)
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(2*delay, 30*time.Second)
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
	data, err := json.Marshal(id)
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(path, data, 0600)
}
