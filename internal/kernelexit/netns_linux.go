//go:build linux && cgo

package kernelexit

// #include "native.h"
import "C"

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"tailscale.com/types/key"
)

func command(ctx context.Context, input string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	var out bytes.Buffer
	cmd.Stdout = &out
	// wg may echo private material on a parse error.
	if name != "wg" {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %v: %w", name, args, err)
	}
	return strings.TrimSpace(out.String()), nil
}

type device struct {
	path      string
	listeners []net.Listener
	jobs      chan func()
	ctx       context.Context
	v6        bool
	port      uint16
	updates   chan string
	applied   chan struct{}
}

// Run all namespace-local commands on a thread which is retired on return.
// Create the link from the host so the encrypted UDP socket stays there.
func startDevice(ctx context.Context, private key.NodePrivate, port uint16, cc string, fail context.CancelCauseFunc) (*device, error) {
	d := &device{ctx: ctx, jobs: make(chan func()), updates: make(chan string), applied: make(chan struct{}, 1)}
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		if ret, err := C.enter_private_net(); ret != 0 {
			fail(fmt.Errorf("unshare: %w", err))
			return
		}
		path := fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), syscall.Gettid())
		d.path = path
		added := make(chan error, 1)
		go func() {
			_, err := command(ctx, "", "ip", "link", "add", "name", "wg0", "netns", path, "type", "wireguard")
			added <- err
		}()
		if err := <-added; err != nil {
			fail(err)
			return
		}
		if err := d.setup(ctx, private, port, cc); err != nil {
			fail(err)
			return
		}
		close(ready)
		raw := private.Raw32()
		header := fmt.Sprintf("[Interface]\nPrivateKey = %s\n", base64.StdEncoding.EncodeToString(raw[:]))
		var prev string
		for {
			select {
			case <-ctx.Done():
				return
			case work := <-d.jobs:
				work()
			case cfg := <-d.updates:
				if cfg != prev {
					if _, err := command(ctx, header+fmt.Sprintf("ListenPort = %d\n", d.port)+cfg, "wg", "syncconf", "wg0", "/dev/stdin"); err != nil {
						fail(err)
						return
					}
					prev = cfg
				}
				d.applied <- struct{}{}
			}
		}
	}()
	select {
	case <-ready:
		return d, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (d *device) setup(ctx context.Context, private key.NodePrivate, port uint16, cc string) error {
	raw := private.Raw32()
	// WireGuard only binds the UDP port once the interface is up.
	for candidate := port; ; candidate = 0 {
		if _, err := command(ctx, base64.StdEncoding.EncodeToString(raw[:])+"\n", "wg", "set", "wg0", "private-key", "/dev/stdin", "listen-port", strconv.Itoa(int(candidate))); err != nil {
			return err
		}
		if _, err := command(ctx, "", "ip", "link", "set", "wg0", "mtu", "1280", "up"); err == nil {
			break
		} else if candidate == 0 {
			return err
		}
	}
	for _, args := range []string{
		"link set lo up",
		"route add 100.64.0.0/10 dev wg0",
		"route add local default dev lo table 100",
		// Reverse path validation can include the firewall mark (src_valid_mark).
		"rule add priority 90 to 100.64.0.0/10 lookup main",
		"rule add priority 100 fwmark 1 lookup 100",
	} {
		if _, err := command(ctx, "", "ip", strings.Fields(args)...); err != nil {
			return err
		}
	}
	_, err := os.Stat("/proc/sys/net/ipv6")
	d.v6 = err == nil
	if d.v6 {
		for _, args := range []string{
			"-6 route add fd7a:115c:a1e0::/48 dev wg0",
			"-6 route add local default dev lo table 100",
			"-6 rule add priority 90 to fd7a:115c:a1e0::/48 lookup main",
			"-6 rule add priority 100 fwmark 1 lookup 100",
		} {
			if _, err := command(ctx, "", "ip", strings.Fields(args)...); err != nil {
				return err
			}
		}
	}
	// Deliver local SOCKS UDP associations directly. Public datagrams and
	// TCP use transparent sockets; permit only echo requests to raw ICMP.
	rules := `table inet w2 {
 chain pre {
  type filter hook prerouting priority mangle; policy accept;
  iifname "wg0" meta l4proto tcp tproxy to :15001 meta mark set 1 accept
  iifname "wg0" meta l4proto udp fib daddr type local accept
  iifname "wg0" meta l4proto udp tproxy to :15002 meta mark set 1 accept
  iifname "wg0" icmp type echo-request meta mark set 1 accept
  iifname "wg0" icmpv6 type echo-request meta mark set 1 accept
  iifname "wg0" drop
 }
 chain forward { type filter hook forward priority filter; policy drop; }
}`
	// Never let the kernel fake success for remote destinations.
	if _, err := command(ctx, "", "sysctl", "-qw", "net.ipv4.icmp_echo_ignore_all=1"); err != nil {
		return err
	}
	if d.v6 {
		if _, err := command(ctx, "", "sysctl", "-qw", "net.ipv6.icmp.echo_ignore_all=1"); err != nil {
			return err
		}
	}
	if _, err := command(ctx, rules, "nft", "-f", "-"); err != nil {
		return err
	}
	if err := d.readPort(ctx); err != nil {
		return err
	}
	name := append([]byte(cc), 0)
	for v := 0; v <= 1; v++ {
		if v == 1 && !d.v6 {
			break
		}
		fd, err := C.transparent_listener((*C.char)(unsafe.Pointer(&name[0])), C.int(v))
		if fd < 0 {
			return fmt.Errorf("transparent TCP listener (%s): %w", cc, err)
		}
		f := os.NewFile(uintptr(fd), "tproxy")
		ln, err := net.FileListener(f)
		f.Close()
		if err != nil {
			return err
		}
		d.listeners = append(d.listeners, ln)
		context.AfterFunc(ctx, func() { ln.Close() })
	}
	return nil
}

// progress reads the client-facing TCP socket in its original namespace.
func progress(conn *net.TCPConn) (uint64, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var count C.uint64_t
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		if ret, e := C.tcp_progress(C.int(fd), &count); ret < 0 {
			sockErr = e
		}
	})
	if err != nil {
		return 0, err
	}
	return uint64(count), sockErr
}

// inside runs a short socket or address operation on the namespace thread.
// All blocking network I/O is performed after the callback returns.
func (d *device) inside(f func() error) error {
	done := make(chan error, 1)
	select {
	case <-d.ctx.Done():
		return d.ctx.Err()
	case d.jobs <- func() { done <- f() }:
	}
	return <-done
}

// Called only on the device namespace thread, including after a :0 bind.
func (d *device) readPort(ctx context.Context) error {
	s, err := command(ctx, "", "wg", "show", "wg0", "listen-port")
	if err != nil {
		return err
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return fmt.Errorf("invalid WireGuard port %q", s)
	}
	d.port = uint16(p)
	return nil
}
