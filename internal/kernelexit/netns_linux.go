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
	listener net.Listener
	port     uint16
	updates  chan string
	applied  chan struct{}
}

// Run all namespace-local commands on a thread which is retired on return.
// Create the link from the host so the encrypted UDP socket stays there.
func startDevice(ctx context.Context, private key.NodePrivate, port uint16, cc string, fail context.CancelCauseFunc) (*device, error) {
	d := &device{updates: make(chan string), applied: make(chan struct{}, 1)}
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		if ret, err := C.enter_private_net(); ret != 0 {
			fail(fmt.Errorf("unshare: %w", err))
			return
		}
		path := fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), syscall.Gettid())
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
		header := fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = %d\n", base64.StdEncoding.EncodeToString(raw[:]), d.port)
		var prev string
		for {
			select {
			case <-ctx.Done():
				return
			case cfg := <-d.updates:
				if cfg != prev {
					if _, err := command(ctx, header+cfg, "wg", "syncconf", "wg0", "/dev/stdin"); err != nil {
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
	if _, err := command(ctx, base64.StdEncoding.EncodeToString(raw[:])+"\n", "wg", "set", "wg0", "private-key", "/dev/stdin", "listen-port", strconv.Itoa(int(port))); err != nil {
		return err
	}
	for _, args := range []string{
		"link set lo up", "link set wg0 mtu 1280 up",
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
	// Only marked ingress packets use the local route. Replies use the main
	// table's peer route. Nothing else may reach local services or be forwarded.
	const rules = `table inet w2 {
 chain pre {
  type filter hook prerouting priority mangle; policy accept;
  iifname "wg0" ip saddr 100.64.0.0/10 meta l4proto tcp tproxy ip to :15001 meta mark set 1 accept
  iifname "wg0" drop
 }
 chain forward { type filter hook forward priority filter; policy drop; }
}`
	if _, err := command(ctx, rules, "nft", "-f", "-"); err != nil {
		return err
	}
	s, err := command(ctx, "", "wg", "show", "wg0", "listen-port")
	if err != nil {
		return err
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return fmt.Errorf("invalid WireGuard port %q", s)
	}
	d.port = uint16(p)
	name := append([]byte(cc), 0)
	fd, err := C.transparent_listener((*C.char)(unsafe.Pointer(&name[0])))
	if fd < 0 {
		return fmt.Errorf("transparent TCP listener (%s): %w", cc, err)
	}
	f := os.NewFile(uintptr(fd), "tproxy")
	defer f.Close()
	d.listener, err = net.FileListener(f)
	return err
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
