//go:build linux && cgo

package kernelexit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Check the kernel's actual pipe sizes, not just the requested growth steps.
// Hosts with a low pipe-max-size must keep forwarding with smaller pipes.
func TestUringPipeBudget(t *testing.T) {
	var pool pipePool
	defer pool.close()
	var live []*relayPipe
	defer func() {
		for _, r := range live {
			pool.put(r, true)
		}
	}()
	total := 0
	for pool.available() {
		r, err := pool.get()
		if err != nil {
			t.Fatal(err)
		}
		live = append(live, r)
		for range 3 {
			pool.grow(r)
		}
		size, err := unix.FcntlInt(uintptr(r.fd[0]), unix.F_GETPIPE_SZ, 0)
		if err != nil {
			t.Fatal(err)
		}
		total += size
		if total > pipeBudget || total != pool.bytes || size != r.size || size > maxPipe {
			t.Fatalf("pipe=%d actual=%d total=%d charged=%d", r.size, size, total, pool.bytes)
		}
		if len(live) == 1 {
			t.Logf("maximum negotiated capacity: %d", size)
		}
	}
	last := live[len(live)-1]
	live = live[:len(live)-1]
	pool.put(last, false)
	if !pool.available() || pool.bytes != total {
		t.Fatal("cached pipe is unavailable or uncharged")
	}
	reused, err := pool.get()
	if err != nil {
		t.Fatal(err)
	}
	pool.put(reused, true)
	if !pool.available() || pool.bytes != total-last.size {
		t.Fatal("discarded pipe did not restore capacity")
	}
}

func TestIOUring(t *testing.T) {
	for _, mode := range []string{"resume", "idle", "cancel", "shutdown", "duplex", "reuse", "wakeup"} {
		t.Run(mode, func(t *testing.T) { testIOUring(t, mode) })
	}
	if os.Getenv("W2_TEST_IO_URING_NETNS") == "1" {
		t.Run("netns", func(t *testing.T) { testIOUring(t, "netns") })
	}
}

func testIOUring(t *testing.T, mode string) {
	u, err := newUringRelay()
	if err != nil {
		if os.Getenv("W2_TEST_IO_URING") != "1" && mode != "netns" &&
			(errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) ||
				errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL)) {
			t.Skipf("io_uring unavailable: %v", err)
		}
		t.Fatal(err)
	}
	closeRing := sync.OnceFunc(u.close)
	shutdown := func() {
		closed := make(chan struct{})
		go func() { closeRing(); close(closed) }()
		select {
		case <-closed:
		case <-time.After(3 * time.Second):
			t.Fatal("io_uring shutdown stuck")
		}
	}
	defer shutdown()
	if mode == "wakeup" {
		// There is no following write to rescue a lost readiness notification.
		// Alternate senders through enough idle transitions to wrap the ring.
		client, a := pair(t)
		b, origin := pair(t)
		until := time.Now().Add(10 * time.Second)
		client.SetDeadline(until)
		origin.SetDeadline(until)
		done := make(chan bool, 1)
		go func() { done <- u.run(t.Context(), a, b, time.Minute) }()
		for i := range 2*ringEntries + 1 {
			want := [1]byte{byte(i)}
			if _, err := client.Write(want[:]); err != nil {
				t.Fatal(err)
			}
			var got [1]byte
			if _, err := io.ReadFull(origin, got[:]); err != nil || got != want {
				t.Fatalf("handoff %d: got %x, want %x: %v", i, got, want, err)
			}
			client, origin = origin, client
		}
		client.CloseWrite()
		origin.CloseWrite()
		uringWait(t, done)
		return
	}
	if mode == "reuse" {
		// Reuse the same slots after a partial handshake and simultaneous
		// prequeued data in both directions. Neither peer sends a second byte.
		for i := range 16 {
			client, a := pair(t)
			b, origin := pair(t)
			client.SetDeadline(time.Now().Add(3 * time.Second))
			origin.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := client.Write([]byte{0, byte(i)}); err != nil {
				t.Fatal(err)
			}
			var prefix [1]byte
			if _, err := io.ReadFull(a, prefix[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := origin.Write([]byte{byte(i + 1)}); err != nil {
				t.Fatal(err)
			}
			done := make(chan bool, 1)
			go func() { done <- u.run(t.Context(), a, b, time.Minute) }()
			for j, c := range []*net.TCPConn{origin, client} {
				var got [1]byte
				if _, err := io.ReadFull(c, got[:]); err != nil || got[0] != byte(i+j) {
					t.Fatalf("stream %d direction %d: got %v, %v", i, j, got, err)
				}
				c.CloseWrite()
			}
			uringWait(t, done)
		}
		return
	}
	if mode == "duplex" {
		// Simultaneous, distinct streams catch stale completions or reuse
		// of a pipe with bytes left in it.
		t.Run("shared", func(t *testing.T) {
			for i := range 8 {
				t.Run("pair", func(t *testing.T) {
					t.Parallel()
					testRingDuplex(t, u, i)
				})
			}
		})
		return
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client, a := pair(t)
	if mode == "netns" {
		// Retire this thread on return rather than reusing its new namespace.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Fatal(err)
		}
		if _, err := command(ctx, "", "ip", "link", "set", "lo", "up"); err != nil {
			t.Fatal(err)
		}
	}
	b, origin := pair(t)
	for _, p := range [][2]*net.TCPConn{{client, a}, {b, origin}} {
		if err := p[0].SetWriteBuffer(64 << 10); err != nil {
			t.Fatal(err)
		}
		if err := p[1].SetReadBuffer(64 << 10); err != nil {
			t.Fatal(err)
		}
	}
	idle := time.Minute
	if mode == "idle" {
		idle = 500 * time.Millisecond
	}
	client.SetDeadline(time.Now().Add(10 * time.Second))
	origin.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := client.Write([]byte("ready")); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	start := time.Now()
	go func() { done <- u.run(ctx, a, b, idle) }()
	var ready [5]byte
	if _, err := io.ReadFull(origin, ready[:]); err != nil || string(ready[:]) != "ready" {
		t.Fatalf("prequeued data: %q, %v", ready, err)
	}

	// A partial write proves backpressure without relying on a sleep. Only
	// bytes accepted before the deadline belong to the stream.
	data := make([]byte, 2<<20)
	rand.NewChaCha8([32]byte{}).Read(data)
	client.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := client.Write(data)
	if !errors.Is(err, os.ErrDeadlineExceeded) || n == 0 || n == len(data) {
		t.Fatalf("expected stalled writer, wrote %d: %v", n, err)
	}
	select {
	case handled := <-done:
		t.Fatalf("relay exited before shutdown or idle timeout (handled=%v)", handled)
	default:
	}
	switch mode {
	case "cancel":
		cancel()
	case "shutdown":
		shutdown()
	case "idle":
		// Neither endpoint closes; only the idle timer should end this flow.
	default:
		// A blocked IPv4 destination must not stall other flows on the ring.
		v6, x := loopbackPair(t, "tcp6", net.IPv6loopback)
		y, peer := loopbackPair(t, "tcp6", net.IPv6loopback)
		v6.SetDeadline(time.Now().Add(3 * time.Second))
		peer.SetDeadline(time.Now().Add(3 * time.Second))
		other := make(chan bool, 1)
		go func() { other <- u.run(ctx, x, y, time.Minute) }()
		uringSendFIN(t, v6, peer, "request")
		uringSendFIN(t, peer, v6, "reply")
		uringWait(t, other)
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		uringReadFIN(t, origin, data[:n])
		uringSendFIN(t, origin, client, "response after EOF")
	}
	uringWait(t, done)
	if mode == "idle" && time.Since(start) < idle {
		t.Fatal("relay exited before idle timeout")
	}
}

func testRingDuplex(t *testing.T, u *uringRelay, id int) {
	client, a := pair(t)
	b, origin := pair(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan bool, 1)
	go func() { done <- u.run(ctx, a, b, time.Minute) }()
	var data [2][]byte
	errs := make(chan error, 2)
	for i, c := range []*net.TCPConn{client, origin} {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		data[i] = make([]byte, 32<<10)
		rand.NewChaCha8([32]byte{byte(id), byte(i)}).Read(data[i])
		go func() {
			for range 256 {
				if _, err := c.Write(data[i]); err != nil {
					errs <- err
					return
				}
			}
			errs <- c.CloseWrite()
		}()
	}
	buf := make([]byte, len(data[0]))
	for range 256 {
		for i, c := range []*net.TCPConn{origin, client} {
			if _, err := io.ReadFull(c, buf); err != nil || !bytes.Equal(buf, data[i]) {
				t.Fatalf("duplex direction %d: payload mismatch: %v", i, err)
			}
		}
	}
	for _, c := range []*net.TCPConn{origin, client} {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
		if n, err := c.Read(buf); n != 0 || err != io.EOF {
			t.Fatalf("trailing bytes: %d, %v", n, err)
		}
	}
	uringWait(t, done)
}

func uringSendFIN(t *testing.T, from, to *net.TCPConn, msg string) {
	t.Helper()
	if _, err := io.WriteString(from, msg); err != nil {
		t.Fatal(err)
	}
	if err := from.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	uringReadFIN(t, to, []byte(msg))
}

func uringReadFIN(t *testing.T, c *net.TCPConn, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if n, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("payload mismatch: received %d of %d bytes: %v", n, len(want), err)
	}
	if n, err := c.Read(got[:1]); n != 0 || err != io.EOF {
		t.Fatalf("expected EOF, got %d bytes: %v", n, err)
	}
}

func uringWait(t *testing.T, done <-chan bool) {
	t.Helper()
	select {
	case handled := <-done:
		if !handled {
			t.Fatal("unexpected io_uring fallback")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("io_uring relay stuck")
	}
}
