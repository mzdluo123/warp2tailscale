package exit

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// Use a private notification queue so tests need neither network privileges
// nor changes to the host's actual interface configuration.
func testDirectAddresses(t *testing.T, list func() ([]net.Addr, error)) (*directAddressCache, func()) {
	t.Helper()
	writer := -1
	c := &directAddressCache{fd: -1, list: list}
	c.subscribe = func() int {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		writer = pair[1]
		t.Cleanup(func() { unix.Close(pair[1]) })
		return pair[0]
	}
	t.Cleanup(func() {
		if c.fd >= 0 {
			unix.Close(c.fd)
		}
	})
	return c, func() {
		t.Helper()
		if _, err := unix.Write(writer, []byte{1}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDirectAddressChanges(t *testing.T) {
	v4 := netip.MustParseAddr("1.1.1.1")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	var addrs []net.Addr
	var scans int
	var notify func()
	c, changed := testDirectAddresses(t, func() ([]net.Addr, error) {
		scans++
		if scans == 1 {
			// Address added after the kernel started the first dump.
			addrs = []net.Addr{&net.IPNet{IP: net.ParseIP(v4.String())}}
			notify()
			return nil, nil
		}
		return addrs, nil
	})
	notify = changed
	check := func(ip netip.Addr, want bool) {
		t.Helper()
		if got, err := c.contains(ip); err != nil || got != want {
			t.Fatalf("host(%v) = %v, %v; want %v", ip, got, err, want)
		}
	}
	check(v4, true)
	check(v6, false)
	if scans != 2 {
		t.Fatalf("got %d scans, want initial and one refresh", scans)
	}
	addrs = []net.Addr{&net.IPNet{IP: v6.AsSlice()}}
	notify()
	check(v6, true)
	check(v4, false)
}

func TestDirectAddressRefreshFailure(t *testing.T) {
	ip := netip.MustParseAddr("1.1.1.1")
	var addrs []net.Addr
	var failure error
	c, changed := testDirectAddresses(t, func() ([]net.Addr, error) { return addrs, failure })
	if local, err := c.contains(ip); err != nil || local {
		t.Fatalf("unexpected initial lookup: %v, %v", local, err)
	}
	changed()
	failure = errors.New("dump failed")
	if _, err := c.contains(ip); !errors.Is(err, failure) {
		t.Fatalf("refresh error = %v, want %v", err, failure)
	}
	failure = nil
	addrs = []net.Addr{&net.IPAddr{IP: ip.AsSlice()}}
	if local, err := c.contains(ip); err != nil || !local {
		t.Fatalf("stale snapshot after failure: %v, %v", local, err)
	}
}

func TestDirectAddressWatchFailure(t *testing.T) {
	ip := netip.MustParseAddr("1.1.1.1")
	// A write-only pipe makes the nonblocking read fail instead of
	// returning EAGAIN. The old negative lookup must not be reused.
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[0])
	addrs := []net.Addr{&net.IPNet{IP: ip.AsSlice()}}
	c := directAddressCache{
		fd:        pipe[1],
		ips:       map[netip.Addr]bool{},
		subscribe: func() int { return -1 },
		list:      func() ([]net.Addr, error) { return addrs, nil },
	}
	if local, err := c.contains(ip); err != nil || !local {
		t.Fatalf("missed host after read failure: %v, %v", local, err)
	}
	addrs = nil
	if local, err := c.contains(ip); err != nil || local {
		t.Fatalf("cached without a subscription: %v, %v", local, err)
	}
}
