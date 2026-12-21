package exit

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.org/x/sys/unix"
)

// Direct dials and pings run in the host namespace, never on the locked
// device thread. Open the process-wide listener there, lazily on first use.
var directHosts = directAddressCache{fd: -1, subscribe: watchHostAddresses, list: net.InterfaceAddrs}

func isDirectHost(ip netip.Addr) (bool, error) {
	return directHosts.contains(ip)
}

func watchHostAddresses() int {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1
	}
	addr := unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR,
	}
	if err := unix.Bind(fd, &addr); err != nil {
		unix.Close(fd)
		return -1
	}
	return fd
}

type directAddressCache struct {
	mu        sync.Mutex
	fd        int
	ips       map[netip.Addr]bool
	subscribe func() int
	list      func() ([]net.Addr, error)
}

func (c *directAddressCache) contains(ip netip.Addr) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for scans := 0; ; scans++ {
		if c.fd >= 0 {
			// Only an empty queue authorizes using the snapshot. Any datagram
			// or error (including ENOBUFS) invalidates it. Replacing the socket
			// discards the entire backlog without an unbounded drain loop.
			var b [1]byte
			if _, err := unix.Read(c.fd, b[:]); err == unix.EAGAIN {
				return c.ips[ip], nil
			}
			unix.Close(c.fd)
			c.fd = -1
			c.ips = nil
		}
		if scans == 2 {
			return false, errors.New("host addresses changed during enumeration")
		}
		// Subscribe before enumerating, then check the queue again before
		// answering, so changes during a dump cannot leave a stale snapshot.
		fd := c.subscribe()
		addrs, err := c.list()
		if err != nil {
			if fd >= 0 {
				unix.Close(fd)
			}
			return false, err
		}
		if fd < 0 {
			// Multicast subscriptions may be prohibited by the sandbox.
			return containsHostIP(addrs, ip), nil
		}
		c.fd = fd
		c.ips = make(map[netip.Addr]bool, len(addrs))
		for _, addr := range addrs {
			c.ips[interfaceIP(addr)] = true
		}
	}
}
