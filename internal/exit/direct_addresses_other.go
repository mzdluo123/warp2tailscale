//go:build !linux

package exit

import (
	"net"
	"net/netip"
)

func isDirectHost(ip netip.Addr) (bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}
	return containsHostIP(addrs, ip), nil
}
