package exit

import (
	"net"
	"net/netip"
	"testing"
)

func BenchmarkDirectHost(b *testing.B) {
	ip := netip.MustParseAddr("1.1.1.1")
	b.Run("InterfaceAddrs", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			addrs, err := net.InterfaceAddrs()
			if err != nil {
				b.Fatal(err)
			}
			for _, addr := range addrs {
				if subnet, ok := addr.(*net.IPNet); ok && subnet.IP.Equal(ip.AsSlice()) {
					break
				}
			}
		}
	})
	b.Run("DirectHost", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := isDirectHost(ip); err != nil {
				b.Fatal(err)
			}
		}
	})
}
