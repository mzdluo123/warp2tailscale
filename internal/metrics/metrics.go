package metrics

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TCP(c net.Conn, src, dst netip.AddrPort, up, down int64) {
	if endpoint, ok := c.(interface {
		TCPMetrics() (string, time.Duration, uint64)
	}); ok {
		cc, rtt, retrans := endpoint.TCPMetrics()
		log.Printf("TCP %s -> %s up=%d down=%d cc=%s rtt=%s retransmits=%d%s", src, dst, up, down, cc, rtt, retrans, tailCopies(c))
	}
}

// tailCopies describes the connection's copies and the loss estimate of its
// device. It is empty unless tcp.tail_copies is enabled.
func tailCopies(c net.Conn) string {
	endpoint, ok := c.(interface {
		TailCopyMetrics() (tcp.TailCopyMetrics, bool)
	})
	if !ok {
		return ""
	}
	m, ok := endpoint.TailCopyMetrics()
	if !ok {
		return ""
	}
	return fmt.Sprintf(" tail_copies=%d tail_repaired=%d device=%q device_est_loss=%.2f%% device_copies_active=%t", m.ConnCopies, m.ConnRepaired, m.Device, 100*m.Loss, m.Active)
}

// Buffers records actual socket capacities after both handshakes.
func Buffers(client, upstream net.Conn, src, dst netip.AddrPort) {
	type sizes interface{ TCPBufferSizes() (int64, int64) }
	a, aok := client.(sizes)
	b, bok := upstream.(sizes)
	if !aok {
		return
	}
	as, ar := a.TCPBufferSizes()
	if bok {
		bs, br := b.TCPBufferSizes()
		log.Printf("TCP %s -> %s client_send=%d client_receive=%d warp_send=%d warp_receive=%d", src, dst, as, ar, bs, br)
		return
	}
	log.Printf("TCP %s -> %s client_send=%d client_receive=%d", src, dst, as, ar)
}
