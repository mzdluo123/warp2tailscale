package exit

import (
	"encoding/binary"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// IsQUICClientLongHeader recognizes QUIC v1/v2 Initial, 0-RTT and Handshake
// packets. Short headers cannot be distinguished reliably from ordinary UDP.
func IsQUICClientLongHeader(b []byte) bool {
	if len(b) < 7 || b[0]&0x80 == 0 {
		return false
	}
	// The fixed bit may be greased (RFC 9287). Match the version and framing.
	packetType := (b[0] >> 4) & 3
	var initial, retry bool
	switch quic.Version(binary.BigEndian.Uint32(b[1:5])) {
	case quic.Version1:
		initial, retry = packetType == 0, packetType == 3
	case quic.Version2:
		initial, retry = packetType == 1, packetType == 0
	default:
		return false
	}
	if retry || (initial && len(b) < 1200) {
		return false
	}

	const maxConnIDLen = 20
	dstLen := int(b[5])
	if dstLen > maxConnIDLen || len(b) < 7+dstLen {
		return false
	}
	srcLen := int(b[6+dstLen])
	headerLen := 7 + dstLen + srcLen
	if srcLen > maxConnIDLen || len(b) < headerLen {
		return false
	}
	b = b[headerLen:]
	if initial {
		tokenLen, n, err := quicvarint.Parse(b)
		if err != nil || tokenLen > uint64(len(b)-n) {
			return false
		}
		b = b[n+int(tokenLen):]
	}
	length, n, err := quicvarint.Parse(b)
	// The protected packet number and ciphertext must fit in this datagram
	// and include the 16-byte header-protection sample, at offset 4.
	return err == nil && length >= 20 && length <= uint64(len(b)-n)
}
