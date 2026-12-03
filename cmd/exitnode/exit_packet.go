package main

import (
	"encoding/binary"

	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"

	"warp2tailscale/internal/exit"
)

func (cfg config) exitPacketHandler(forward func(*packet.Parsed) bool) func(*packet.Parsed) bool {
	allowUDP, allowICMP := cfg.Policy.UDP == "all", cfg.Policy.ICMP
	blockQUIC := cfg.Policy.BlockQUIC443
	return func(p *packet.Parsed) bool {
		switch p.IPProto {
		case ipproto.UDP:
			if !allowUDP {
				return false
			}
			if blockQUIC && p.Dst.Port() == 443 && exit.IsQUICClientLongHeader(udpPayload(p)) {
				return true // Consume the packet without forwarding it to WARP.
			}
		case ipproto.ICMPv4, ipproto.ICMPv6:
			if !allowICMP {
				return false
			}
		default:
			return false
		}
		return forward != nil && forward(p)
	}
}

// udpPayload is bounded by both the UDP and IP lengths. Parsed.Transport can
// include bytes beyond the IP datagram, and Parsed.Payload ignores UDP length.
func udpPayload(p *packet.Parsed) []byte {
	const udpHeaderLen = 8
	udp, ip := p.Transport(), p.Buffer()
	var ipLen int
	if p.IPVersion == 4 {
		ipLen = int(binary.BigEndian.Uint16(ip[2:4]))
	} else {
		ipLen = 40 + int(binary.BigEndian.Uint16(ip[4:6]))
	}
	transportLen := ipLen - (len(ip) - len(udp))
	if transportLen < udpHeaderLen {
		return nil
	}
	n := int(binary.BigEndian.Uint16(udp[4:6]))
	if n < udpHeaderLen || n > transportLen {
		return nil
	}
	return udp[udpHeaderLen:n]
}
