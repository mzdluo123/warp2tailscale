package netstack

import (
	"bytes"
	"io"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func tcpPacket(src, dst tcpip.Address, sport, dport uint16, seq, ack uint32, flags header.TCPFlags, payload []byte) []byte {
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+len(payload))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	t := header.TCP(b[header.IPv4MinimumSize:])
	t.Encode(&header.TCPFields{
		SrcPort:    sport,
		DstPort:    dport,
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	copy(t[header.TCPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(t)))
	xsum = checksum.Checksum(payload, xsum)
	t.SetChecksum(^t.CalculateChecksum(xsum))
	return b
}

// A batch written to the device is coalesced by GRO. The merged segment has
// a new IP length but its original checksums, so the stack must keep the
// validation GRO already did instead of rejecting it as malformed.
func TestWriteBatchCoalescesTCPSegments(t *testing.T) {
	local, remote := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	dev, n, err := CreateNetTUN([]netip.Addr{local}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	ln, err := n.ListenTCPAddrPort(netip.AddrPortFrom(local, 80))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	src, dst := tcpip.AddrFrom4(remote.As4()), tcpip.AddrFrom4(local.As4())

	const iss = 1000
	if _, err := dev.Write([][]byte{tcpPacket(src, dst, 1234, 80, iss, 0, header.TCPFlagSyn, nil)}, 0); err != nil {
		t.Fatal(err)
	}
	buf := [][]byte{make([]byte, 1500)}
	sizes := []int{0}
	if _, err := dev.Read(buf, sizes, 0); err != nil {
		t.Fatal(err)
	}
	synAck := header.TCP(buf[0][header.IPv4MinimumSize:sizes[0]])
	if synAck.Flags() != header.TCPFlagSyn|header.TCPFlagAck || synAck.AckNumber() != iss+1 {
		t.Fatalf("unexpected handshake reply flags=%v ack=%d", synAck.Flags(), synAck.AckNumber())
	}
	ack := synAck.SequenceNumber() + 1
	if _, err := dev.Write([][]byte{tcpPacket(src, dst, 1234, 80, iss+1, ack, header.TCPFlagAck, nil)}, 0); err != nil {
		t.Fatal(err)
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	before := n.stack.Stats().IP.PacketsDelivered.Value()
	const segments, size = 8, 500
	var want []byte
	var batch [][]byte
	for i := range segments {
		payload := bytes.Repeat([]byte{byte('a' + i)}, size)
		want = append(want, payload...)
		batch = append(batch, tcpPacket(src, dst, 1234, 80, uint32(iss+1+i*size), ack, header.TCPFlagAck, payload))
	}
	if _, err := dev.Write(batch, 0); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("payload mismatch")
	}
	stats := n.stack.Stats()
	if m := stats.IP.MalformedPacketsReceived.Value(); m != 0 {
		t.Fatalf("%d coalesced packets rejected as malformed", m)
	}
	if d := stats.IP.PacketsDelivered.Value() - before; d >= segments {
		t.Fatalf("delivered %d packets for %d segments: no coalescing", d, segments)
	}
	if e := stats.TCP.ChecksumErrors.Value(); e != 0 {
		t.Fatalf("%d TCP checksum errors", e)
	}

	// A corrupted segment in a batch is still rejected.
	bad := tcpPacket(src, dst, 1234, 80, uint32(iss+1+segments*size), ack, header.TCPFlagAck, []byte("xy"))
	bad[len(bad)-1] ^= 1
	good := tcpPacket(src, dst, 1234, 80, uint32(iss+1+segments*size), ack, header.TCPFlagAck, []byte("zz"))
	if _, err := dev.Write([][]byte{bad, good}, 0); err != nil {
		t.Fatal(err)
	}
	tail := make([]byte, 2)
	if _, err := io.ReadFull(conn, tail); err != nil {
		t.Fatal(err)
	}
	if string(tail) != "zz" {
		t.Fatalf("corrupted segment delivered: %q", tail)
	}
}
