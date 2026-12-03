package tcp

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func routedTestSender(t *testing.T) (*sender, *faketime.ManualClock, *channel.Endpoint) {
	t.Helper()
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock, NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	t.Cleanup(st.Close)
	link := channel.New(8, 1500, "")
	t.Cleanup(link.Close)
	if err := st.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	local := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	remote := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	if err := st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: local.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	st.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	route, err := st.FindRoute(1, local, remote, ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(route.Release)
	ep := &Endpoint{stack: st, route: route}
	ep.SACKPermitted = true
	ep.rcv = &receiver{ep: ep}
	s := &sender{ep: ep}
	ep.snd = s
	s.MaxPayloadSize = 1200
	s.RTO = 200 * time.Millisecond
	s.resendTimer.init(clock, func() {})
	t.Cleanup(s.resendTimer.cleanup)
	return s, clock, link
}

func TestSACKRepairRestartsResendTimer(t *testing.T) {
	s, clock, _ := routedTestSender(t)
	seg := newOutgoingSegment(stack.TransportEndpointID{}, clock, buffer.MakeWithData([]byte("payload")))
	defer seg.DecRef()
	seg.flags = header.TCPFlagAck
	if err := s.sendSegment(seg); err != nil {
		t.Fatal(err)
	}
	if !s.resendTimer.enabled() {
		t.Fatal("first successful data send did not arm the timer")
	}
	original := s.resendTimer.target
	clock.Advance(90 * time.Millisecond)
	if err := s.sendSegment(seg); err != nil {
		t.Fatal(err)
	}
	if s.resendTimer.target != original {
		t.Fatal("send outside recovery postponed the timer")
	}
	clock.Advance(90 * time.Millisecond)
	s.FastRecovery.Active = true
	if err := s.sendSegment(seg); err != nil {
		t.Fatal(err)
	}
	if remaining := s.resendTimer.target.Sub(clock.NowMonotonic()); remaining != s.RTO {
		t.Fatalf("successful repair has %s before timeout, want %s", remaining, s.RTO)
	}
	deadline := s.resendTimer.target
	clock.Advance(10 * time.Millisecond)
	if err := s.ep.stack.DisableNIC(1); err != nil {
		t.Fatal(err)
	}
	if err := s.sendSegment(seg); err == nil {
		t.Fatal("send succeeded through disabled NIC")
	}
	if s.resendTimer.target != deadline {
		t.Fatal("failed repair postponed the timer")
	}
}
