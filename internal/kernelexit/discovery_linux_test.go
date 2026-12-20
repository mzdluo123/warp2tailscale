//go:build linux && cgo

package kernelexit

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/bpf"
	"tailscale.com/disco"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
)

func TestDiscoveryFilter(t *testing.T) {
	for _, header := range []int{0, 24} {
		raw, err := classicDiscovery(header == 0, 51820)
		if err != nil {
			t.Fatal(err)
		}
		code, ok := bpf.Disassemble(raw)
		if !ok {
			t.Fatal("bad filter")
		}
		vm, err := bpf.NewVM(code)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			port   uint16
			data   string
			accept bool
		}{
			{51820, disco.Magic, true}, {51821, disco.Magic, false}, {51820, "\x01\x01\x00\x00\x21\x12\xa4\x42", true}, {51820, "\x01\x01\x00\x00xxxx", false}, {51820, "\x04\x00\x00\x00", false},
		} {
			pkt := make([]byte, header+8)
			if header > 0 {
				pkt[0] = 0x46
			}
			binary.BigEndian.PutUint16(pkt[header+2:], tc.port)
			n, err := vm.Run(append(pkt, tc.data...))
			if err != nil || (n > 0) != tc.accept {
				t.Errorf("header=%d %+v got %d %v", header, tc, n, err)
			}
		}
	}
}

func TestSTUNMapping(t *testing.T) {
	now := time.Now()
	for _, pair := range [][2]string{{"1.1.1.1:3478", "8.8.8.8:40000"}, {"[2606:4700:4700::1111]:3478", "[2001:4860:4860::8888]:40000"}} {
		server := netip.MustParseAddrPort(pair[0])
		external := netip.MustParseAddrPort(pair[1])
		id := stun.NewTxID()
		d := &discovery{port: external.Port(), sockets: [2]*discoverySocket{{}, {}}, pending: map[stun.TxID]stunProbe{id: {server, now}}, mapped: make(map[netip.AddrPort]mapping), changed: make(chan struct{}, 1)}
		reply := stun.Response(id, external)
		d.handleSTUN(external, reply, now)
		d.handleSTUN(server, reply, now.Add(11*time.Second))
		d.handleSTUN(server, stun.Response(stun.NewTxID(), external), now)
		d.handleSTUN(server, stun.Response(id, netip.MustParseAddrPort("10.1.1.1:1234")), now)
		if len(d.mapped) != 0 {
			t.Fatal("accepted invalid response")
		}
		d.handleSTUN(server, reply, now)
		eps := d.endpoints("auto", []netip.Addr{external.Addr()}, now)
		if len(eps) != 1 || eps[0].Addr != external || eps[0].Type != tailcfg.EndpointSTUN || len(d.pending) != 0 || len(d.changed) != 1 {
			t.Fatal(eps)
		}
		if len(d.endpoints("", nil, now.Add(91*time.Second))) != 0 {
			t.Fatal("stale mapping")
		}
	}
}

func TestProbeTargets(t *testing.T) {
	nm := testMap()
	p := nm.Peers[0].AsStruct()
	p.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:1234"), netip.MustParseAddrPort("1.1.1.1:43102")}
	for _, allow := range []bool{true, false} {
		p.MachineAuthorized = allow
		nm.Peers[0] = p.View()
		s, _, err := buildSnapshot(nm, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if allow && (len(s.targets) != 1 || s.targets[0].endpoint != p.Endpoints[1]) || !allow && len(s.targets) != 0 {
			t.Fatal(s.targets)
		}
	}
}

func TestSTUNServerSelection(t *testing.T) {
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {Nodes: []*tailcfg.DERPNode{
			{IPv4: "10.1.1.1", IPv6: "none"},
			{IPv4: "8.8.8.8", STUNPort: -1},
			{IPv4: "1.1.1.1", IPv6: "2606:4700:4700::1111"},
			{IPv4: "1.1.1.1"},
			{IPv4: "8.8.4.4", STUNPort: 3333},
			{IPv4: "8.8.8.8"},
		}},
	}}
	got := stunServers(dm)
	want := []string{"1.1.1.1:3478", "[2606:4700:4700::1111]:3478", "8.8.4.4:3333"}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i, s := range want {
		if got[i].String() != s {
			t.Fatal(got)
		}
	}
}

func TestPreferredPortFromNetmap(t *testing.T) {
	for _, configured := range []uint16{0, 41641} {
		n := &node{cfg: Config{Port: configured}}
		nm := testMap()
		for _, randomize := range []bool{false, true, true, false} {
			self := nm.SelfNode.AsStruct()
			self.CapMap = tailcfg.NodeCapMap{}
			want := configured
			if randomize {
				self.CapMap["randomize-client-port"] = nil
				want = 0
			}
			nm.SelfNode = self.View()
			s, _, err := buildSnapshot(nm, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			n.state.Store(s)
			if got := n.preferredPort(); got != want {
				t.Fatalf("configured=%d randomize=%v got=%d want=%d", configured, randomize, got, want)
			}
		}
	}
}
