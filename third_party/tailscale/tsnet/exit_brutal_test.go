// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestExitBrutalPeerIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	control, _ := startControl(t)
	server, v4, _ := startConfiguredServer(t, ctx, control, "exit", func(s *Server) {
		s.ExitTCPCC = "brutal"
		s.ExitBrutalRate = 62500000
		s.ExitBrutalGain = 20
		s.ExitBBRQuiet = true
	})
	_, v6 := server.TailscaleIPs()
	ln, err := server.Listen("tcp", ":8079")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open := func(client *Server, addr netip.Addr) func() tcp.BrutalMetrics {
		t.Helper()
		rx, err := client.Dial(ctx, "tcp", net.JoinHostPort(addr.String(), "8079"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { rx.Close() })
		tx, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tx.Close() })
		return func() tcp.BrutalMetrics {
			m, ok := tx.(interface {
				BrutalMetrics() (tcp.BrutalMetrics, bool)
			}).BrutalMetrics()
			if !ok {
				t.Fatal("missing Brutal sender")
			}
			return m
		}
	}
	first, _, _ := startServer(t, ctx, control, "a")
	second, _, _ := startServer(t, ctx, control, "b")
	a4, a6, b := open(first, v4), open(first, v6), open(second, v4)
	x, y, z := a4(), a6(), b()
	if x.Peer == "" || z.Peer == "" || x.Peer != y.Peer || x.Peer == z.Peer || x.Members != 2 || y.Members != 2 || z.Members != 1 {
		t.Fatalf("incorrect groups: v4=%+v v6=%+v other=%+v", x, y, z)
	}
}
