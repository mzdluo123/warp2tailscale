// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Both addresses of a node share one loss estimate, whatever the congestion
// control.
func TestExitTailCopyDevice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	control, _ := startControl(t)
	server, v4, _ := startConfiguredServer(t, ctx, control, "exit", func(s *Server) {
		s.ExitTCPCC = "bbr"
		s.ExitBBRQuiet = true
		s.ExitTailCopies = tcp.DefaultTailCopies()
	})
	_, v6 := server.TailscaleIPs()
	ln, err := server.Listen("tcp", ":8079")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	device := func(client *Server, addr netip.Addr) string {
		t.Helper()
		rx, err := client.Dial(ctx, "tcp", net.JoinHostPort(addr.String(), "8079"))
		if err != nil {
			t.Fatal(err)
		}
		defer rx.Close()
		tx, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close()
		m, ok := tx.(interface {
			TailCopyMetrics() (tcp.TailCopyMetrics, bool)
		}).TailCopyMetrics()
		if !ok {
			t.Fatal("tail copies not configured")
		}
		return m.Device
	}
	first, _, _ := startServer(t, ctx, control, "a")
	second, _, _ := startServer(t, ctx, control, "b")
	a4, a6, b := device(first, v4), device(first, v6), device(second, v4)
	if a4 == "" || a4 != a6 || a4 == b {
		t.Fatalf("devices %q and %q for one node, %q for another", a4, a6, b)
	}
}

func TestExitBrutalPeerIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	control, _ := startControl(t)
	server, v4, _ := startConfiguredServer(t, ctx, control, "exit", func(s *Server) {
		s.ExitTCPCC = "brutal"
		s.ExitBrutalRate = 1 << 20
		s.ExitBrutalGain = 20
		s.ExitBBRQuiet = true
	})
	_, v6 := server.TailscaleIPs()
	ln, err := server.Listen("tcp", ":8079")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type stream struct{ rx, tx net.Conn }
	open := func(client *Server, addr netip.Addr) stream {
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
		deadline, _ := ctx.Deadline()
		tx.SetDeadline(deadline)
		rx.SetDeadline(deadline)
		return stream{rx, tx}
	}
	metrics := func(s stream) tcp.BrutalMetrics {
		t.Helper()
		m, ok := s.tx.(interface {
			BrutalMetrics() (tcp.BrutalMetrics, bool)
		}).BrutalMetrics()
		if !ok {
			t.Fatal("missing Brutal sender")
		}
		return m
	}
	first, _, _ := startServer(t, ctx, control, "a")
	second, _, _ := startServer(t, ctx, control, "b")
	a4, a6, b := open(first, v4), open(first, v6), open(second, v4)
	x, y, z := metrics(a4), metrics(a6), metrics(b)
	if x.Peer == "" || z.Peer == "" || x.Peer != y.Peer || x.Peer == z.Peer || x.Members != 2 || y.Members != 2 || z.Members != 1 {
		t.Fatalf("incorrect groups: v4=%+v v6=%+v other=%+v", x, y, z)
	}

	// Node A finishes a short IPv4 download and lets its IPv6 flow use
	// the remaining bandwidth. Node B has a separate, equally busy group.
	start := time.Now()
	type result struct {
		elapsed time.Duration
		err     error
	}
	transfer := func(s stream, size int) <-chan result {
		done := make(chan result, 1)
		written := make(chan error, 1)
		go func() { _, err := io.Copy(s.tx, bytes.NewReader(make([]byte, size))); written <- err }()
		go func() {
			_, err := io.CopyN(io.Discard, s.rx, int64(size))
			if e := <-written; err == nil {
				err = e
			}
			done <- result{time.Since(start), err}
		}()
		return done
	}
	short := transfer(a4, 256<<10)
	long := transfer(a6, (2<<20)-(256<<10))
	alone := transfer(b, 2<<20)
	if r := <-short; r.err != nil {
		t.Fatal(r.err)
	}
	a4.tx.Close()
	a4.rx.Close()
	for _, done := range []<-chan result{long, alone} {
		r := <-done
		if r.err != nil {
			t.Fatal(r.err)
		}
		// One shared budget across both devices would take four seconds;
		// a separate budget for each of A's sockets would finish A early.
		if r.elapsed < 1800*time.Millisecond || r.elapsed > 2900*time.Millisecond {
			t.Fatalf("receiving 2 MiB with a 1 MiB/s peer budget took %s", r.elapsed)
		}
	}
}
