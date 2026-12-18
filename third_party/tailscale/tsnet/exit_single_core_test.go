// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && exitbench

package tsnet

import (
	"context"
	"errors"
	"flag"
	"io"
	"net"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"tailscale.com/tailcfg"
)

// A positive value enables the exit node's BBR settings on the bulk sender.
var exitBenchSendMiB = flag.Int("exitbench-send-mib", 0, "sender TCP buffer in MiB (0 uses stock tsnet)")

var exitBenchMiB = flag.Int64("exitbench-mib", 512, "bulk transfer in MiB")

var exitBenchFlows = flag.Int("exitbench-flows", 1, "concurrent bulk TCP streams (1..32)")

var exitBenchCC = flag.String("exitbench-cc", "bbr", "sender congestion control with -exitbench-send-mib: bbr or brutal")

var exitBenchBrutalMbps = flag.Float64("exitbench-brutal-mbps", 80, "Brutal per-peer payload target in Mbit/s")

var exitBenchRACK = flag.Bool("exitbench-rack", false, "enable RACK loss detection on the sender")

// A receive window below the path's bandwidth-delay product caps the
// in-flight data and hides sender costs that grow with it.
var exitBenchRecvMiB = flag.Int("exitbench-recv-mib", 0, "receiver TCP buffer in MiB (0 uses stock tsnet)")

// TestExitSingleCoreTransfer measures a pair of encrypted tsnet endpoints.
// Pin the test binary with taskset to include all its threads in the CPU budget.
func TestExitSingleCoreTransfer(t *testing.T) {
	if runtime.NumCPU() != 1 || runtime.GOMAXPROCS(0) != 1 {
		t.Skip("run pinned to one logical CPU with GOMAXPROCS=1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	control, _ := startControl(t)
	server, addr, _ := startConfiguredServer(t, ctx, control, "receiver", func(s *Server) {
		if *exitBenchRecvMiB > 0 {
			s.ExitTCPCC = "cubic"
			s.ExitTCPReceiveBuffer = *exitBenchRecvMiB << 20
		}
	})
	client, _, _ := startConfiguredServer(t, ctx, control, "sender", func(s *Server) {
		if *exitBenchSendMiB > 0 {
			s.ExitTCPCC = *exitBenchCC
			s.ExitTCPRACK = *exitBenchRACK
			s.ExitBrutalRate = int64(*exitBenchBrutalMbps * 125000)
			s.ExitBrutalGain = 20
			s.ExitBBRQuiet = true
			s.ExitBBRInitialCwnd = 32
			s.ExitBBRPacingBurst = 24
			s.ExitBBRBurstWindow = time.Millisecond
			s.ExitTCPSendBuffer = *exitBenchSendMiB << 20
			s.ExitTCPReceiveBuffer = 4 << 20
		}
	})

	openPair := func(port string) (net.Conn, net.Conn) {
		t.Helper()
		listener, err := server.Listen("tcp", ":"+port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		sender, err := client.Dial(ctx, "tcp", net.JoinHostPort(addr.String(), port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sender.Close() })
		receiver, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { receiver.Close() })
		deadline, _ := ctx.Deadline()
		for _, conn := range []net.Conn{sender, receiver} {
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
		}
		return sender, receiver
	}

	if *exitBenchFlows < 1 || *exitBenchFlows > 32 {
		t.Fatal("exitbench-flows must be 1..32")
	}
	type pair struct{ tx, rx net.Conn }
	var streams []pair
	for i := range *exitBenchFlows {
		tx, rx := openPair(strconv.Itoa(8100 + i))
		streams = append(streams, pair{tx, rx})
	}
	probe, echo := openPair("8082")
	go io.Copy(echo, echo)
	var token [1]byte
	roundTrip := func() time.Duration {
		t.Helper()
		start := time.Now()
		if _, err := probe.Write(token[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(probe, token[:]); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}

	send := func(conn pair, size int64) <-chan error {
		done := make(chan error, 1)
		read := make(chan error, 1)
		go func() {
			_, err := io.CopyN(io.Discard, conn.rx, size)
			read <- err
		}()
		go func() {
			block := make([]byte, 32<<10)
			for left := size; left > 0; {
				n, err := conn.tx.Write(block[:min(int64(len(block)), left)])
				if err != nil {
					done <- err
					return
				}
				left -= int64(n)
			}
			done <- <-read
		}()
		return done
	}

	bulk := func(size int64) <-chan error {
		var reads []<-chan error
		for i, conn := range streams {
			// Divide the same total bytes across all connections.
			n := int64(len(streams))
			reads = append(reads, send(conn, size*int64(i+1)/n-size*int64(i)/n))
		}
		done := make(chan error, 1)
		go func() {
			var err error
			for _, read := range reads {
				err = errors.Join(err, <-read)
			}
			done <- err
		}()
		return done
	}

	cpuTime := func() (time.Duration, error) {
		var r syscall.Rusage
		err := syscall.Getrusage(syscall.RUSAGE_SELF, &r)
		return time.Duration(r.Utime.Nano() + r.Stime.Nano()), err
	}
	if *exitBenchMiB < 1 || *exitBenchMiB > 8192 {
		t.Fatal("exitbench-mib must be 1..8192")
	}
	size := *exitBenchMiB << 20
	if err := <-bulk(min(32<<20, size/16)); err != nil {
		t.Fatal(err)
	}
	local, err := client.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	confirmDirect := func() {
		t.Helper()
		for range 20 {
			// A lost discovery reply must not consume the transfer deadline.
			probeCtx, stop := context.WithTimeout(ctx, 2*time.Second)
			pong, err := local.Ping(probeCtx, addr, tailcfg.PingDisco)
			stop()
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if pong.Endpoint != "" && pong.PeerRelay == "" && pong.DERPRegionID == 0 {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("no direct UDP path between the test endpoints")
	}
	confirmDirect()
	var idle, loaded []time.Duration
	for range 32 {
		idle = append(idle, roundTrip())
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	cpuStart, err := cpuTime()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	type transferResult struct {
		err          error
		elapsed, cpu time.Duration
	}
	transferred := bulk(size)
	done := make(chan transferResult, 1)
	go func() {
		err := <-transferred
		elapsed := time.Since(start)
		cpuEnd, cpuErr := cpuTime()
		if err == nil {
			err = cpuErr
		}
		done <- transferResult{err: err, elapsed: elapsed, cpu: cpuEnd - cpuStart}
	}()
	for {
		select {
		case <-ticker.C:
			loaded = append(loaded, roundTrip())
		case result := <-done:
			elapsed, cpu := result.elapsed, result.cpu
			if result.err != nil {
				t.Fatal(result.err)
			}
			confirmDirect()
			if len(loaded) < 10 {
				t.Fatalf("only %d RTT samples", len(loaded))
			}
			slices.Sort(idle)
			slices.Sort(loaded)
			t.Logf("throughput=%.2f MB/s cpu=%.1f%% cpu_ms_per_MiB=%.3f idle_p95=%v loaded_p95=%v samples=%d",
				float64(size)/1e6/elapsed.Seconds(), 100*cpu.Seconds()/elapsed.Seconds(),
				cpu.Seconds()*1000/float64(size/(1<<20)), idle[(95*len(idle)-1)/100], loaded[(95*len(loaded)-1)/100], len(loaded))
			return
		}
	}
}
