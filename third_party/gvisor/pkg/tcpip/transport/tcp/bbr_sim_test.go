//go:build bbrsim

// A scaled-down, in-process version of the multi-flow WARP download preset:
// N BBR senders share one rate-limited, delayed and lossy path to a receiver
// stack. Run with -tags bbrsim; tune it through BBRSIM_* variables.
package tcp_test

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func simEnv(name string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv("BBRSIM_"+name), 64); err == nil {
		return v
	}
	return def
}

type linkStats struct{ in, lost, tail, full atomic.Int64 }

func (l *linkStats) String() string {
	return fmt.Sprintf("in=%d lost=%d tail=%d full=%d", l.in.Load(), l.lost.Load(), l.tail.Load(), l.full.Load())
}

type delayed struct {
	p  *stack.PacketBuffer
	at time.Time
}

// link forwards packets from src to dst with random loss, a FIFO bottleneck
// (rate 0 disables it) bounded by queueLimit of sojourn time, and a fixed delay.
func link(ctx context.Context, wg *sync.WaitGroup, ls *linkStats, src, dst *channel.Endpoint, rng *rand.Rand, loss, rate float64, delay, queueLimit time.Duration) {
	q := make(chan delayed, 1<<16)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(q)
		var free time.Time
		for {
			p := src.ReadContext(ctx)
			if p == nil {
				return
			}
			now := time.Now()
			ls.in.Add(1)
			if rng.Float64() < loss {
				ls.lost.Add(1)
				p.DecRef()
				continue
			}
			depart := now
			if rate > 0 {
				if free.Before(now) {
					free = now
				}
				if free.Sub(now) > queueLimit {
					ls.tail.Add(1)
					p.DecRef() // tail drop
					continue
				}
				free = free.Add(time.Duration(float64(p.Size()) / rate * float64(time.Second)))
				depart = free
			}
			select {
			case q <- delayed{p, depart.Add(delay)}:
			default:
				ls.full.Add(1)
				p.DecRef()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for d := range q {
			if wait := time.Until(d.at); wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
				}
			}
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: d.p.ToBuffer()})
			dst.InjectInbound(ipv4.ProtocolNumber, in)
			in.DecRef()
			d.p.DecRef()
		}
	}()
}

func simStack(t *testing.T, last byte) (*stack.Stack, *channel.Endpoint, tcpip.Address) {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	ep := channel.New(4096, 1280, "")
	ip := tcpip.AddrFrom4([4]byte{192, 0, 2, last})
	if e := s.CreateNIC(1, ep); e != nil {
		t.Fatal(e)
	}
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: ip.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	return s, ep, ip
}

func cpuTime() time.Duration {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func TestBBRSimulatedPath(t *testing.T) {
	flows := int(simEnv("FLOWS", 16))
	rate := simEnv("MBPS", 100) * 125000 // bytes/s
	loss := simEnv("LOSS", 0.01)
	oneWay := time.Duration(simEnv("DELAY_MS", 90)) * time.Millisecond
	warm := time.Duration(simEnv("WARM_S", 10)) * time.Second
	measure := time.Duration(simEnv("MEASURE_S", 30)) * time.Second
	seed := int64(simEnv("SEED", 49))
	rack := simEnv("RACK", 0) != 0
	profile := os.Getenv("BBRSIM_PROFILE")

	server, sTx, sIP := simStack(t, 1)
	defer server.Close()
	client, cTx, _ := simStack(t, 2)
	defer client.Close()
	if err := tcp.ConfigureBBR(server, tcp.BBRSettings{Profile: profile, InitialCwnd: 32, PacingBurst: 24, BurstWindow: time.Millisecond, Quiet: true}); err != nil {
		t.Fatal(err)
	}
	cc := tcpip.CongestionControlOption("bbr")
	if e := server.SetTransportProtocolOption(tcp.ProtocolNumber, &cc); e != nil {
		t.Fatal(e)
	}
	recovery := tcpip.TCPRecovery(0)
	if rack {
		recovery = tcpip.TCPRACKLossDetection
	}
	for _, st := range []*stack.Stack{server, client} {
		if e := st.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); e != nil {
			t.Fatal(e)
		}
		sack := tcpip.TCPSACKEnabled(true)
		if e := st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
			t.Fatal(e)
		}
	}
	if err := tcp.SetBufferSizes(server, int(simEnv("SNDBUF_KB", 1024))<<10, 256<<10); err != nil {
		t.Fatal(err)
	}
	if err := tcp.SetBufferSizes(client, 256<<10, 6<<20); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	var down, up linkStats
	link(ctx, &wg, &down, sTx, cTx, rand.New(rand.NewSource(seed)), loss, rate, oneWay, time.Duration(simEnv("QUEUE_MS", 50))*time.Millisecond)
	link(ctx, &wg, &up, cTx, sTx, rand.New(rand.NewSource(seed+1)), loss, 0, oneWay, 0)

	addr := tcpip.FullAddress{NIC: 1, Addr: sIP, Port: 9000}
	ln, err := gonet.ListenTCP(server, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	payload := make([]byte, 32<<10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for ctx.Err() == nil {
					if _, err := c.Write(payload); err != nil {
						return
					}
				}
			}()
		}
	}()
	counts := make([]atomic.Int64, flows)
	for i := range flows {
		c, err := gonet.DialContextTCP(ctx, client, addr, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		go func() {
			buf := make([]byte, 64<<10)
			for {
				n, err := c.Read(buf)
				counts[i].Add(int64(n))
				if err != nil {
					if err != io.EOF && ctx.Err() == nil {
						t.Log(err)
					}
					return
				}
			}
		}()
	}
	total := func() (sum int64) {
		for i := range counts {
			sum += counts[i].Load()
		}
		return
	}
	time.Sleep(warm)
	start, cpu0, startTime := total(), cpuTime(), time.Now()
	worst := 1e18
	tick := time.NewTicker(10 * time.Second)
	last := start
	for time.Since(startTime) < measure {
		<-tick.C
		now := total()
		worst = min(worst, float64(now-last)*8/10/1e6)
		last = now
	}
	tick.Stop()
	elapsed := time.Since(startTime)
	bytes := total() - start
	cpu := cpuTime() - cpu0
	st := server.Stats().TCP
	retrans := st.Retransmits.Value()
	fmt.Printf("BBRSIM-link down: %v up: %v\n", &down, &up)
	fmt.Printf("BBRSIM-detail segments_sent=%d timeouts=%d fast_retransmit=%d sack_recovery=%d spurious_rto=%d\n",
		st.SegmentsSent.Value(), st.Timeouts.Value(), st.FastRetransmit.Value(), st.SACKRecovery.Value(), st.SpuriousRTORecovery.Value())
	fmt.Printf("BBRSIM queue_ms=%.0f flows=%d mbps=%.0f loss=%.3f rtt=%s seed=%d rack=%t profile=%q goodput_mbps=%.2f worst10s_mbps=%.2f cpu_ms_per_mib=%.2f retransmits=%d\n",
		simEnv("QUEUE_MS", 50), flows, rate/125000, loss, 2*oneWay, seed, rack, profile, float64(bytes)*8/elapsed.Seconds()/1e6, worst,
		float64(cpu.Milliseconds())/(float64(bytes)/(1<<20)), retrans)
}
