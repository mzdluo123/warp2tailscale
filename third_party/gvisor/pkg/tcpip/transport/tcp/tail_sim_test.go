//go:build bbrsim

// Request/response latency over a lossy long path, with and without copies of
// the end of each response. Tune through TAILSIM_* variables. All clients share
// one address, so they are one device to the loss gate; TAILSIM_ALWAYS=1 sends
// copies whatever the loss.
package tcp_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func tailEnv(name string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv("TAILSIM_"+name), 64); err == nil {
		return v
	}
	return def
}

// lossModel drops each packet by itself (burst 0), or everything that is sent
// during bad spells whose mean length is burst and whose share of time is p.
type lossModel struct {
	p     float64
	burst time.Duration
	rng   *rand.Rand
	bad   bool
	until time.Time
}

func (l *lossModel) drop(now time.Time) bool {
	if l.p == 0 {
		return false
	}
	if l.burst == 0 {
		return l.rng.Float64() < l.p
	}
	if l.until.IsZero() {
		l.until = now
	}
	for !now.Before(l.until) {
		l.bad = !l.bad
		mean := float64(l.burst)
		if !l.bad {
			mean *= (1 - l.p) / l.p
		}
		l.until = l.until.Add(time.Duration(l.rng.ExpFloat64() * mean))
	}
	return l.bad
}

type timedPacket struct {
	p  []byte
	at time.Time
}

func channelIO(ep *channel.Endpoint) (func(context.Context) []byte, func([]byte)) {
	return func(ctx context.Context) []byte {
			p := ep.ReadContext(ctx)
			if p == nil {
				return nil
			}
			defer p.DecRef()
			v := p.ToView()
			defer v.Release()
			return append([]byte(nil), v.AsSlice()...)
		}, func(b []byte) {
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
			ep.InjectInbound(ipv4.ProtocolNumber, in)
			in.DecRef()
		}
}

// kernelIO puts this machine's own TCP at the receiving end, behind a TUN
// device that holds 198.18.77.2. It needs root.
func kernelIO(t *testing.T) (func(context.Context) []byte, func([]byte)) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	ifr, _ := unix.NewIfreq("tailsim0")
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "tun")
	t.Cleanup(func() { f.Close() })
	sk, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(sk)
	set := func(req uint, fill func(*unix.Ifreq)) {
		r, _ := unix.NewIfreq("tailsim0")
		fill(r)
		if err := unix.IoctlIfreq(sk, req, r); err != nil {
			t.Fatal(err)
		}
	}
	set(unix.SIOCSIFADDR, func(r *unix.Ifreq) { r.SetInet4Addr([]byte{198, 18, 77, 2}) })
	set(unix.SIOCSIFNETMASK, func(r *unix.Ifreq) { r.SetInet4Addr([]byte{255, 255, 255, 0}) })
	set(unix.SIOCSIFMTU, func(r *unix.Ifreq) { r.SetUint32(1280) })
	set(unix.SIOCSIFFLAGS, func(r *unix.Ifreq) { r.SetUint16(unix.IFF_UP | unix.IFF_RUNNING) })
	var once sync.Once
	return func(ctx context.Context) []byte {
		once.Do(func() { context.AfterFunc(ctx, func() { f.SetReadDeadline(time.Now()) }) })
		for {
			b := make([]byte, 2048)
			n, err := f.Read(b)
			if err != nil {
				return nil
			}
			if b[0]>>4 == 4 && b[9] == 6 {
				return b[:n]
			}
		}
	}, func(b []byte) { f.Write(b) }
}

type pathStats struct{ packets, bytes, lost atomic.Int64 }

// tailPath gives every connection (by the client's port) a path of its own.
func tailPath(ctx context.Context, wg *sync.WaitGroup, st *pathStats, read func(context.Context) []byte, inject func([]byte), portAt int, p float64, burst, delay time.Duration, seed int64) {
	q := make(chan timedPacket, 1<<16)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(q)
		models := map[uint16]*lossModel{}
		for {
			pkt := read(ctx)
			if pkt == nil {
				return
			}
			now := time.Now()
			st.packets.Add(1)
			st.bytes.Add(int64(len(pkt)))
			port := binary.BigEndian.Uint16(pkt[20+portAt:])
			m := models[port]
			if m == nil {
				m = &lossModel{p: p, burst: burst, rng: rand.New(rand.NewSource(seed + int64(port%200)))}
				models[port] = m
			}
			if m.drop(now) {
				st.lost.Add(1)
				continue
			}
			q <- timedPacket{pkt, now.Add(delay)}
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
			inject(d.p)
		}
	}()
}

func pct(v []float64, p float64) float64 { return v[min(len(v)-1, int(p*float64(len(v))))] }

func TestTailCopyRequests(t *testing.T) {
	conns, reqs := int(tailEnv("CONNS", 100)), int(tailEnv("REQS", 20))
	size := int(tailEnv("BYTES", 3600))
	chunk, gap := int(tailEnv("CHUNK", 0)), time.Duration(tailEnv("GAP_MS", 0))*time.Millisecond
	portBase := int(tailEnv("PORT", 20000)) // a multiple of 200 keeps the losses of a seed
	oneWay := time.Duration(tailEnv("DELAY_MS", 90)) * time.Millisecond
	burst := time.Duration(tailEnv("BURST_MS", 0) * float64(time.Millisecond))
	seed := int64(tailEnv("SEED", 1))
	mode, cc := os.Getenv("TAILSIM_MODE"), os.Getenv("TAILSIM_CC")
	if cc == "" {
		cc = "brutal"
	}
	server, sTx, sIP := simStack(t, 1)
	defer server.Close()
	client, cTx, cIP := simStack(t, 2)
	defer client.Close()
	if err := tcp.ConfigureBBR(server, tcp.BBRSettings{InitialCwnd: 32, PacingBurst: 24, BurstWindow: time.Millisecond, Quiet: true}); err != nil {
		t.Fatal(err)
	}
	if mode == "tail" {
		if err := tcp.ConfigureTailCopies(server, tcp.TailCopySettings{Packets: int(tailEnv("PACKETS", 10)), Delay: time.Duration(tailEnv("COPY_MS", 15) * float64(time.Millisecond)), SharePercent: int(tailEnv("SHARE", 5)), MaxCopies: int(tailEnv("COPIES", 1)), MaxRate: int64(tailEnv("MAX_MBPS", 10) * 125000), ObserveOnly: tailEnv("OBSERVE", 0) != 0, Always: tailEnv("ALWAYS", 0) != 0}); err != nil {
			t.Fatal(err)
		}
	}
	for _, st := range []*stack.Stack{server, client} {
		rack, sack := tcpip.TCPRecovery(tcpip.TCPRACKLossDetection), tcpip.TCPSACKEnabled(true)
		for _, o := range []tcpip.SettableTransportProtocolOption{&rack, &sack} {
			if e := st.SetTransportProtocolOption(tcp.ProtocolNumber, o); e != nil {
				t.Fatal(e)
			}
		}
		if err := tcp.SetBufferSizes(st, 4<<20, int(tailEnv("RCVBUF_MB", 4))<<20); err != nil {
			t.Fatal(err)
		}
	}
	if cc == "bbr" {
		o := tcpip.CongestionControlOption("bbr")
		if e := server.SetTransportProtocolOption(tcp.ProtocolNumber, &o); e != nil {
			t.Fatal(e)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	var down, up pathStats
	sRead, sInject := channelIO(sTx)
	cRead, cInject := channelIO(cTx)
	kernel := tailEnv("KERNEL", 0) != 0
	if kernel {
		sIP = tcpip.AddrFrom4([4]byte{198, 18, 77, 1})
		if e := server.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: sIP.WithPrefix()}, stack.AddressProperties{}); e != nil {
			t.Fatal(e)
		}
		cRead, cInject = kernelIO(t)
	}
	tailPath(ctx, &wg, &down, sRead, cInject, 2, tailEnv("LOSS", .15), burst, oneWay, seed*100003)
	tailPath(ctx, &wg, &up, cRead, sInject, 0, tailEnv("UPLOSS", .01), 0, oneWay, seed*200003)

	addr := tcpip.FullAddress{NIC: 1, Addr: sIP, Port: 9000}
	ln, err := gonet.ListenTCP(server, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var last atomic.Pointer[gonet.TCPConn]
	var sentAt sync.Map // client address -> when its response was written
	go func() {
		payload := make([]byte, size)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				key := c.RemoteAddr().String()
				ep := c.(*gonet.TCPConn)
				last.Store(ep)
				if cc == "brutal" {
					rate := int64(tailEnv("MBPS", 80) * 125000)
					switch mode {
					case "all":
						err = ep.SetBrutalWithDataCopies(key, rate, 20, true)
					case "repair":
						err = ep.SetBrutalRepairCopies(key, rate, 20)
					default:
						err = ep.SetBrutal(key, rate, 20)
					}
					if err != nil {
						t.Error(err)
						return
					}
				}
				req := make([]byte, 100)
				for {
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					sentAt.Store(key, time.Now())
					if chunk == 0 {
						_, err = c.Write(payload)
					}
					for at := 0; chunk > 0 && at < size && err == nil; at += chunk {
						if at > 0 {
							time.Sleep(gap)
						}
						_, err = c.Write(payload[at:min(size, at+chunk)])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	var mu sync.Mutex
	var resp, total []float64
	var cg sync.WaitGroup
	for i := range conns {
		cg.Add(1)
		go func() {
			defer cg.Done()
			rng := rand.New(rand.NewSource(seed*7919 + int64(i)))
			time.Sleep(time.Duration(rng.Intn(400)) * time.Millisecond)
			var c net.Conn
			var err error
			if kernel {
				d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(198, 18, 77, 2), Port: portBase + i}}
				c, err = d.DialContext(ctx, "tcp4", "198.18.77.1:9000")
			} else {
				c, err = gonet.DialTCPWithBind(ctx, client, tcpip.FullAddress{Addr: cIP, Port: uint16(portBase + i)}, addr, ipv4.ProtocolNumber)
			}
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			req, buf := make([]byte, 100), make([]byte, size)
			for n := range reqs + 1 {
				start := time.Now()
				c.Write(req)
				if _, err := io.ReadFull(c, buf); err != nil {
					t.Error(err)
					return
				}
				end := time.Now()
				at, _ := sentAt.Load(c.LocalAddr().String())
				if n > 0 { // the first one measures the round trip
					mu.Lock()
					resp = append(resp, float64(end.Sub(at.(time.Time)))/1e6)
					total = append(total, float64(end.Sub(start))/1e6)
					mu.Unlock()
				}
				time.Sleep(2*oneWay + time.Duration(rng.Intn(200))*time.Millisecond)
			}
		}()
	}
	cg.Wait()
	sort.Float64s(resp)
	sort.Float64s(total)
	mean := 0.0
	slow := 0
	for _, v := range resp {
		mean += v / float64(len(resp))
	}
	// Slow: at least one more round trip than an unharmed response needs.
	ideal := pct(resp, .02)
	for _, v := range resp {
		if v > ideal+float64(2*oneWay)/1e6*.8 {
			slow++
		}
	}
	tail, _ := last.Load().TailCopyMetrics()
	st := server.Stats().TCP
	n := float64(len(resp))
	fmt.Printf("TAILSIM mode=%s cc=%s bytes=%d loss=%g burst=%v seed=%d n=%d slow=%.1f%% mean=%.0f p50=%.0f p95=%.0f p99=%.0f req_p95=%.0f wire_per_payload=%.3f retrans/resp=%.3f rto/resp=%.4f measured_loss=%.3f se_slow=%.1f copies/resp=%.2f repaired/resp=%.3f est_loss=%.3f state=%s switches=%d skipped/resp=%.2f congested=%d\n",
		mode, cc, size, tailEnv("LOSS", .15), burst, seed, len(resp), 100*float64(slow)/n, mean, pct(resp, .5), pct(resp, .95), pct(resp, .99), pct(total, .95),
		float64(down.bytes.Load())/float64(size*conns*(reqs+1)), float64(st.Retransmits.Value())/n, float64(st.Timeouts.Value())/n, float64(down.lost.Load())/float64(down.packets.Load()),
		100*math.Sqrt(float64(slow)/n*(1-float64(slow)/n)/n),
		float64(tail.Copies)/n, float64(tail.Repaired)/n, tail.Loss, tail.State, tail.Switches, float64(tail.Skipped)/n, tail.Congested)
}
