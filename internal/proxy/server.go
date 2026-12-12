// Package proxy serves HTTP and SOCKS5 over the same Tailnet TCP listener.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"warp2tailscale/internal/exit"
	"warp2tailscale/internal/metrics"
)

const handshakeTimeout = 15 * time.Second

type Dial func(context.Context, netip.AddrPort) (net.Conn, error)

// Server holds per-device Brutal accounting and must not be copied after first use.
type Server struct {
	DialTCP, DialUDP Dial
	// DNS answers a wire query, such as exit.Resolver.Exchange. When nil,
	// each lookup opens its own TCP connection to 1.1.1.1 through DialTCP.
	DNS          func(context.Context, []byte) ([]byte, error)
	Ready        func() bool
	ListenPacket func(string, string) (net.PacketConn, error)
	PeerID       func(context.Context, netip.AddrPort) string
	MaxMbps      float64 // per requested rate; 0 means 1,000,000
	// MaxMbpsPerPeer caps the sum of one device's distinct active Brutal
	// rates; 0 uses the effective MaxMbps. MaxBrutalGroupsPerPeer caps how many
	// distinct rates it may hold; 0 uses DefaultMaxBrutalGroups.
	MaxMbpsPerPeer            float64
	MaxBrutalGroupsPerPeer    int
	Gain                      int
	IdleTimeout               time.Duration // SOCKS5 UDP association
	TCPIdleTimeout            time.Duration // relayed TCP; 0 uses exit.DefaultTCPIdleTimeout
	DNSOnly, BlockQUIC, Quiet bool

	brutal brutalLedger
}

// Serve owns l and waits for every accepted flow during shutdown.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	var flows sync.WaitGroup
	defer flows.Wait()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer func() {
		if stop() {
			l.Close()
		}
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		flows.Add(1)
		go func() {
			defer flows.Done()
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			s.handle(ctx, c)
		}()
	}
}

type peekConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *peekConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *peekConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Close()
}

type session struct {
	*Server
	*peekConn
	src      netip.AddrPort
	protocol string
	release  func() // returns this connection's Brutal reservation
}

func (f *session) releaseBrutal() {
	if f.release != nil {
		f.release()
		f.release = nil
	}
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	reader := bufio.NewReader(c)
	first, err := reader.Peek(1)
	if err != nil {
		return
	}
	src, err := addrPort(c.RemoteAddr())
	if err != nil {
		return
	}
	f := &session{Server: s, peekConn: &peekConn{c, reader}, src: src, protocol: "HTTP"}
	defer f.releaseBrutal()
	if first[0] == 5 {
		f.protocol = "SOCKS5"
		f.socks(ctx)
	} else {
		f.http(ctx)
	}
}
func addrPort(a net.Addr) (netip.AddrPort, error) {
	if a == nil {
		return netip.AddrPort{}, errors.New("missing address")
	}
	return netip.ParseAddrPort(a.String())
}

var speedFormat = regexp.MustCompile(`(?i)^([0-9]*\.[0-9]+|[0-9]+)(k(?:bps)?|m(?:bps)?|g(?:bps)?)?(?:@([0-9]*\.[0-9]0*|[0-9]+))?$`)

func parseSpeed(password string, limit float64, gain int) (int64, int, error) {
	m := speedFormat.FindStringSubmatch(password)
	if m == nil {
		return 0, 0, errors.New("invalid speed format")
	}
	mbps, _ := strconv.ParseFloat(m[1], 64)
	switch strings.ToLower(m[2]) {
	case "k", "kbps":
		mbps /= 1000
	case "g", "gbps":
		mbps *= 1000
	}
	if limit == 0 {
		limit = 1e6
	}
	if !(mbps >= 0.5 && mbps <= limit) {
		return 0, 0, errors.New("speed outside configured range")
	}
	if m[3] != "" {
		g, _ := strconv.ParseFloat(m[3], 64)
		if !(g >= 0.5 && g <= 8 && math.Round(g*10) == g*10) {
			return 0, 0, errors.New("gain must be 0.5..8.0 in tenths")
		}
		gain = int(math.Round(g * 10))
	}
	if gain == 0 {
		gain = 20
	}
	return int64(math.Round(mbps * 125000)), gain, nil
}
func (f *session) selectCongestionControl(ctx context.Context, user, password string) error {
	f.releaseBrutal()
	if (user != "speed" && user != "speed-redundant" && user != "speed-repair") || strings.EqualFold(password, "bbr") {
		if ep, ok := f.Conn.(interface{ SetCongestionControl(string) error }); ok {
			return ep.SetCongestionControl("bbr")
		}
		return nil
	}
	rate, gain, err := parseSpeed(password, f.MaxMbps, f.Gain)
	if err != nil {
		return err
	}
	ep, ok := f.Conn.(interface {
		SetBrutal(string, int64, int) error
	})
	if !ok {
		return errors.New("TCP endpoint cannot set Brutal")
	}
	peer := ""
	if f.PeerID != nil {
		lookup, cancel := context.WithTimeout(ctx, handshakeTimeout)
		peer = f.PeerID(lookup, f.src)
		cancel()
	}
	if peer == "" {
		peer = f.src.Addr().String()
	}
	limit := f.MaxMbpsPerPeer
	if limit == 0 {
		limit = f.MaxMbps
	}
	if limit == 0 {
		limit = 1e6
	}
	groups := f.MaxBrutalGroupsPerPeer
	if groups == 0 {
		groups = DefaultMaxBrutalGroups
	}
	release, err := f.brutal.acquire(peer, rate, int64(math.Round(limit*125000)), groups)
	if err != nil {
		if !f.Quiet {
			log.Printf("proxy=%s src=%s peer=%s brutal_bytes_per_second=%d: %v", f.protocol, f.src, peer, rate, err)
		}
		return err
	}
	key := fmt.Sprintf("%s#speed=%d", peer, rate)
	if user == "speed-repair" {
		conn, ok := f.Conn.(interface {
			SetBrutalRepairCopies(string, int64, int) error
		})
		if !ok {
			err = errors.New("TCP endpoint cannot set Brutal repair copies")
		} else {
			err = conn.SetBrutalRepairCopies(key, rate, gain)
		}
	} else if user == "speed-redundant" {
		copies, ok := f.Conn.(interface {
			SetBrutalWithDataCopies(string, int64, int, bool) error
		})
		if !ok {
			err = errors.New("TCP endpoint cannot set Brutal data copies")
		} else {
			err = copies.SetBrutalWithDataCopies(key, rate, gain, true)
		}
	} else {
		err = ep.SetBrutal(key, rate, gain)
	}
	if err != nil {
		release()
		return err
	}
	f.release = release
	if !f.Quiet {
		log.Printf("proxy=%s src=%s brutal_bytes_per_second=%d gain_tenths=%d data_copies=%t policy=%s", f.protocol, f.src, rate, gain, user != "speed", user)
	}
	return nil
}
func (f *session) logOpen(c net.Conn, dst netip.AddrPort) {
	if !f.Quiet {
		log.Printf("proxy=%s src=%s dst=%s", f.protocol, f.src, dst)
		metrics.Buffers(f.Conn, c, f.src, dst)
	}
}
func (f *session) tunnel(ctx context.Context, client, c net.Conn, dst netip.AddrPort) {
	f.logOpen(c, dst)
	up, down := exit.Relay(ctx, client, c, f.TCPIdleTimeout)
	if !f.Quiet {
		metrics.TCP(f.Conn, f.src, dst, up, down)
	}
}

func readBytes(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
