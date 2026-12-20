// Package proxy serves HTTP and SOCKS5 over the same Tailnet TCP listener.
package proxy

import (
	"bufio"
	"cmp"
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

// CopyMode controls extra TCP payload copies for all proxy Brutal sessions.
type CopyMode string

const (
	CopyNone      CopyMode = "none"
	CopyRepair    CopyMode = "repair"
	CopyRedundant CopyMode = "redundant"
)

// Server holds per-device Brutal accounting and must not be copied after first use.
type Server struct {
	DialTCP, DialUDP Dial
	// Tunnel takes ownership of data transfer after a successful proxy handshake.
	Tunnel func(context.Context, *net.TCPConn, *net.TCPConn)
	// DNS answers a wire query, such as exit.Resolver.Exchange. When nil,
	// each lookup opens its own TCP connection to 1.1.1.1 through DialTCP.
	DNS          func(context.Context, []byte) ([]byte, error)
	Ready        func() bool
	ListenPacket func(string, string) (net.PacketConn, error)
	PeerID       func(context.Context, netip.AddrPort) string
	MaxMbps      float64 // per requested rate; 0 means 1,000,000
	CopyMode     CopyMode
	// DefaultCC is the congestion controller for requests without speed
	// credentials: "bbr" (when empty), "cubic", "reno" or "brutal".
	// DefaultBrutalRate is the payload bytes per second used for "brutal";
	// such requests share the device budget like speed:<rate> requests.
	DefaultCC         string
	DefaultBrutalRate int64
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

// ServeConn handles an already authorized tailnet connection. The caller
// owns the socket and must close it on context cancellation and return.
func (s *Server) ServeConn(ctx context.Context, c net.Conn) { s.handle(ctx, c) }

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

var speedFormat = regexp.MustCompile(`(?i)^([0-9]*\.[0-9]+|[0-9]+)(k(?:bps)?|m(?:bps)?|g(?:bps)?)?$`)

func parseSpeed(password string, limit float64) (int64, error) {
	m := speedFormat.FindStringSubmatch(password)
	if m == nil {
		return 0, errors.New("invalid speed format")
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
		return 0, errors.New("speed outside configured range")
	}
	return int64(math.Round(mbps * 125000)), nil
}

func (f *session) selectCongestionControl(ctx context.Context, user, password string) error {
	f.releaseBrutal()
	if user == "" && password == "" {
		cc := cmp.Or(f.DefaultCC, "bbr")
		if cc == "brutal" {
			return f.setBrutal(ctx, f.DefaultBrutalRate)
		}
		if ep, ok := f.Conn.(interface{ SetCongestionControl(string) error }); ok {
			return ep.SetCongestionControl(cc)
		}
		return nil
	}
	if user != "speed" {
		return errors.New("expected proxy username speed")
	}
	rate, err := parseSpeed(password, f.MaxMbps)
	if err != nil {
		return err
	}
	return f.setBrutal(ctx, rate)
}

// setBrutal reserves rate in the device budget and applies Brutal to the connection.
func (f *session) setBrutal(ctx context.Context, rate int64) error {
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
	gain := f.Gain
	if gain == 0 {
		gain = 20
	}
	mode := f.CopyMode
	if mode == "" {
		mode = CopyNone
	}
	switch mode {
	case CopyRepair:
		conn, ok := f.Conn.(interface {
			SetBrutalRepairCopies(string, int64, int) error
		})
		if !ok {
			err = errors.New("TCP endpoint cannot set Brutal repair copies")
		} else {
			err = conn.SetBrutalRepairCopies(key, rate, gain)
		}
	case CopyRedundant:
		copies, ok := f.Conn.(interface {
			SetBrutalWithDataCopies(string, int64, int, bool) error
		})
		if !ok {
			err = errors.New("TCP endpoint cannot set Brutal data copies")
		} else {
			err = copies.SetBrutalWithDataCopies(key, rate, gain, true)
		}
	case CopyNone:
		err = ep.SetBrutal(key, rate, gain)
	default:
		err = errors.New("invalid Brutal copy mode")
	}
	if err != nil {
		release()
		return err
	}
	f.release = release
	if !f.Quiet {
		log.Printf("proxy=%s src=%s brutal_bytes_per_second=%d gain_tenths=%d copy_mode=%s", f.protocol, f.src, rate, gain, mode)
	}
	return nil
}
func (f *session) logOpen(c net.Conn, dst netip.AddrPort) {
	if !f.Quiet {
		log.Printf("proxy=%s src=%s dst=%s", f.protocol, f.src, dst)
		metrics.Buffers(f.Conn, c, f.src, dst)
	}
}
func (f *session) tunnel(ctx context.Context, client *peekConn, c net.Conn, dst netip.AddrPort) {
	f.logOpen(c, dst)
	if f.Tunnel != nil {
		a, ok := f.Conn.(*net.TCPConn)
		b, ok2 := c.(*net.TCPConn)
		if ok && ok2 {
			// Hijack's reader precedes the protocol-sniffing reader. Flush both
			// before bypassing them, without reading any additional socket data.
			b.SetWriteDeadline(time.Now().Add(handshakeTimeout))
			for _, r := range []*bufio.Reader{client.reader, f.reader} {
				if n := r.Buffered(); n != 0 {
					data, err := r.Peek(n)
					if err != nil {
						return
					}
					if _, err = b.Write(data); err != nil {
						return
					}
					r.Discard(n)
				}
			}
			a.SetDeadline(time.Time{})
			b.SetDeadline(time.Time{})
			f.Tunnel(ctx, a, b)
			return
		}
	}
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
