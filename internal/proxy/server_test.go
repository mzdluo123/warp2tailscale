package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSpeed(t *testing.T) {
	for _, tc := range []struct {
		input string
		rate  int64
	}{
		{".5", 62500}, {"500", 62500000}, {"12.5", 1562500}, {"500K", 62500}, {"500KBPS", 62500},
		{"1m", 125000}, {"2Mbps", 250000}, {"0.001g", 125000}, {"1GbPs", 125000000},
	} {
		r, e := parseSpeed(tc.input, 1000)
		if e != nil || r != tc.rate {
			t.Errorf("%q: %d %v", tc.input, r, e)
		}
	}
	for _, s := range []string{"", "0", "499k", "1.001g", "NaN", "Inf", "+1", "1e2", "12mb", "bbr", "40@2", "500@", "10@2.55", "10@0.4", "10@8.1", "10@2@2", " 12"} {
		if _, err := parseSpeed(s, 1000); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if r, e := parseSpeed("1000g", 0); r != 125000000000 || e != nil {
		t.Fatal(r, e)
	}
}

type setting struct {
	key  string
	rate int64
	gain int
}
type recordingListener struct {
	net.Listener
	changes chan setting
}
type recordingConn struct {
	*net.TCPConn
	changes chan setting
}

func (c recordingConn) SetCongestionControl(cc string) error {
	c.changes <- setting{key: cc}
	return nil
}
func (c recordingConn) SetBrutal(k string, r int64, g int) error {
	c.changes <- setting{k, r, g}
	return nil
}
func (c recordingConn) SetBrutalWithDataCopies(k string, r int64, g int, enabled bool) error {
	if !enabled {
		return errors.New("expected data copies")
	}
	return c.SetBrutal(k+"/redundant", r, g)
}

func (c recordingConn) SetBrutalRepairCopies(k string, r int64, g int) error {
	c.changes <- setting{k + "/repair", r, g}
	return nil
}

func TestHTTPConnectWithRepairCopies(t *testing.T) {
	f := serveTest(t, &Server{DialTCP: echoDial, MaxMbps: 50, CopyMode: CopyRepair})
	c := f.connect(t)
	token := base64.StdEncoding.EncodeToString([]byte("speed:40"))
	fmt.Fprintf(c, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\nProxy-Authorization: Basic %s\r\n\r\n", token)
	expect(t, c, []byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	f.expectSetting(t, setting{"127.0.0.1#speed=5000000/repair", 5000000, 20})
}

func TestHTTPConnectWithDataCopies(t *testing.T) {
	f := serveTest(t, &Server{DialTCP: echoDial, MaxMbps: 50, CopyMode: CopyRedundant})
	c := f.connect(t)
	token := base64.StdEncoding.EncodeToString([]byte("speed:40"))
	fmt.Fprintf(c, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\nProxy-Authorization: Basic %s\r\n\r\n", token)
	expect(t, c, []byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	f.expectSetting(t, setting{"127.0.0.1#speed=5000000/redundant", 5000000, 20})
}

func (l recordingListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return recordingConn{c.(*net.TCPConn), l.changes}, nil
}

type fixture struct {
	addr    string
	cancel  context.CancelFunc
	changes chan setting
}

func serveTest(t *testing.T, s *Server) fixture {
	t.Helper()
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f := fixture{ln.Addr().String(), cancel, make(chan setting, 16)}
	if s.Ready == nil {
		s.Ready = func() bool { return true }
	}
	s.ListenPacket = net.ListenPacket
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, recordingListener{ln, f.changes}) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("proxy did not stop")
		}
	})
	return f
}
func (f fixture) expectSetting(t *testing.T, want setting) {
	t.Helper()
	select {
	case got := <-f.changes:
		if got != want {
			t.Fatalf("got setting %+v, want %+v", got, want)
		}
	default:
		t.Fatalf("missing setting %+v", want)
	}
}
func (f fixture) connect(t *testing.T) net.Conn {
	t.Helper()
	c, e := net.Dial("tcp", f.addr)
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}
func expect(t *testing.T, r io.Reader, want []byte) {
	t.Helper()
	b, err := readBytes(r, len(want))
	if err != nil || !bytes.Equal(b, want) {
		t.Fatalf("got %x (%v), want %x", b, err, want)
	}
}

func echoDial(context.Context, netip.AddrPort) (net.Conn, error) {
	c, u := net.Pipe()
	go func() { defer u.Close(); io.Copy(u, u) }()
	return c, nil
}

func TestCONNECT(t *testing.T) {
	f := serveTest(t, &Server{DialTCP: echoDial})
	c := f.connect(t)
	io.WriteString(c, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\nearly data")
	expect(t, c, []byte("HTTP/1.1 200 Connection Established\r\n\r\nearly data"))
	f.expectSetting(t, setting{key: "bbr"})
	f.cancel()
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestDefaultCongestionControl(t *testing.T) {
	f := serveTest(t, &Server{DialTCP: echoDial, DefaultCC: "cubic"})
	c := f.connect(t)
	io.WriteString(c, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n")
	expect(t, c, []byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	f.expectSetting(t, setting{key: "cubic"})

	// Default Brutal shares the device budget with speed:<rate> requests.
	f = serveTest(t, &Server{DialTCP: echoDial, DefaultCC: "brutal", DefaultBrutalRate: 10000000, MaxMbps: 100})
	c = f.connect(t)
	c.Write([]byte{5, 1, 0})
	expect(t, c, []byte{5, 0})
	f.expectSetting(t, setting{"127.0.0.1#speed=10000000", 10000000, 20})
	busy := f.connect(t)
	token := base64.StdEncoding.EncodeToString([]byte("speed:30"))
	fmt.Fprintf(busy, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\nProxy-Authorization: Basic %s\r\n\r\n", token)
	if resp, err := http.ReadResponse(bufio.NewReader(busy), nil); err != nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("budget not shared: %v %v", resp, err)
	}
}

func TestHTTPForward(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	f := serveTest(t, &Server{DialTCP: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		if dst.String() != "1.1.1.1:80" {
			return nil, fmt.Errorf("wrong target %s", dst)
		}
		c, u := net.Pipe()
		go func() {
			defer u.Close()
			req, err := http.ReadRequest(bufio.NewReader(u))
			if err != nil {
				t.Error(err)
				return
			}
			if req.RequestURI != "/path?q=1" || req.Host != "1.1.1.1" {
				t.Error(req.RequestURI, req.Host)
			}
			for _, h := range []string{"Proxy-Authorization", "Keep-Alive", "X-Hop", "Proxy-Connection", "TE", "Upgrade", "Trailers"} {
				if req.Header.Get(h) != "" {
					t.Errorf("leaked %s", h)
				}
			}
			body, err := io.ReadAll(req.Body)
			if err != nil || string(body) != "abc" {
				t.Error(string(body), err)
			}
			io.WriteString(u, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\none")
			<-release
			io.WriteString(u, "two")
		}()
		return c, nil
	}, MaxMbps: 1000, Gain: 25})
	c := f.connect(t)
	fmt.Fprintf(c, "POST http://1.1.1.1/path?q=1 HTTP/1.1\r\nHost: elsewhere\r\nContent-Length: 3\r\nProxy-Authorization: Basic %s\r\nConnection: X-Hop, Keep-Alive\r\nX-Hop: hidden\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\nTrailers: hidden\r\nProxy-Connection: keep-alive\r\n\r\nabc", base64.StdEncoding.EncodeToString([]byte("speed:12.5")))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	expect(t, resp.Body, []byte("one"))
	releaseOnce.Do(func() { close(release) })
	expect(t, resp.Body, []byte("two"))
	if got := <-f.changes; got != (setting{"127.0.0.1#speed=1562500", 1562500, 25}) {
		t.Fatal(got)
	}
}

func TestHTTPKeepAlive(t *testing.T) {
	var dials atomic.Int32
	var ready atomic.Bool
	ready.Store(true)
	upstreamClosed := make(chan struct{}, 1)
	f := serveTest(t, &Server{
		Ready: ready.Load,
		DialTCP: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			dials.Add(1)
			c, u := net.Pipe()
			go func() {
				defer func() {
					u.Close()
					select {
					case upstreamClosed <- struct{}{}:
					default:
					}
				}()
				br := bufio.NewReader(u)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					io.Copy(io.Discard, req.Body)
					req.Body.Close()
					body := req.URL.Path
					fmt.Fprintf(u, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
				}
			}()
			return c, nil
		},
		MaxMbps: 1000,
		Gain:    25,
	})
	c := f.connect(t)
	br := bufio.NewReader(c)
	auth := base64.StdEncoding.EncodeToString([]byte("speed:12.5"))

	doReq := func(path, hdr string) *http.Response {
		t.Helper()
		fmt.Fprintf(c, "GET http://1.1.1.1%s HTTP/1.1\r\nHost: 1.1.1.1\r\n%s\r\n", path, hdr)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return resp
	}

	// Two requests with identical credentials reuse both client and upstream connections
	// without re-applying Brutal congestion control.
	for _, path := range []string{"/first", "/second"} {
		resp := doReq(path, "Proxy-Authorization: Basic "+auth+"\r\n")
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || resp.Close || string(body) != path {
			t.Fatalf("%s: status=%d close=%v body=%q err=%v", path, resp.StatusCode, resp.Close, body, err)
		}
	}
	f.expectSetting(t, setting{"127.0.0.1#speed=1562500", 1562500, 25})
	if len(f.changes) != 0 {
		t.Fatalf("unexpected redundant congestion control update: %+v", <-f.changes)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("expected 1 upstream dial, got %d", got)
	}

	// Changing credentials on the same keep-alive connection updates congestion control
	// while still reusing the upstream connection.
	resp := doReq("/third", "")
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || string(body) != "/third" {
		t.Fatalf("/third: status=%d body=%q err=%v", resp.StatusCode, body, err)
	}
	f.expectSetting(t, setting{key: "bbr"})
	if got := dials.Load(); got != 1 {
		t.Fatalf("expected 1 upstream dial after auth switch, got %d", got)
	}

	// Once egress is no longer ready, pooled upstream connections must not be reused.
	ready.Store(false)
	resp = doReq("/fourth", "")
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("/fourth when not ready: status=%d, want 502", resp.StatusCode)
	}
	select {
	case <-upstreamClosed:
	case <-time.After(time.Second):
		t.Fatal("pooled upstream connection was not closed when egress became unready")
	}
}
func TestHTTPReject(t *testing.T) {
	f := serveTest(t, &Server{MaxMbps: 100, DialTCP: func(context.Context, netip.AddrPort) (net.Conn, error) {
		t.Error("dialed rejected target")
		return nil, errors.New("unexpected dial")
	}})
	for _, tc := range []struct {
		host, auth string
		status     int
	}{
		{"1.1.1.1", "speed:101", 400}, {"1.1.1.1", "speed:fast", 400},
		{"1.1.1.1", "speed-repair:40", 400}, {"1.1.1.1", "speed-redundant:40", 400},
		{"1.1.1.1", "speed:40@2", 400}, {"1.1.1.1", "speed:BBR", 400},
		{"1.1.1.1", "other:any", 400}, {"127.0.0.1", "", 502}, {"[::1]", "", 502},
	} {
		c := f.connect(t)
		auth := ""
		if tc.auth != "" {
			auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(tc.auth)) + "\r\n"
		}
		fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n%s\r\n", tc.host, tc.host, auth)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != tc.status {
			t.Error(resp.Status)
		}
		resp.Body.Close()
		if tc.status == 502 {
			f.expectSetting(t, setting{key: "bbr"})
		}
		c.Close()
	}
}
func TestSOCKS(t *testing.T) {
	f := serveTest(t, &Server{DialTCP: echoDial, PeerID: func(context.Context, netip.AddrPort) string { return "device" }, MaxMbps: 500, CopyMode: CopyRepair, Gain: 23})
	for _, auth := range []string{"", "other:bad", "speed:BbR", "speed-repair:40", "speed-redundant:40", "speed:40@2", "speed:500", "speed:501"} {
		c := f.connect(t)
		if auth == "" {
			c.Write([]byte{5, 1, 0})
			expect(t, c, []byte{5, 0})
		} else {
			c.Write([]byte{5, 2, 0, 2})
			expect(t, c, []byte{5, 2})
			user, pass, _ := strings.Cut(auth, ":")
			msg := append([]byte{1, byte(len(user))}, user...)
			msg = append(msg, byte(len(pass)))
			c.Write(append(msg, pass...))
			if auth != "speed:500" {
				expect(t, c, []byte{1, 1})
				continue
			}
			expect(t, c, []byte{1, 0})
		}
		msg := appendAddress([]byte{5, 1, 0}, netip.MustParseAddrPort("[2606:4700:4700::1111]:443"))
		c.Write(append(msg, "test"...))
		expect(t, c, []byte{5, 0, 0})
		if _, err := readTarget(c); err != nil {
			t.Fatal(err)
		}
		expect(t, c, []byte("test"))
		c.Close()
		want := setting{key: "bbr"}
		if auth == "speed:500" {
			want = setting{"device#speed=62500000/repair", 62500000, 23}
		}
		f.expectSetting(t, want)
	}
	if len(f.changes) != 0 {
		t.Fatal("invalid credentials changed the algorithm")
	}
	c := f.connect(t)
	c.Write([]byte{5, 1, 1})
	expect(t, c, []byte{5, 255})
}

func TestTunnelBufferedPayload(t *testing.T) {
	for _, proto := range []string{"http", "socks"} {
		t.Run(proto, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := net.Dial("tcp4", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetDeadline(time.Now().Add(3 * time.Second))
			inbound, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer inbound.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			used := make(chan struct{})
			s := Server{Ready: func() bool { return true }, Quiet: true,
				DialTCP: func(context.Context, netip.AddrPort) (net.Conn, error) {
					return net.Dial("tcp4", listener.Addr().String())
				},
				Tunnel: func(ctx context.Context, a, b *net.TCPConn) {
					close(used)
					io.Copy(b, a)
				}}
			data := bytes.Repeat([]byte("early-data"), 1200)
			prefix := []byte("CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n")
			if proto == "socks" {
				prefix = []byte{5, 1, 0, 5, 1, 0, 1, 1, 1, 1, 1, 1, 187}
			}
			if _, err = client.Write(append(prefix, data...)); err != nil {
				t.Fatal(err)
			}
			go s.ServeConn(ctx, inbound)
			listener.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
			origin, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			origin.SetDeadline(time.Now().Add(3 * time.Second))
			expect(t, origin, data)
			select {
			case <-used:
			case <-time.After(time.Second):
				t.Fatal("did not switch to TCP tunnel")
			}
		})
	}
}
