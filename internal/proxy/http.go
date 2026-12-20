package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"warp2tailscale/internal/metrics"
)

const httpIdleTimeout = 60 * time.Second

// Let net/http own parsing, header limits, Expect: 100-continue and streaming.
// Serve waits for this one connection (including a hijacked tunnel) to finish.
type httpConn struct {
	*peekConn
	done chan struct{}
	once sync.Once
}

func (c *httpConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

type oneListener struct {
	c        *httpConn
	accepted bool
}

func (l *oneListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.c, nil
	}
	<-l.c.done
	return nil, net.ErrClosed
}
func (l *oneListener) Addr() net.Addr { return l.c.LocalAddr() }
func (l *oneListener) Close() error   { return nil }

type upstreamConn struct {
	net.Conn
	dst netip.AddrPort
}

type httpSession struct {
	*session
	tr       *http.Transport
	authSet  bool
	lastUser string
	lastPass string
}

func (f *session) http(ctx context.Context) {
	// net/http now owns the handshake deadline. Large response bodies may outlive it.
	f.SetDeadline(time.Time{})
	idleTimeout := httpIdleTimeout
	if f.TCPIdleTimeout > 0 && f.TCPIdleTimeout < idleTimeout {
		idleTimeout = f.TCPIdleTimeout
	}
	tr := &http.Transport{
		DialContext: func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.ParseUint(p, 10, 16)
			if err != nil || port == 0 {
				return nil, errors.New("invalid target port")
			}
			c, dst, err := f.dial(dialCtx, target{h, uint16(port)}, f.DialTCP)
			if err != nil {
				return nil, err
			}
			f.logOpen(c, dst)
			return &upstreamConn{Conn: c, dst: dst}, nil
		},
		DisableCompression:    true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       idleTimeout,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer tr.CloseIdleConnections()
	s := &httpSession{session: f, tr: tr}
	h := &http.Server{
		ReadHeaderTimeout: handshakeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler:           http.HandlerFunc(s.request),
	}
	c := &httpConn{peekConn: f.peekConn, done: make(chan struct{})}
	h.Serve(&oneListener{c: c})
}

type countedBody struct {
	io.ReadCloser
	n atomic.Int64
}

func (b *countedBody) Read(p []byte) (int, error) {
	n, e := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, e
}

func (s *httpSession) proxyAuthorization(ctx context.Context, header string) error {
	var user, password string
	if header != "" {
		scheme, token, _ := strings.Cut(header, " ")
		if !strings.EqualFold(scheme, "Basic") {
			return errors.New("expected Basic proxy credentials")
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token))
		var ok bool
		user, password, ok = strings.Cut(string(raw), ":")
		if err != nil || !ok || user == "" {
			return errors.New("invalid proxy credentials")
		}
	}
	if s.authSet && user == s.lastUser && password == s.lastPass {
		return nil
	}
	if err := s.selectCongestionControl(ctx, user, password); err != nil {
		s.authSet = false
		return err
	}
	s.authSet = true
	s.lastUser = user
	s.lastPass = password
	return nil
}

func (s *httpSession) request(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.proxyAuthorization(ctx, r.Header.Get("Proxy-Authorization")); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errBrutalBudget) {
			code = http.StatusTooManyRequests
		}
		http.Error(w, err.Error(), code)
		return
	}
	connect := r.Method == http.MethodConnect
	host := r.URL.Hostname()
	port := uint64(80)
	if p := r.URL.Port(); p != "" {
		var err error
		port, err = strconv.ParseUint(p, 10, 16)
		if err != nil || port == 0 {
			http.Error(w, "invalid target port", http.StatusBadRequest)
			return
		}
	} else if connect || strings.HasSuffix(r.URL.Host, ":") {
		http.Error(w, "missing target port", http.StatusBadRequest)
		return
	}
	if host == "" || r.URL.User != nil || !connect && r.URL.Scheme != "http" {
		http.Error(w, "expected an HTTP proxy target", http.StatusBadRequest)
		return
	}
	if connect {
		c, dst, err := s.dial(ctx, target{host, uint16(port)}, s.DialTCP)
		if err != nil {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		defer c.Close()
		client, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		// net/http may already have read the beginning of the tunnel.
		s.tunnel(ctx, &peekConn{client, rw.Reader}, c, dst)
		return
	}
	if _, _, err := s.check(target{host, uint16(port)}); err != nil {
		if !s.Ready() {
			s.tr.CloseIdleConnections()
		}
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	// An upstream may answer before the transport has finished sending the
	// request body. Without full duplex, writing the response headers closes
	// the inbound body, the transport's body write fails and it tears down the
	// upstream connection mid-response.
	if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
		http.Error(w, "full duplex unavailable", http.StatusInternalServerError)
		return
	}
	var dst netip.AddrPort
	if !s.Quiet {
		r = r.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				if uc, ok := info.Conn.(*upstreamConn); ok {
					dst = uc.dst
				}
			},
		}))
	}
	var down *countedBody
	var up *countedBody
	rp := httputil.ReverseProxy{Transport: s.tr, FlushInterval: -1, Rewrite: func(p *httputil.ProxyRequest) {
		// ReverseProxy strips standard hop-by-hop and Connection-nominated fields.
		// Disable its optional upgrade and trailer forwarding on this HTTP-only path.
		p.Out.Header.Del("Te")
		p.Out.Header.Del("Trailers")
		p.Out.Header.Del("Upgrade")
		p.Out.Header.Del("Connection")
		p.Out.Trailer = nil
		p.Out.URL.RawQuery = r.URL.RawQuery
		if p.Out.Body != nil && !s.Quiet {
			up = &countedBody{ReadCloser: p.Out.Body}
			p.Out.Body = up
		}
	}, ModifyResponse: func(resp *http.Response) error {
		if !s.Quiet {
			down = &countedBody{ReadCloser: resp.Body}
			resp.Body = down
		}
		return nil
	}, ErrorLog: log.New(io.Discard, "", 0)}
	rp.ServeHTTP(w, r)
	if !s.Quiet && dst.IsValid() {
		var sent, received int64
		if up != nil {
			sent = up.n.Load()
		}
		if down != nil {
			received = down.n.Load()
		}
		metrics.TCP(s.Conn, s.src, dst, sent, received)
	}
}

// ServeHTTPConn lets a service use net/http after transparent TCP dispatch.
func ServeHTTPConn(h *http.Server, conn net.Conn) {
	c := &httpConn{peekConn: &peekConn{Conn: conn, reader: bufio.NewReader(conn)}, done: make(chan struct{})}
	h.Serve(&oneListener{c: c})
}
