package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"warp2tailscale/internal/metrics"
)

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

func (f *session) http(ctx context.Context) {
	// net/http now owns the handshake deadline. Large response bodies may outlive it.
	f.SetDeadline(time.Time{})
	h := &http.Server{
		ReadHeaderTimeout: handshakeTimeout,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler:           http.HandlerFunc(f.request),
	}
	h.SetKeepAlivesEnabled(false)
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

func (f *session) proxyAuthorization(ctx context.Context, header string) error {
	if header == "" {
		return f.selectCongestionControl(ctx, "", "")
	}
	scheme, token, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, "Basic") {
		return errors.New("expected Basic proxy credentials")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token))
	user, password, ok := strings.Cut(string(raw), ":")
	if err != nil || !ok || user == "" {
		return errors.New("invalid proxy credentials")
	}
	return f.selectCongestionControl(ctx, user, password)
}

func (f *session) request(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := f.proxyAuthorization(ctx, r.Header.Get("Proxy-Authorization")); err != nil {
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
	c, dst, err := f.dial(ctx, target{host, uint16(port)}, f.DialTCP)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer c.Close()
	if connect {
		client, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		// net/http may already have read the beginning of the tunnel.
		f.tunnel(ctx, &peekConn{client, rw.Reader}, c, dst)
		return
	}
	f.logOpen(c, dst)
	// The transport owns this single, already policy-checked upstream socket.
	tr := &http.Transport{
		DialContext:           func(context.Context, string, string) (net.Conn, error) { return c, nil },
		DisableKeepAlives:     true,
		DisableCompression:    true,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer tr.CloseIdleConnections()
	var down *countedBody
	var up *countedBody
	rp := httputil.ReverseProxy{Transport: tr, FlushInterval: -1, Rewrite: func(p *httputil.ProxyRequest) {
		// ReverseProxy strips standard hop-by-hop and Connection-nominated fields.
		// Disable its optional upgrade and trailer forwarding on this HTTP-only path.
		p.Out.Header.Del("Te")
		p.Out.Header.Del("Trailers")
		p.Out.Header.Del("Upgrade")
		p.Out.Header.Del("Connection")
		p.Out.Trailer = nil
		p.Out.URL.RawQuery = r.URL.RawQuery
		if p.Out.Body != nil && !f.Quiet {
			up = &countedBody{ReadCloser: p.Out.Body}
			p.Out.Body = up
		}
	}, ModifyResponse: func(resp *http.Response) error {
		if !f.Quiet {
			down = &countedBody{ReadCloser: resp.Body}
			resp.Body = down
		}
		return nil
	}, ErrorLog: log.New(io.Discard, "", 0)}
	rp.ServeHTTP(w, r)
	if !f.Quiet {
		var sent, received int64
		if up != nil {
			sent = up.n.Load()
		}
		if down != nil {
			received = down.n.Load()
		}
		metrics.TCP(f.Conn, f.src, dst, sent, received)
	}
}
