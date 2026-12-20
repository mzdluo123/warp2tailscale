//go:build linux && cgo

package kernelexit

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/util/dnsname"
	"warp2tailscale/internal/proxy"
)

// Apply netmap name restrictions before consulting the shared DNS cache.
func (n *node) exchange(ctx context.Context, q []byte) ([]byte, error) {
	s := n.state.Load()
	if s == nil {
		return nil, errors.New("no network map")
	}
	if len(s.filtered) > 0 {
		var p dnsmessage.Parser
		if _, err := p.Start(q); err != nil {
			return nil, err
		}
		question, err := p.Question()
		if err != nil {
			return nil, err
		}
		name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
		for _, entry := range s.filtered {
			bad := strings.TrimSuffix(strings.ToLower(entry), ".")
			if name == bad || strings.HasPrefix(bad, ".") && dnsname.HasSuffix(name, bad) {
				return nil, errors.New("blocked DNS name")
			}
		}
	}
	return n.resolver.Exchange(ctx, q)
}

func (n *node) peerDNS(ctx context.Context, c net.Conn) {
	h := &http.Server{ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16384,
		BaseContext: func(net.Listener) context.Context { return ctx },
		Handler:     http.HandlerFunc(n.doh)}
	proxy.ServeHTTPConn(h, c)
}

func (n *node) doh(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/dns-query" {
		http.NotFound(w, r)
		return
	}
	var q []byte
	var err error
	switch r.Method {
	case http.MethodPost:
		if r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		q, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 65535))
	case http.MethodGet:
		q, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err != nil || len(q) < 12 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	answer, err := n.exchange(r.Context(), q)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(answer)
}
