package connectip

import (
	"fmt"
	"net/http"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

var contextIDZero = quicvarint.Append([]byte{}, 0)

type Proxy struct{}

func (s *Proxy) Proxy(w http.ResponseWriter, _ *Request) (*Conn, error) {
	w.Header().Set(http3.CapsuleProtocolHeader, capsuleProtocolHeaderValue)
	w.WriteHeader(http.StatusOK)
	// Since quic-go v0.6x, HTTPStream no longer sends the response header.
	if err := http.NewResponseController(w).Flush(); err != nil {
		return nil, fmt.Errorf("connect-ip: failed to send response: %w", err)
	}

	str := w.(http3.HTTPStreamer).HTTPStream()
	return newProxiedConn(str), nil
}
