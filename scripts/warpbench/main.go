//go:build linux && exitbench

// A local HTTP origin reachable through a simulated WARP CONNECT-IP gateway.
package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync/atomic"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/songgao/water"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: warpbench cert.pem key.pem")
	}
	config := water.Config{DeviceType: water.TUN}
	config.Name = "origin0"
	tun, err := water.New(config)
	if err != nil {
		log.Fatal(err)
	}
	defer tun.Close()
	go func() {
		var block [32768]byte
		log.Fatal(http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/probe" {
				fmt.Fprint(w, "warpbench-origin")
				return
			}
			const size = 256 << 20
			w.Header().Set("Content-Length", fmt.Sprint(size))
			for n := 0; n < size; n += len(block) {
				if _, err := w.Write(block[:]); err != nil {
					return
				}
			}
		})))
	}()
	// One TUN reader survives exit restarts. A reader tied to the previous
	// CONNECT stream could otherwise consume the new session's first reply.
	var active atomic.Pointer[connectip.Conn]
	go func() {
		buf := make([]byte, 1500)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				log.Fatal(err)
			}
			if conn := active.Load(); conn != nil {
				icmp, err := conn.WritePacket(buf[:n])
				if err != nil {
					active.CompareAndSwap(conn, nil)
					continue
				}
				if len(icmp) > 0 {
					log.Fatalf("forward to exit generated %d ICMP bytes", len(icmp))
				}
			}
		}
	}()
	server := http3.Server{Addr: "10.8.0.2:443", EnableDatagrams: true, TLSConfig: &tls.Config{ClientAuth: tls.RequireAnyClientCert}}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Proto != "cf-connect-ip" {
			http.Error(w, "expected cf-connect-ip", 400)
			return
		}
		conn, err := new(connectip.Proxy).Proxy(w, nil)
		if err != nil {
			log.Fatal(err)
		}
		active.Store(conn)
		defer active.CompareAndSwap(conn, nil)
		defer conn.Close()
		for {
			data, err := conn.ReadPacketSlice(true)
			if err != nil {
				return
			}
			if _, err := tun.Write(data); err != nil {
				log.Fatal(err)
			}
		}
	})
	log.Fatal(server.ListenAndServeTLS(os.Args[1], os.Args[2]))
}
