//go:build ignore

// Isolated HTTP origin for a native Windows receiver. The wire endpoint is
// gVisor TCP on a TUN interface; the Linux kernel only routes these packets.
package main

import (
	"context"
	"fmt"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/link/tun"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
)

type softwareGSO struct{ stack.LinkEndpoint }

func (softwareGSO) SupportedGSO() stack.SupportedGSO { return stack.GVisorGSOSupported }
func (softwareGSO) GSOMaxSize() uint32               { return 65535 }
func main() {
	if len(os.Args) != 2 {
		log.Fatal("port required")
	}
	port, err := strconv.Atoi(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	st := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	fd, err := tun.Open("simtun")
	if err != nil {
		log.Fatal(err)
	}
	ep, err := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: 1280})
	if err != nil {
		log.Fatal(err)
	}
	ip := tcpip.AddrFrom4([4]byte{198, 18, 247, 5})
	if e := st.CreateNIC(1, softwareGSO{ep}); e != nil {
		log.Fatal(e)
	}
	if e := st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: ip.WithPrefix()}, stack.AddressProperties{}); e != nil {
		log.Fatal(e)
	}
	st.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	if err := tcp.SetBufferSizes(st, 16<<20, 4<<20); err != nil {
		log.Fatal(err)
	}
	if err := tcp.ConfigureBrutal(st, 5000000, 20); err != nil {
		log.Fatal(err)
	}
	cc := tcpip.CongestionControlOption("brutal")
	if e := st.SetTransportProtocolOption(tcp.ProtocolNumber, &cc); e != nil {
		log.Fatal(e)
	}
	rack := tcpip.TCPRecovery(tcpip.TCPRACKLossDetection)
	if e := st.SetTransportProtocolOption(tcp.ProtocolNumber, &rack); e != nil {
		log.Fatal(e)
	}
	listener, err := gonet.ListenTCP(st, tcpip.FullAddress{NIC: 1, Addr: ip, Port: uint16(port)}, ipv4.ProtocolNumber)
	if err != nil {
		log.Fatal(err)
	}
	block := make([]byte, 32<<10)
	for i := range block {
		block[i] = byte(i % 251)
	}
	log.Print("ready")
	type key struct{}
	svc := http.Server{ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, key{}, c) }, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/body" {
			http.NotFound(w, r)
			return
		}
		c := r.Context().Value(key{}).(*gonet.TCPConn)
		mode := r.URL.Query().Get("mode")
		if mode != "base" && mode != "pair" {
			http.Error(w, "invalid test", 400)
			return
		}
		if err := c.SetBrutalWithDataCopies("isolated", 5000000, 20, mode == "pair"); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer func() {
			if m, ok := c.BrutalMetrics(); ok {
				log.Printf("mode=%s copies=%d group_bytes=%d", mode, m.DataCopies, m.SentBytes)
			}
		}()
		w.Header().Set("Content-Length", fmt.Sprint(1<<30))
		for i := 0; i < 1<<30/len(block); i++ {
			if _, err := w.Write(block); err != nil {
				return
			}
		}
	})}
	log.Fatal(svc.Serve(listener))
}
