//go:build linux && exitbench

package tsnet

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"tailscale.com/net/tsaddr"
)

var downloadBenchDir = flag.String("exitbench-download-dir", "", "exchange directory for the stock-client download benchmark")

var downloadSendBytes = flag.Int("exitbench-download-send-bytes", 8<<20, "server TCP send buffer per connection")

func TestExitDownloadServer(t *testing.T) {
	if *downloadBenchDir == "" {
		t.Skip("start with the stock-client benchmark")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	control, ctl := startControlAt(t, "192.0.2.1")
	node, addr, _ := startConfiguredServer(t, ctx, control, "exitbench", func(s *Server) {
		s.ExitTCPCC = "bbr"
		s.ExitTCPSendBuffer = *downloadSendBytes
		s.ExitTCPReceiveBuffer = 4 << 20
		s.ExitBBRQuiet = true
		s.ExitBBRInitialCwnd = 32
		s.ExitBBRPacingBurst = 24
		s.ExitBBRBurstWindow = time.Millisecond
	})
	ln, err := node.Listen("tcp", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	var block [32768]byte
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mib, err := strconv.Atoi(r.URL.Query().Get("mib"))
		if err != nil || mib < 1 || mib > 1024 {
			http.Error(w, "invalid MiB", 400)
			return
		}
		n := mib << 20
		w.Header().Set("Content-Length", strconv.Itoa(n))
		for n > 0 {
			if _, err := w.Write(block[:]); err != nil {
				return
			}
			n -= len(block)
		}
	})}
	defer server.Close()
	go server.Serve(ln)
	dir := *downloadBenchDir
	ready := filepath.Join(dir, "ready")
	if err := os.WriteFile(ready+".tmp", []byte(fmt.Sprintf("%s\n%s\n%d\n", control, addr, ctl.DERPMap.Regions[1].Nodes[0].DERPPort)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(ready+".tmp", ready); err != nil {
		t.Fatal(err)
	}
	for ctx.Err() == nil {
		if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal(ctx.Err())
}

// TestDownloadControl runs only the coordination service for an external exitnode.
func TestDownloadControl(t *testing.T) {
	dir := *downloadBenchDir
	if dir == "" {
		t.Skip("start with the stock-client benchmark")
	}
	url, ctl := startControlAt(t, "192.0.2.1")
	write := func(name, value string) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path+".tmp", []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			t.Fatal(err)
		}
	}
	// The fixture has two supervised nodes for the lifetime of the run.
	ctl.AllOnline = true
	write("control", url)
	approved := false
	for {
		if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
			return
		}
		if !approved {
			for _, node := range ctl.AllNodes() {
				if node.Hostinfo.Valid() && node.Hostinfo.Hostname() == "warpbench" && len(node.Addresses) > 0 {
					ctl.SetSubnetRoutes(node.Key, tsaddr.ExitRoutes())
					write("ready", fmt.Sprintf("%s\n%s\n%d\n", url, node.Addresses[0].Addr(), ctl.DERPMap.Regions[1].Nodes[0].DERPPort))
					approved = true
					break
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}
