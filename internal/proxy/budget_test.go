package proxy

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"testing"
)

func TestBrutalLedger(t *testing.T) {
	var l brutalLedger
	must := func(peer string, rate int64) func() {
		t.Helper()
		release, err := l.acquire(peer, rate, 1000, 3)
		if err != nil {
			t.Fatalf("%s at %d: %v", peer, rate, err)
		}
		return release
	}
	reject := func(peer string, rate int64) {
		t.Helper()
		if _, err := l.acquire(peer, rate, 1000, 3); err == nil {
			t.Fatalf("%s at %d admitted", peer, rate)
		}
	}
	a := must("dev", 600)
	b := must("dev", 600) // same pacing group: no extra budget
	reject("dev", 500)    // 600 + 500 > 1000
	reject("dev", 1001)   // a single rate above the device total
	c := must("dev", 400)
	must("other", 1000) // devices are independent
	a()
	a() // idempotent
	reject("dev", 1)
	b()
	d := must("dev", 500)
	must("dev", 50)
	reject("dev", 10) // three distinct rates already open
	c()
	d()
	if len(l.peers["dev"]) != 1 {
		t.Fatalf("leftover groups %v", l.peers["dev"])
	}
}

// Ten slightly different rates must not add up to ten device budgets.
func TestHTTPBrutalDeviceBudget(t *testing.T) {
	f := serveTest(t, &Server{DialTCP: echoDial, MaxMbps: 50, MaxMbpsPerPeer: 60})
	connect := func(rate string) int {
		c := f.connect(t)
		fmt.Fprintf(c, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\nProxy-Authorization: Basic %s\r\n\r\n", base64.StdEncoding.EncodeToString([]byte("speed:"+rate)))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if got := connect("40"); got != 200 {
		t.Fatal(got)
	}
	<-f.changes
	if got := connect("39"); got != http.StatusTooManyRequests {
		t.Fatalf("second rate: %d", got)
	}
	if got := connect("40"); got != 200 {
		t.Fatalf("shared rate: %d", got)
	}
	<-f.changes
	if got := connect("20"); got != 200 {
		t.Fatalf("within total: %d", got)
	}
}

type basicBrutalConn struct{ net.Conn }

func (basicBrutalConn) SetBrutal(string, int64, int) error { return nil }

func TestUnsupportedCopiesReleaseBudget(t *testing.T) {
	for _, mode := range []CopyMode{CopyRepair, CopyRedundant} {
		t.Run(string(mode), func(t *testing.T) {
			s := &Server{MaxMbps: 50, Quiet: true, CopyMode: mode}
			f := &session{Server: s, peekConn: &peekConn{Conn: basicBrutalConn{}}}
			if err := f.selectCongestionControl(t.Context(), "speed", "40"); err == nil {
				t.Fatal("unsupported mode accepted")
			}
			if len(s.brutal.peers) != 0 {
				t.Fatal("failed selection retained device budget")
			}
		})
	}
}
