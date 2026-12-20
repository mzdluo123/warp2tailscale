//go:build linux && cgo

package kernelexit

import (
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// One iteration transfers one MiB across the group, not per stream. Run
// with -cpu=1 -benchtime=256x and pin the test binary for single-core runs.
func BenchmarkTCPRelay(b *testing.B) {
	for _, streams := range []int{1, 8} {
		for _, backend := range []string{"splice", "uring"} {
			b.Run(fmt.Sprintf("%s/%d", backend, streams), func(b *testing.B) {
				var u *uringRelay
				if backend == "uring" {
					var err error
					u, err = newUringRelay()
					if err != nil {
						b.Fatal(err)
					}
					defer u.close()
				}
				var wg sync.WaitGroup
				start := make(chan struct{})
				buf := make([]byte, 64<<10)
				for range streams {
					client, a := loopbackPair(b, "tcp4", net.IPv4(127, 0, 0, 1))
					bConn, origin := loopbackPair(b, "tcp4", net.IPv4(127, 0, 0, 1))
					wg.Go(func() {
						defer a.Close()
						defer bConn.Close()
						if u == nil {
							relay(b.Context(), a, bConn, time.Minute)
						} else if !u.run(b.Context(), a, bConn, time.Minute) {
							b.Error("unexpected fallback")
						}
					})
					wg.Go(func() {
						defer client.Close()
						<-start
						for range b.N * 16 / streams {
							if _, err := client.Write(buf); err != nil {
								b.Error(err)
								return
							}
						}
						client.CloseWrite()
						io.Copy(io.Discard, client)
					})
					wg.Go(func() {
						defer origin.Close()
						n, err := io.Copy(io.Discard, origin)
						if err != nil || n != int64(b.N)*(1<<20)/int64(streams) {
							b.Errorf("received %d: %v", n, err)
						}
					})
				}
				b.SetBytes(1 << 20)
				b.ReportAllocs()
				b.ResetTimer()
				close(start)
				wg.Wait()
				b.StopTimer()
			})
		}
	}
}
