package exit

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultTCPIdleTimeout closes a relayed TCP flow after this long without
// progress in either direction. It replaces the former one-hour lifetime cap.
const DefaultTCPIdleTimeout = time.Hour

var relayBuffers = sync.Pool{New: func() any { return new([32 << 10]byte) }}

// Relay preserves TCP half-close. A flow lives as long as bytes move in either
// direction; idle (<= 0 selects DefaultTCPIdleTimeout) bounds a stalled peer,
// including one that stops reading while data is pending.
//
// Relay owns both deadlines: it clears any handshake deadline the caller set.
func Relay(ctx context.Context, a, b net.Conn, idle time.Duration) (int64, int64) {
	if idle <= 0 {
		idle = DefaultTCPIdleTimeout
	}
	a.SetDeadline(time.Time{})
	b.SetDeadline(time.Time{})
	closeBoth := func() {
		a.Close()
		b.Close()
	}
	// Progress is counted per completed read and write. The watchdog samples
	// the counter instead of resetting socket deadlines on every chunk.
	var progress atomic.Uint64
	copyHalf := func(dst, src net.Conn, ch chan<- int64) {
		buf := relayBuffers.Get().(*[32 << 10]byte)
		n, err := copyCounting(dst, src, buf[:], &progress)
		relayBuffers.Put(buf)
		if err == nil {
			if w, ok := dst.(interface{ CloseWrite() error }); ok {
				err = w.CloseWrite()
			}
		}
		if err != nil {
			closeBoth()
		}
		ch <- n
	}
	up, down := make(chan int64, 1), make(chan int64, 1)
	go copyHalf(b, a, up)
	go copyHalf(a, b, down)
	// A clean EOF on the upstream alone does not distinguish FIN from tunnel loss.
	done := make(chan struct{})
	defer close(done)
	var lost <-chan struct{}
	if f, ok := b.(interface{ Done() <-chan struct{} }); ok {
		lost = f.Done()
	}
	go func() {
		step := max(idle/4, time.Millisecond)
		ticker := time.NewTicker(step)
		defer ticker.Stop()
		last, quiet := progress.Load(), time.Duration(0)
		for {
			select {
			case <-ctx.Done():
			case <-lost:
			case <-done:
				return
			case <-ticker.C:
				if now := progress.Load(); now != last {
					last, quiet = now, 0
					continue
				}
				if quiet += step; quiet < idle {
					continue
				}
			}
			closeBoth()
			return
		}
	}()
	return <-up, <-down
}

// copyCounting is io.CopyBuffer without the ReaderFrom / WriterTo shortcuts,
// so that every chunk is visible to the idle watchdog. Neither gVisor
// endpoint implements those interfaces, so no fast path is lost there.
func copyCounting(dst, src net.Conn, buf []byte, progress *atomic.Uint64) (int64, error) {
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			progress.Add(1)
			m, werr := dst.Write(buf[:n])
			total += int64(m)
			if werr != nil {
				return total, werr
			}
			if m != n {
				return total, io.ErrShortWrite
			}
			progress.Add(1)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}
