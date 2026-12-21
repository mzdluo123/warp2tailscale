package exit

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func query(t testing.TB, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
	}
	q, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// fakeUpstream answers every query on a persistent connection. "missing."
// names return NXDOMAIN with an SOA; others return one A record (TTL 60).
// Replies are written in reverse order of a pair to exercise ID matching.
type fakeUpstream struct {
	t       testing.TB
	dials   atomic.Int32
	queries atomic.Int32
	oneShot bool // close after each reply, like a resolver dropping idle TCP
}

func (u *fakeUpstream) dial(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
	u.dials.Add(1)
	c, s := net.Pipe()
	go u.serve(s)
	return c, nil
}

func (u *fakeUpstream) serve(s net.Conn) {
	defer s.Close()
	var mu sync.Mutex
	for {
		var size [2]byte
		if _, err := io.ReadFull(s, size[:]); err != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(s, b); err != nil {
			return
		}
		u.queries.Add(1)
		var m dnsmessage.Message
		if err := m.Unpack(b); err != nil {
			u.t.Error(err)
			return
		}
		m.Response = true
		q := m.Questions[0]
		if q.Name.String() == "missing.test." {
			m.RCode = dnsmessage.RCodeNameError
			m.Authorities = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("test."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.test."), MBox: dnsmessage.MustNewName("h.test."), MinTTL: 30},
			}}
		} else {
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}},
			}}
		}
		out, err := m.Pack()
		if err != nil {
			u.t.Error(err)
			return
		}
		mu.Lock()
		s.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
		mu.Unlock()
		if u.oneShot {
			return
		}
	}
}

func answerTTL(t *testing.T, answer []byte) (uint16, uint32) {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(answer); err != nil {
		t.Fatal(err)
	}
	if len(m.Answers) > 0 {
		return m.ID, m.Answers[0].Header.TTL
	}
	return m.ID, m.Authorities[0].Header.TTL
}

func TestResolverReusesConnectionAndCaches(t *testing.T) {
	u := &fakeUpstream{t: t}
	r := NewResolver(u.dial, nil, 0)
	defer r.Close()
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	ctx := t.Context()

	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := []string{"a.test.", "b.test.", "c.test.", "d.test."}[i%4]
			id := uint16(100 + i)
			answer, err := r.Exchange(ctx, query(t, id, name, dnsmessage.TypeA))
			if err != nil {
				t.Error(err)
				return
			}
			if got, _ := answerTTL(t, answer); got != id {
				t.Errorf("reply ID %d, want %d", got, id)
			}
		}()
	}
	wg.Wait()
	if d := u.dials.Load(); d != 1 {
		t.Fatalf("%d upstream connections, want 1", d)
	}
	before := u.queries.Load()
	now = now.Add(25 * time.Second)
	answer, err := r.Exchange(ctx, query(t, 7, "a.test.", dnsmessage.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if id, ttl := answerTTL(t, answer); id != 7 || ttl != 35 {
		t.Fatalf("cached reply id=%d ttl=%d, want 7 and 35", id, ttl)
	}
	if u.queries.Load() != before {
		t.Fatal("cache hit reached the upstream")
	}
	// Letter case and query type are part of the key.
	r.Exchange(ctx, query(t, 8, "A.test.", dnsmessage.TypeA))
	r.Exchange(ctx, query(t, 9, "a.test.", dnsmessage.TypeAAAA))
	if got := u.queries.Load() - before; got != 2 {
		t.Fatalf("%d upstream queries for distinct keys, want 2", got)
	}
	now = now.Add(35 * time.Second)
	r.Exchange(ctx, query(t, 10, "a.test.", dnsmessage.TypeA))
	if got := u.queries.Load() - before; got != 3 {
		t.Fatal("expired entry served from cache")
	}
}

func TestResolverNegativeCache(t *testing.T) {
	u := &fakeUpstream{t: t}
	r := NewResolver(u.dial, nil, 0)
	defer r.Close()
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	for range 2 {
		if _, err := r.Exchange(t.Context(), query(t, 1, "missing.test.", dnsmessage.TypeA)); err != nil {
			t.Fatal(err)
		}
	}
	if u.queries.Load() != 1 {
		t.Fatal("NXDOMAIN not cached")
	}
	now = now.Add(31 * time.Second) // SOA MINIMUM is 30, below the SOA TTL
	r.Exchange(t.Context(), query(t, 1, "missing.test.", dnsmessage.TypeA))
	if u.queries.Load() != 2 {
		t.Fatal("negative entry outlived the SOA minimum")
	}
}

// Servers that close after each reply cost a reconnect, not a failed query.
func TestResolverReconnectsAndFailsOver(t *testing.T) {
	u := &fakeUpstream{t: t, oneShot: true}
	r := NewResolver(u.dial, nil, -1)
	defer r.Close()
	for i := range 5 {
		if _, err := r.Exchange(t.Context(), query(t, uint16(i), "a.test.", dnsmessage.TypeA)); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	if u.queries.Load() != 5 {
		t.Fatal("cache disabled but upstream skipped")
	}

	var tried []netip.AddrPort
	down := errors.New("unreachable")
	r = NewResolver(func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		tried = append(tried, dst)
		if dst != DefaultDNSUpstreams[1] {
			return nil, down
		}
		return u.dial(ctx, dst)
	}, nil, 0)
	defer r.Close()
	if _, err := r.Exchange(t.Context(), query(t, 1, "b.test.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	if len(tried) != 2 || tried[0] != DefaultDNSUpstreams[0] {
		t.Fatalf("upstream order %v", tried)
	}
	r = NewResolver(func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, down }, nil, 0)
	if _, err := r.Exchange(t.Context(), query(t, 1, "b.test.", dnsmessage.TypeA)); !errors.Is(err, down) {
		t.Fatalf("all upstreams down: %v", err)
	}
}

func TestResolverSilentUpstream(t *testing.T) {
	for _, stall := range []string{"dial", "reply"} {
		t.Run(stall, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backup := &fakeUpstream{t: t}
				var primaryCalls int
				r := NewResolver(func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
					if dst == DefaultDNSUpstreams[1] {
						return backup.dial(ctx, dst)
					}
					primaryCalls++
					if stall == "dial" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					c, s := net.Pipe()
					go func() {
						defer s.Close()
						io.Copy(io.Discard, s) // Accept the entire query but never reply.
					}()
					return c, nil
				}, DefaultDNSUpstreams[:2], 0)
				defer r.Close()

				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				for _, id := range []uint16{1, 2} {
					answer, err := r.Exchange(ctx, query(t, id, "a.test.", dnsmessage.TypeA))
					if err != nil {
						t.Fatal(err)
					}
					if got, _ := answerTTL(t, answer); got != id {
						t.Fatalf("reply ID %d, want %d", got, id)
					}
				}
				if primaryCalls != 1 || backup.queries.Load() != 1 {
					t.Fatalf("primary calls %d, backup queries %d; want one each before cache hit", primaryCalls, backup.queries.Load())
				}
			})
		})
	}
}

func TestResolverQueuedWriteFailover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backup := &fakeUpstream{t: t}
		c, s := net.Pipe()
		defer s.Close()
		r := NewResolver(func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			if dst == DefaultDNSUpstreams[0] {
				return c, nil
			}
			return backup.dial(ctx, dst)
		}, DefaultDNSUpstreams[:2], -1)
		defer r.Close()

		// A long-lived query is stuck writing a frame to the primary.
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		first := query(t, 1, "slow.test.", dnsmessage.TypeA)
		go r.Exchange(ctx, first)
		synctest.Wait()
		short, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		answer, err := r.Exchange(short, query(t, 2, "fast.test.", dnsmessage.TypeA))
		if err != nil {
			t.Fatal(err)
		}
		if id, _ := answerTTL(t, answer); id != 2 || backup.queries.Load() != 1 {
			t.Fatalf("unexpected reply ID %d or backup query count %d", id, backup.queries.Load())
		}
	})
}

func TestResolverCallerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls int
		r := NewResolver(func(dialCtx context.Context, dst netip.AddrPort) (net.Conn, error) {
			calls++
			cancel()
			<-dialCtx.Done()
			return nil, dialCtx.Err()
		}, nil, -1)
		defer r.Close()
		_, err := r.Exchange(ctx, query(t, 1, "a.test.", dnsmessage.TypeA))
		if !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatalf("canceled exchange: %v after %d calls", err, calls)
		}
	})
}

func TestResolverTotalTimeout(t *testing.T) {
	for _, timeout := range []time.Duration{time.Second, dnsExchangeTimeout} {
		t.Run(timeout.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				if timeout != dnsExchangeTimeout {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, timeout)
					defer cancel()
				}
				var calls int
				r := NewResolver(func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
					calls++
					<-ctx.Done()
					return nil, ctx.Err()
				}, nil, -1)
				defer r.Close()
				start := time.Now()
				_, err := r.Exchange(ctx, query(t, 1, "a.test.", dnsmessage.TypeA))
				if !errors.Is(err, context.DeadlineExceeded) || calls != len(DefaultDNSUpstreams) || time.Since(start) != timeout {
					t.Fatalf("exchange: %v after %d calls in %v, want all upstreams in %v", err, calls, time.Since(start), timeout)
				}
			})
		})
	}
}

func TestCacheTTLIgnoresOPTAndTruncation(t *testing.T) {
	msg := dnsmessage.Message{Header: dnsmessage.Header{Response: true}}
	msg.Questions = []dnsmessage.Question{{Name: dnsmessage.MustNewName("a.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
	msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("a.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 90}, Body: &dnsmessage.AResource{}}}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, true); err != nil {
		t.Fatal(err)
	}
	msg.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	b, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if ttl, ok := cacheTTL(b); !ok || ttl != 90*time.Second {
		t.Fatal(ttl, ok)
	}
	b[2] |= 0x02
	if _, ok := cacheTTL(b); ok {
		t.Fatal("cached a truncated reply")
	}
}

func BenchmarkResolverCacheHit(b *testing.B) {
	u := &fakeUpstream{t: b}
	r := NewResolver(u.dial, nil, 0)
	defer r.Close()
	q := query(b, 1, "www.example.org.", dnsmessage.TypeA)
	ctx := b.Context()
	if _, err := r.Exchange(ctx, q); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := r.Exchange(ctx, q); err != nil {
				b.Error(err)
				return
			}
		}
	})
	if u.queries.Load() != 1 {
		b.Fatal("unexpected cache miss")
	}
}

func TestResolverCacheSeparatesEDNS(t *testing.T) {
	u := &fakeUpstream{t: t}
	r := NewResolver(u.dial, nil, 0)
	defer r.Close()
	var m dnsmessage.Message
	if err := m.Unpack(query(t, 1, "a.test.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		t.Fatal(err)
	}
	for i, size := range []int{0, 1232, 4096, 1232, 0} {
		m.ID = uint16(i)
		m.Additionals = nil
		if size != 0 {
			opt.Class = dnsmessage.Class(size)
			m.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
		}
		q, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		reply, err := r.Exchange(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		var got dnsmessage.Message
		if err := got.Unpack(reply); err != nil {
			t.Fatal(err)
		}
		if got.ID != m.ID || len(got.Additionals) != len(m.Additionals) || (size != 0 && got.Additionals[0].Header.Class != opt.Class) {
			t.Fatalf("wrong cached reply for ID %d, EDNS size %d", m.ID, size)
		}
	}
	if n := u.queries.Load(); n != 3 {
		t.Fatalf("got %d upstream queries, want 3", n)
	}
}
