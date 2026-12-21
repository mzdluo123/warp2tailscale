package exit

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DefaultDNSUpstreams are tried in order. Each is reached over TCP through the
// selected egress.
var DefaultDNSUpstreams = []netip.AddrPort{
	netip.MustParseAddrPort("1.1.1.1:53"),
	netip.MustParseAddrPort("1.0.0.1:53"),
	netip.MustParseAddrPort("[2606:4700:4700::1111]:53"),
}

const (
	// DefaultDNSCacheEntries bounds the answer cache when the size is zero.
	DefaultDNSCacheEntries = 4096
	// dnsMaxTTL caps how long any answer stays cached.
	dnsMaxTTL = time.Hour
	// dnsIdle closes an upstream connection after this long without queries.
	// Public resolvers drop idle TCP connections on a similar scale.
	dnsIdle = 10 * time.Second
	// dnsMaxPending bounds the queries pipelined on one upstream connection.
	dnsMaxPending = 512
	// dnsExchangeTimeout applies when the caller's context has no deadline.
	dnsExchangeTimeout = 5 * time.Second
)

// Resolver forwards complete DNS wire queries over persistent, pipelined TCP
// connections (RFC 7766) and caches successful and negative answers by TTL.
// Each query that misses the cache costs one round trip instead of a TCP
// handshake plus a round trip.
type Resolver struct {
	dial      func(context.Context, netip.AddrPort) (net.Conn, error)
	upstreams []netip.AddrPort
	cache     *dnsCache // nil disables caching
	now       func() time.Time

	mu      sync.Mutex
	conns   map[netip.AddrPort]*dnsConn
	dialing map[netip.AddrPort]chan struct{}
}

// NewResolver uses DefaultDNSUpstreams when upstreams is empty. cacheEntries
// of zero selects DefaultDNSCacheEntries; a negative value disables the cache.
func NewResolver(dial func(context.Context, netip.AddrPort) (net.Conn, error), upstreams []netip.AddrPort, cacheEntries int) *Resolver {
	if len(upstreams) == 0 {
		upstreams = DefaultDNSUpstreams
	}
	r := &Resolver{dial: dial, upstreams: upstreams, now: time.Now, conns: make(map[netip.AddrPort]*dnsConn), dialing: make(map[netip.AddrPort]chan struct{})}
	if cacheEntries == 0 {
		cacheEntries = DefaultDNSCacheEntries
	}
	if cacheEntries > 0 {
		r.cache = &dnsCache{max: cacheEntries, order: list.New(), entries: make(map[string]*list.Element)}
	}
	return r
}

// Exchange answers one standard query. The reply carries the query's ID.
func (r *Resolver) Exchange(ctx context.Context, q []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Only validated queries populate the cache. Match the entire wire query
	// except the transaction ID, including name case, flags and EDNS options.
	// Bound retained keys even for large, padded TCP queries.
	cacheable := r.cache != nil && len(q) >= 12 && len(q) <= 4096
	if cacheable {
		if answer := r.cache.get(q[2:], r.now()); answer != nil {
			copy(answer[:2], q[:2])
			return answer, nil
		}
	}
	h, question, err := parseQuery(q)
	if err != nil {
		return nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dnsExchangeTimeout)
		defer cancel()
	}
	deadline, _ := ctx.Deadline()
	var last error
	for i, upstream := range r.upstreams {
		// Share the remaining time among untried servers. Dial, exchange
		// and any reconnect to this server all draw from the same share.
		attemptCtx := ctx
		var cancel context.CancelFunc
		if remaining := len(r.upstreams) - i; remaining > 1 {
			now := time.Now()
			attemptCtx, cancel = context.WithDeadline(ctx, now.Add(deadline.Sub(now)/time.Duration(remaining)))
		}
		var answer []byte
		// A pooled connection may have been closed by the server between
		// queries; retry once on a fresh one before moving on.
		for attempt := 0; attempt < 2; attempt++ {
			var c *dnsConn
			if c, err = r.conn(attemptCtx, upstream); err == nil {
				answer, err = c.exchange(attemptCtx, q)
			}
			if !errors.Is(err, errDNSConnBroken) || attemptCtx.Err() != nil {
				break
			}
		}
		if cancel != nil {
			cancel()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil {
			err = checkAnswer(answer, h.ID, question)
		}
		if err == nil {
			if cacheable {
				r.cache.put(string(q[2:]), answer, r.now())
			}
			return answer, nil
		}
		last = err
	}
	return nil, last
}

func (r *Resolver) conn(ctx context.Context, upstream netip.AddrPort) (*dnsConn, error) {
	for {
		r.mu.Lock()
		if c := r.conns[upstream]; c != nil && c.usable() {
			r.mu.Unlock()
			return c, nil
		}
		// Concurrent misses share one dial per upstream.
		if wait := r.dialing[upstream]; wait != nil {
			r.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		r.dialing[upstream] = done
		r.mu.Unlock()
		nc, err := r.dial(ctx, upstream)
		r.mu.Lock()
		delete(r.dialing, upstream)
		close(done)
		if err != nil {
			r.mu.Unlock()
			return nil, err
		}
		c := newDNSConn(nc)
		r.conns[upstream] = c
		r.mu.Unlock()
		return c, nil
	}
}

// Close releases pooled upstream connections.
func (r *Resolver) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, c := range r.conns {
		c.close(net.ErrClosed)
		delete(r.conns, k)
	}
}

// PeerDNS sends a complete wire query over a dedicated TCP connection to
// 1.1.1.1 through the selected egress. Resolver reuses connections and caches.
func PeerDNS(ctx context.Context, q []byte, dial func(context.Context, netip.AddrPort) (net.Conn, error)) ([]byte, error) {
	r := NewResolver(dial, DefaultDNSUpstreams[:1], -1)
	defer r.Close()
	return r.Exchange(ctx, q)
}

func parseQuery(q []byte) (dnsmessage.Header, dnsmessage.Question, error) {
	var zero dnsmessage.Question
	if len(q) < 12 || len(q) > 65535 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		return dnsmessage.Header{}, zero, errors.New("expected one DNS question")
	}
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response || h.OpCode != 0 {
		return h, zero, errors.New("invalid DNS query")
	}
	question, err := p.Question()
	if err != nil {
		return h, zero, err
	}
	return h, question, nil
}

func checkAnswer(answer []byte, id uint16, question dnsmessage.Question) error {
	var p dnsmessage.Parser
	h, err := p.Start(answer)
	if err != nil || !h.Response || h.ID != id {
		return errors.New("invalid upstream DNS response")
	}
	if rq, err := p.Question(); err != nil || rq != question {
		return errors.New("unexpected upstream DNS question")
	}
	return nil
}

var errDNSConnBroken = errors.New("DNS upstream connection closed")

// dnsConn pipelines queries on one TCP connection, matching replies by ID.
type dnsConn struct {
	c       net.Conn
	writing chan struct{} // serialize frames without exceeding a queued query's deadline

	mu      sync.Mutex
	pending map[uint16]chan []byte
	next    uint16
	err     error // set once the connection is unusable
	idle    *time.Timer
}

func newDNSConn(c net.Conn) *dnsConn {
	d := &dnsConn{c: c, writing: make(chan struct{}, 1), pending: make(map[uint16]chan []byte)}
	d.idle = time.AfterFunc(dnsIdle, func() { d.closeIfIdle() })
	go d.read()
	return d
}

func (d *dnsConn) usable() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err == nil && len(d.pending) < dnsMaxPending
}

func (d *dnsConn) closeIfIdle() {
	d.mu.Lock()
	idle := len(d.pending) == 0
	d.mu.Unlock()
	if idle {
		d.close(errDNSConnBroken)
	} else {
		d.idle.Reset(dnsIdle)
	}
}

func (d *dnsConn) close(err error) {
	d.mu.Lock()
	if d.err == nil {
		d.err = err
	}
	pending := d.pending
	d.pending = map[uint16]chan []byte{}
	d.mu.Unlock()
	d.idle.Stop()
	d.c.Close()
	for _, ch := range pending {
		close(ch)
	}
}

func (d *dnsConn) read() {
	var size [2]byte
	for {
		if _, err := io.ReadFull(d.c, size[:]); err != nil {
			d.close(errDNSConnBroken)
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(d.c, msg); err != nil || len(msg) < 12 {
			d.close(errDNSConnBroken)
			return
		}
		id := binary.BigEndian.Uint16(msg)
		d.mu.Lock()
		ch := d.pending[id]
		delete(d.pending, id)
		d.mu.Unlock()
		if ch != nil {
			ch <- msg
		}
	}
}

func (d *dnsConn) exchange(ctx context.Context, q []byte) ([]byte, error) {
	ch := make(chan []byte, 1)
	d.mu.Lock()
	if d.err != nil {
		d.mu.Unlock()
		return nil, errDNSConnBroken
	}
	id := d.next
	for d.pending[id] != nil {
		id++
	}
	d.next = id + 1
	d.pending[id] = ch
	d.mu.Unlock()
	d.idle.Reset(dnsIdle)
	forget := func() {
		d.mu.Lock()
		delete(d.pending, id)
		d.mu.Unlock()
	}

	select {
	case d.writing <- struct{}{}:
	case <-ctx.Done():
		forget()
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-d.writing
		forget()
		return nil, err
	}
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame, uint16(len(q)))
	copy(frame[2:], q)
	binary.BigEndian.PutUint16(frame[2:], id)
	deadline, _ := ctx.Deadline()
	d.c.SetWriteDeadline(deadline)
	_, err := d.c.Write(frame)
	<-d.writing
	if err != nil {
		forget()
		d.close(errDNSConnBroken)
		return nil, fmt.Errorf("%w: %v", errDNSConnBroken, err)
	}
	select {
	case answer, ok := <-ch:
		if !ok {
			return nil, errDNSConnBroken
		}
		binary.BigEndian.PutUint16(answer, binary.BigEndian.Uint16(q))
		return answer, nil
	case <-ctx.Done():
		forget()
		return nil, ctx.Err()
	}
}

// dnsCache is an LRU of complete replies. Lookups age every TTL in the copy
// they return, so clients never see a record outlive its upstream TTL.
type dnsCache struct {
	mu      sync.Mutex
	max     int
	order   *list.List // front is most recently used
	entries map[string]*list.Element
}

type dnsCacheEntry struct {
	key            string
	msg            []byte
	stored, expiry time.Time
}

func (c *dnsCache) get(key []byte, now time.Time) []byte {
	c.mu.Lock()
	el := c.entries[string(key)]
	if el == nil {
		c.mu.Unlock()
		return nil
	}
	e := el.Value.(*dnsCacheEntry)
	if !now.Before(e.expiry) {
		c.order.Remove(el)
		delete(c.entries, e.key)
		c.mu.Unlock()
		return nil
	}
	c.order.MoveToFront(el)
	c.mu.Unlock() // Entries are immutable, even after eviction or replacement.
	msg := append([]byte(nil), e.msg...)
	age := uint32(max(0, now.Sub(e.stored)/time.Second))
	if age == 0 {
		return msg
	}
	if walkRecords(msg, func(_ int, typ uint16, ttl []byte, _ []byte) {
		if typ != uint16(dnsmessage.TypeOPT) {
			binary.BigEndian.PutUint32(ttl, binary.BigEndian.Uint32(ttl)-min(age, binary.BigEndian.Uint32(ttl)))
		}
	}) != nil {
		return nil
	}
	return msg
}

func (c *dnsCache) put(key string, msg []byte, now time.Time) {
	ttl, ok := cacheTTL(msg)
	if !ok || ttl <= 0 {
		return
	}
	e := &dnsCacheEntry{key: key, msg: append([]byte(nil), msg...), stored: now, expiry: now.Add(min(ttl, dnsMaxTTL))}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el := c.entries[key]; el != nil {
		el.Value = e
		c.order.MoveToFront(el)
		return
	}
	c.entries[key] = c.order.PushFront(e)
	for c.order.Len() > c.max {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.entries, oldest.Value.(*dnsCacheEntry).key)
	}
}

// cacheTTL follows RFC 2181 (lowest TTL in the reply) for positive answers and
// RFC 2308 (min of the SOA TTL and SOA MINIMUM) for NXDOMAIN and NODATA.
// Truncated replies and other response codes are not cached.
func cacheTTL(msg []byte) (time.Duration, bool) {
	if len(msg) < 12 || msg[2]&0x02 != 0 { // TC
		return 0, false
	}
	rcode := msg[3] & 0x0f
	answers := binary.BigEndian.Uint16(msg[6:8])
	if rcode != 0 && rcode != 3 {
		return 0, false
	}
	var lowest, negative uint32 = ^uint32(0), ^uint32(0)
	err := walkRecords(msg, func(section int, typ uint16, ttl []byte, rdata []byte) {
		if typ == uint16(dnsmessage.TypeOPT) {
			return
		}
		t := binary.BigEndian.Uint32(ttl)
		lowest = min(lowest, t)
		if section == 1 && typ == uint16(dnsmessage.TypeSOA) && len(rdata) >= 20 {
			negative = min(negative, t, binary.BigEndian.Uint32(rdata[len(rdata)-4:]))
		}
	})
	if err != nil {
		return 0, false
	}
	if rcode == 3 || answers == 0 {
		if negative == ^uint32(0) {
			return 0, false
		}
		return time.Duration(negative) * time.Second, true
	}
	return time.Duration(lowest) * time.Second, true
}

// walkRecords visits every resource record after the question section.
// section is 0 for answers, 1 for authority and 2 for additional records;
// ttl aliases the record's TTL field in msg.
func walkRecords(msg []byte, visit func(section int, typ uint16, ttl, rdata []byte)) error {
	if len(msg) < 12 {
		return errors.New("short DNS message")
	}
	off := 12
	var err error
	for range binary.BigEndian.Uint16(msg[4:6]) {
		if off, err = skipName(msg, off); err != nil {
			return err
		}
		if off += 4; off > len(msg) {
			return errors.New("short DNS question")
		}
	}
	for section := range 3 {
		for range binary.BigEndian.Uint16(msg[6+2*section:]) {
			if off, err = skipName(msg, off); err != nil {
				return err
			}
			if off+10 > len(msg) {
				return errors.New("short DNS record")
			}
			typ := binary.BigEndian.Uint16(msg[off:])
			ttl := msg[off+4 : off+8]
			end := off + 10 + int(binary.BigEndian.Uint16(msg[off+8:]))
			if end > len(msg) {
				return errors.New("short DNS record data")
			}
			visit(section, typ, ttl, msg[off+10:end])
			off = end
		}
	}
	return nil
}

func skipName(msg []byte, off int) (int, error) {
	for off < len(msg) {
		switch l := msg[off]; {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0:
			if off+2 > len(msg) {
				return 0, errors.New("short DNS name pointer")
			}
			return off + 2, nil
		case l&0xc0 != 0:
			return 0, errors.New("unsupported DNS label type")
		default:
			off += 1 + int(l)
		}
	}
	return 0, errors.New("short DNS name")
}
