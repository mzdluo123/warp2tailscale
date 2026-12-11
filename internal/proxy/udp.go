package proxy

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"warp2tailscale/internal/exit"
)

func (f *session) associate(parent context.Context, hint target) {
	var zero netip.AddrPort
	local, err := addrPort(f.LocalAddr())
	if err != nil || !f.Ready() {
		f.reply(1, zero)
		return
	}
	pc, err := f.ListenPacket("udp", netip.AddrPortFrom(local.Addr(), 0).String())
	if err != nil {
		f.reply(1, zero)
		return
	}
	defer pc.Close()
	bind, err := addrPort(pc.LocalAddr())
	if err != nil || f.reply(0, bind) != nil {
		return
	}
	f.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() { pc.Close(); f.Close() })
	defer stop()
	idle := f.IdleTimeout
	if idle == 0 {
		idle = 5 * time.Minute
	}
	timer := time.AfterFunc(idle, cancel)
	defer timer.Stop()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); io.Copy(io.Discard, f); cancel() }()
	var mu sync.Mutex
	flows := make(map[target]net.Conn)
	defer func() {
		cancel()
		f.Close()
		mu.Lock()
		for _, c := range flows {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	clientPort := hint.port
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		src, err := addrPort(from)
		if err != nil || src.Addr().Unmap() != f.src.Addr().Unmap() || clientPort != 0 && src.Port() != clientPort || n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue
		}
		r := bytes.NewReader(buf[3:n])
		t, err := readTarget(r)
		if err != nil || t.port == 0 || f.DNSOnly && t.port != 53 || !f.Ready() {
			continue
		}
		data := buf[n-r.Len() : n]
		if f.BlockQUIC && t.port == 443 && exit.IsQUICClientLongHeader(data) {
			continue
		}
		mu.Lock()
		c := flows[t]
		full := len(flows) >= 256
		mu.Unlock()
		if c == nil {
			if full {
				continue
			}
			var dst netip.AddrPort
			c, dst, err = f.dialDatagram(ctx, t, f.DialUDP)
			if err != nil {
				continue
			}
			mu.Lock()
			flows[t] = c
			mu.Unlock()
			if !f.Quiet {
				log.Printf("proxy=SOCKS5 UDP src=%s dst=%s", src, dst)
			}
			wg.Add(1)
			go func(t target, c net.Conn, to net.Addr) {
				defer wg.Done()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				relayUDPReplies(pc, c, dst, to, idle, timer)
				mu.Lock()
				delete(flows, t)
				mu.Unlock()
				c.Close()
			}(t, c, from)
		}
		clientPort = src.Port()
		c.SetDeadline(time.Now().Add(idle))
		if _, err = c.Write(data); err != nil {
			c.Close()
			continue
		}
		timer.Reset(idle)
	}
}

func relayUDPReplies(pc net.PacketConn, c net.Conn, dst netip.AddrPort, to net.Addr, idle time.Duration, timer *time.Timer) {
	header := appendAddress([]byte{0, 0, 0}, dst)
	packet := make([]byte, len(header)+65535)
	copy(packet, header)
	for {
		n, err := c.Read(packet[len(header):])
		if err != nil {
			return
		}
		if _, err = pc.WriteTo(packet[:len(header)+n], to); err != nil {
			return
		}
		timer.Reset(idle)
		c.SetDeadline(time.Now().Add(idle))
	}
}
