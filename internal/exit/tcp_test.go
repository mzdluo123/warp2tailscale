package exit

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// A server that waits for request EOF before replying checks both half-closes.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	{
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		left, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		right, err := listener.AcceptTCP()
		if err != nil {
			left.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { left.Close(); right.Close() })
		return left, right
	}
}

func TestRelayHalfClose(t *testing.T) {
	client, a := tcpPair(t)
	b, server := tcpPair(t)
	end := time.Now().Add(3 * time.Second)
	client.SetDeadline(end)
	server.SetDeadline(end)
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	result := make(chan [2]int64, 1)
	go func() { up, down := Relay(ctx, a, b, 0); result <- [2]int64{up, down} }()
	if _, err := io.WriteString(client, "request"); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	read := func(conn net.Conn, want string) {
		got, err := io.ReadAll(conn)
		if err != nil || string(got) != want {
			t.Fatalf("read %q, err=%v; want %q", got, err, want)
		}
	}
	read(server, "request")
	if _, err := io.WriteString(server, "response"); err != nil {
		t.Fatal(err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	read(client, "response")
	select {
	case n := <-result:
		if n != [2]int64{7, 8} {
			t.Fatal(n)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

// Traffic spaced below the idle timeout keeps a flow open for several timeouts,
// and a handshake deadline set before Relay must not cut it.
func TestRelayIdleTimeoutTracksActivity(t *testing.T) {
	client, a := tcpPair(t)
	b, server := tcpPair(t)
	a.SetDeadline(time.Now().Add(50 * time.Millisecond)) // e.g. a proxy handshake deadline
	const idle = 200 * time.Millisecond
	result := make(chan struct{})
	go func() { Relay(context.Background(), a, b, idle); close(result) }()
	buf := make([]byte, 1)
	start := time.Now()
	var last time.Time
	for time.Since(start) < 5*idle {
		if _, err := client.Write([]byte{'x'}); err != nil {
			t.Fatal(err)
		}
		server.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(server, buf); err != nil {
			t.Fatalf("flow closed after %s with traffic: %v", time.Since(start), err)
		}
		last = time.Now()
		time.Sleep(idle / 4)
	}
	select {
	case <-result:
		t.Fatal("relay ended while traffic was flowing")
	default:
	}
	// Silence in both directions since the last byte now closes the flow.
	select {
	case <-result:
		if waited := time.Since(last); waited < idle {
			t.Fatalf("closed after %s, before the %s idle timeout", waited, idle)
		}
	case <-time.After(10 * idle):
		t.Fatal("idle flow stayed open")
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := server.Read(buf); err == nil {
		t.Fatal("upstream still open after idle close")
	}
}
