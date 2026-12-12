package http3

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newStreamPair(t *testing.T) (client, server *quic.Stream) {
	t.Helper()

	clientConn, serverConn := newConnPair(t)
	serverStr, err := serverConn.OpenStream()
	require.NoError(t, err)
	// need to send something to the client to make it accept the stream
	_, err = serverStr.Write([]byte{0})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	clientStr, err := clientConn.AcceptStream(ctx)
	require.NoError(t, err)
	clientStr.SetReadDeadline(time.Now().Add(time.Second))
	_, err = clientStr.Read([]byte{0})
	require.NoError(t, err)
	clientStr.SetWriteDeadline(time.Time{})
	return clientStr, serverStr
}

func checkDatagramReceive(t *testing.T, str *stateTrackingStream) {
	t.Helper()
	str.enqueueDatagram([]byte("test"))
	data, err := str.ReceiveDatagram(context.Background())
	require.NoError(t, err)
	require.Equal(t, []byte("test"), data)
}

// checkDatagramReceiveError checks that the receive side of the stream registered an error.
// Datagrams are dropped once this happens, so ReceiveDatagram returns the error right away.
func checkDatagramReceiveError(t *testing.T, str *stateTrackingStream, expectedErr error) {
	t.Helper()
	str.enqueueDatagram([]byte("test"))
	_, err := str.ReceiveDatagram(context.Background())
	require.ErrorIs(t, err, expectedErr)
}

func checkDatagramSend(t *testing.T, str *stateTrackingStream) {
	t.Helper()
	require.NoError(t, str.SendDatagramWithPrefix(nil, []byte("test")))
}

type mockStreamClearer struct {
	cleared *quic.StreamID
}

func (s *mockStreamClearer) clearStream(id quic.StreamID) {
	s.cleared = &id
}

func TestStateTrackingStreamRead(t *testing.T) {
	t.Run("io.EOF", func(t *testing.T) {
		testStateTrackingStreamRead(t, false)
	})
	t.Run("remote stream reset", func(t *testing.T) {
		testStateTrackingStreamRead(t, true)
	})
}

func testStateTrackingStreamRead(t *testing.T, reset bool) {
	client, server := newStreamPair(t)

	var clearer mockStreamClearer
	str := newStateTrackingStream(client, &clearer, func([]byte, []byte) error { return nil })

	// deadline errors are ignored
	client.SetReadDeadline(time.Now())
	_, err := str.Read(make([]byte, 3))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Nil(t, clearer.cleared)
	client.SetReadDeadline(time.Time{})

	_, err = server.Write([]byte("foobar"))
	require.NoError(t, err)

	if !reset {
		server.Close()

		for range 3 {
			_, err := str.Read([]byte{0})
			require.NoError(t, err)
			require.Nil(t, clearer.cleared)
			checkDatagramReceive(t, str)
		}
	} else {
		server.CancelWrite(42)
	}

	var expectedErr error
	_, err = io.ReadAll(str)
	if !reset {
		require.NoError(t, err)
		expectedErr = io.EOF
	} else {
		expectedErr = &quic.StreamError{Remote: true, StreamID: server.StreamID(), ErrorCode: 42}
		require.ErrorIs(t, err, expectedErr)
	}
	require.Nil(t, clearer.cleared)
	checkDatagramReceiveError(t, str, expectedErr)
	// the send side is still open
	require.NoError(t, str.SendDatagramWithPrefix(nil, []byte("foo")))
}

func TestStateTrackingStreamRemoteCancelation(t *testing.T) {
	client, server := newStreamPair(t)

	var clearer mockStreamClearer
	str := newStateTrackingStream(client, &clearer, func([]byte, []byte) error { return nil })

	_, err := str.Write([]byte("foo"))
	require.NoError(t, err)
	require.Nil(t, clearer.cleared)
	checkDatagramReceive(t, str)
	checkDatagramSend(t, str)

	// deadline errors are ignored
	client.SetWriteDeadline(time.Now())
	_, err = str.Write([]byte("baz"))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Nil(t, clearer.cleared)
	checkDatagramReceive(t, str)
	checkDatagramSend(t, str)
	client.SetWriteDeadline(time.Time{})

	server.CancelRead(123)

	select {
	case <-client.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
	expectedErr := &quic.StreamError{Remote: true, StreamID: server.StreamID(), ErrorCode: 123}
	// SendDatagram fails as soon as the context is canceled, even if Write wasn't called
	require.ErrorIs(t, str.SendDatagramWithPrefix(nil, []byte("test")), expectedErr)
	// closing the stream doesn't replace the peer's error
	str.Close()
	require.ErrorIs(t, str.SendDatagramWithPrefix(nil, []byte("test")), expectedErr)
	_, err = str.Write([]byte("bar"))
	require.ErrorIs(t, err, expectedErr)
	require.Nil(t, clearer.cleared)
	checkDatagramReceive(t, str)
	require.ErrorIs(t, str.SendDatagramWithPrefix(nil, []byte("test")), expectedErr)
}

func TestStateTrackingStreamLocalCancelation(t *testing.T) {
	client, _ := newStreamPair(t)

	var clearer mockStreamClearer
	str := newStateTrackingStream(client, &clearer, func([]byte, []byte) error { return nil })

	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	require.Nil(t, clearer.cleared)
	checkDatagramReceive(t, str)
	checkDatagramSend(t, str)

	str.CancelWrite(1337)
	require.Nil(t, clearer.cleared)
	checkDatagramReceive(t, str)
	require.ErrorIs(t, str.SendDatagramWithPrefix(nil, []byte("test")), &quic.StreamError{StreamID: client.StreamID(), ErrorCode: 1337})
}

func TestStateTrackingStreamClose(t *testing.T) {
	client, _ := newStreamPair(t)

	var clearer mockStreamClearer
	str := newStateTrackingStream(client, &clearer, func([]byte, []byte) error { return nil })

	require.Nil(t, clearer.cleared)
	checkDatagramReceive(t, str)
	checkDatagramSend(t, str)

	require.NoError(t, client.Close())
	require.ErrorIs(t, str.SendDatagramWithPrefix(nil, []byte("test")), quic.ErrStreamClosed)
	checkDatagramReceive(t, str)
	require.Nil(t, clearer.cleared)
}

func TestStateTrackingStreamReceiveThenSend(t *testing.T) {
	client, server := newStreamPair(t)

	var clearer mockStreamClearer
	str := newStateTrackingStream(client, &clearer, func([]byte, []byte) error { return nil })

	_, err := server.Write([]byte("foobar"))
	require.NoError(t, err)
	require.NoError(t, server.Close())

	_, err = io.ReadAll(str)
	require.NoError(t, err)

	require.Nil(t, clearer.cleared)
	checkDatagramReceiveError(t, str, io.EOF)

	client.CancelWrite(123)

	id := client.StreamID()
	_, err = str.Write([]byte("bar"))
	require.ErrorIs(t, err, &quic.StreamError{StreamID: id, ErrorCode: 123})
	require.ErrorIs(t, str.SendDatagramWithPrefix(nil, []byte("test")), &quic.StreamError{StreamID: id, ErrorCode: 123})

	require.Equal(t, &id, clearer.cleared)
}

func TestStateTrackingStreamSendThenReceive(t *testing.T) {
	client, server := newStreamPair(t)

	var clearer mockStreamClearer
	str := newStateTrackingStream(client, &clearer, func([]byte, []byte) error { return nil })

	server.CancelRead(1234)

	var writeErr error
	require.Eventually(t, func() bool {
		_, writeErr = str.Write([]byte("bar"))
		return writeErr != nil
	}, time.Second, scaleDuration(time.Millisecond))
	id := server.StreamID()
	expectedErr := &quic.StreamError{Remote: true, StreamID: id, ErrorCode: 1234}
	require.ErrorIs(t, writeErr, expectedErr)
	require.Nil(t, clearer.cleared)
	require.ErrorIs(t, str.SendDatagramWithPrefix(nil, []byte("test")), expectedErr)

	_, err := server.Write([]byte("foobar"))
	require.NoError(t, err)
	require.NoError(t, server.Close())

	_, err = io.ReadAll(str)
	require.NoError(t, err)
	checkDatagramReceiveError(t, str, io.EOF)

	require.Equal(t, &id, clearer.cleared)
}

func TestStateTrackingStreamRejectDatagrams(t *testing.T) {
	client, server := newStreamPair(t)
	str := newStateTrackingStream(client, &mockStreamClearer{}, func([]byte, []byte) error { return nil })
	str.enqueueDatagram([]byte("foo"))
	str.RejectDatagrams()
	expectStreamReadReset(t, server, quic.StreamErrorCode(ErrCodeDatagramError))
	expectStreamWriteReset(t, server, quic.StreamErrorCode(ErrCodeDatagramError))

	// datagrams received after the peer closed the stream are dropped
	client, server = newStreamPair(t)
	str = newStateTrackingStream(client, &mockStreamClearer{}, func([]byte, []byte) error { return nil })
	require.NoError(t, server.Close())
	_, err := client.Read([]byte{0})
	require.ErrorIs(t, err, io.EOF)
	str.RejectDatagrams()
	str.enqueueDatagram([]byte("foo"))
	require.NoError(t, str.Context().Err())
}

func TestStateTrackingStreamRejectDatagramsRing(t *testing.T) {
	client, server := newStreamPair(t)
	str := newStateTrackingStream(client, &mockStreamClearer{}, func([]byte, []byte) error { return nil })
	str.useRing = true
	str.enqueueDatagram([]byte("foo"))
	require.NotNil(t, str.ring)
	str.RejectDatagrams()
	require.True(t, str.ring.Empty())
	expectStreamReadReset(t, server, quic.StreamErrorCode(ErrCodeDatagramError))
	expectStreamWriteReset(t, server, quic.StreamErrorCode(ErrCodeDatagramError))
}

func TestDatagramReceiving(t *testing.T) {
	client, _ := newStreamPair(t)

	str := newStateTrackingStream(client, nil, func([]byte, []byte) error { return nil })
	type result struct {
		data []byte
		err  error
	}

	// Receive blocks until a datagram is received
	resultChan := make(chan result)
	go func() {
		defer close(resultChan)
		data, err := str.ReceiveDatagram(context.Background())
		resultChan <- result{data: data, err: err}
	}()

	select {
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	case <-resultChan:
		t.Fatal("should not have received a datagram")
	}
	str.enqueueDatagram([]byte("foobar"))

	select {
	case res := <-resultChan:
		require.NoError(t, res.err)
		require.Equal(t, []byte("foobar"), res.data)
	case <-time.After(time.Second):
		t.Fatal("should have received a datagram")
	}

	// up to 32 datagrams can be queued
	for i := range streamDatagramQueueLen + 1 {
		str.enqueueDatagram([]byte{uint8(i)})
	}
	for i := range streamDatagramQueueLen {
		data, err := str.ReceiveDatagram(context.Background())
		require.NoError(t, err)
		require.Equal(t, []byte{uint8(i)}, data)
	}

	// Receive respects the context
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := str.ReceiveDatagram(ctx)
	require.ErrorIs(t, err, context.Canceled)

	// a canceled context takes precedence over queued datagrams
	str.enqueueDatagram([]byte("foo"))
	_, err = str.ReceiveDatagram(ctx)
	require.ErrorIs(t, err, context.Canceled)
	// the datagram is still queued
	data, err := str.ReceiveDatagram(context.Background())
	require.NoError(t, err)
	require.Equal(t, []byte("foo"), data)
}

func TestDatagramSending(t *testing.T) {
	var sendQueue [][]byte
	errors := []error{nil, nil, assert.AnError}
	client, _ := newStreamPair(t)

	str := newStateTrackingStream(client, nil, func(prefix, b []byte) error {
		sendQueue = append(sendQueue, append(prefix, b...))
		err := errors[0]
		errors = errors[1:]
		return err
	})
	require.NoError(t, str.SendDatagramWithPrefix(nil, []byte("foo")))
	require.NoError(t, str.SendDatagramWithPrefix([]byte{0}, []byte("bar")))
	require.ErrorIs(t, str.SendDatagramWithPrefix(nil, []byte("baz")), assert.AnError)
	require.Equal(t, [][]byte{[]byte("foo"), []byte("\x00bar"), []byte("baz")}, sendQueue)
}

func TestReceivedDatagramRingWrapAndOverflow(t *testing.T) {
	s := &stateTrackingStream{hasData: make(chan struct{}, 1), useRing: true}
	for i := range streamDatagramQueueLen {
		s.enqueueDatagram([]byte{byte(i)})
	}
	// Keep the ring full while both indices repeatedly wrap. The new arrival
	// at capacity must be dropped without replacing an older datagram.
	const steps = 3 * streamDatagramQueueLen
	for i := range steps {
		s.enqueueDatagram([]byte{255})
		data, err := s.ReceiveDatagram(t.Context())
		require.NoError(t, err)
		require.Equal(t, []byte{byte(i)}, data)
		s.enqueueDatagram([]byte{byte(i + streamDatagramQueueLen)})
	}
	s.closeReceive(io.EOF)
	for i := range streamDatagramQueueLen {
		data, err := s.ReceiveDatagram(t.Context())
		require.NoError(t, err)
		require.Equal(t, []byte{byte(steps + i)}, data)
	}
	_, err := s.ReceiveDatagram(t.Context())
	require.ErrorIs(t, err, io.EOF)
}

func BenchmarkStreamDatagramQueue(b *testing.B) {
	s := &stateTrackingStream{hasData: make(chan struct{}, 1), useRing: true}
	payload := make([]byte, 1200)
	for range streamDatagramQueueLen / 2 {
		s.enqueueDatagram(payload)
	}
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		s.enqueueDatagram(payload)
		if _, err := s.ReceiveDatagram(ctx); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDatagramRingSelection(t *testing.T) {
	client, _ := newStreamPair(t)
	for _, tc := range []struct {
		setting string
		enabled bool
		want    bool
	}{{"", true, false}, {"false", true, false}, {"true", false, false}, {"true", true, true}} {
		t.Setenv("QUIC_GO_HTTP3_DATAGRAM_RING", tc.setting)
		conn := newRawConn(nil, tc.enabled, 0, func() {}, nil, nil, nil)
		str := conn.TrackStream(client)
		require.Equal(t, tc.want, str.useRing)
		require.Nil(t, str.ring)
		str.enqueueDatagram([]byte("datagram"))
		require.Equal(t, tc.want, str.ring != nil)
	}
}

func TestReceiveDatagramsDrainsQueuedBurst(t *testing.T) {
	for _, ring := range []bool{false, true} {
		s := &stateTrackingStream{hasData: make(chan struct{}, 1), useRing: ring}
		for i := range 5 {
			s.enqueueDatagram([]byte{byte(i)})
		}
		dst := make([][]byte, 3)
		n, err := s.ReceiveDatagrams(t.Context(), dst)
		require.NoError(t, err)
		require.Equal(t, 3, n)
		require.Equal(t, [][]byte{{0}, {1}, {2}}, dst)
		// The rest is returned without waiting for more to arrive.
		n, err = s.ReceiveDatagrams(t.Context(), dst)
		require.NoError(t, err)
		require.Equal(t, 2, n)
		require.Equal(t, [][]byte{{3}, {4}}, dst[:n])

		// An empty queue blocks until the next datagram.
		done := make(chan int)
		go func() {
			n, err := s.ReceiveDatagrams(t.Context(), dst)
			assert.NoError(t, err)
			done <- n
		}()
		select {
		case <-done:
			t.Fatal("returned without a datagram")
		case <-time.After(20 * time.Millisecond):
		}
		s.enqueueDatagram([]byte{9})
		require.Equal(t, 1, <-done)
		require.Equal(t, []byte{9}, dst[0])

		s.closeReceive(io.EOF)
		_, err = s.ReceiveDatagrams(t.Context(), dst)
		require.ErrorIs(t, err, io.EOF)
	}
}

func TestStreamDatagramQueueLengthFromEnvironment(t *testing.T) {
	client, _ := newStreamPair(t)
	t.Setenv(DatagramReceiveQueueEnv, "40")
	s := newStateTrackingStream(client, nil, nil)
	for i := range 50 {
		s.enqueueDatagram([]byte{byte(i)})
	}
	require.Len(t, s.queue, 40)

	t.Setenv(DatagramReceiveQueueEnv, "")
	require.Equal(t, streamDatagramQueueLen, newStateTrackingStream(client, nil, nil).limit())
}
