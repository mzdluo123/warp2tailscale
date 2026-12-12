package http3

import (
	"context"
	"errors"
	"os"
	"strconv"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/internal/utils/ringbuffer"
)

// streamDatagramQueueLen is the default number of HTTP Datagrams queued per
// stream before new ones are dropped.
const streamDatagramQueueLen = 32

// DatagramReceiveQueueEnv overrides streamDatagramQueueLen (1..65536) for
// streams opened after it is set. A deeper queue absorbs bursts that arrive
// while the reader is not scheduled, instead of dropping them.
const DatagramReceiveQueueEnv = "QUIC_GO_DATAGRAM_RECEIVE_QUEUE"

func datagramQueueLen(def int) int {
	if n, err := strconv.Atoi(os.Getenv(DatagramReceiveQueueEnv)); err == nil && n > 0 && n <= 1<<16 {
		return n
	}
	return def
}

// stateTrackingStream is an implementation of quic.Stream that delegates
// to an underlying stream
// it takes care of proxying send and receive errors onto an implementation of
// the errorSetter interface (intended to be occupied by a datagrammer)
// it is also responsible for clearing the stream based on its ID from its
// parent connection, this is done through the streamClearer interface when
// both the send and receive sides are closed
type stateTrackingStream struct {
	*quic.Stream

	sendDatagram func(prefix, b []byte) error
	hasData      chan struct{}
	queue        [][]byte
	useRing      bool
	ring         *ringbuffer.RingBuffer[[]byte]
	queueLen     int // datagrams queued before new ones are dropped

	mx                sync.Mutex
	sendStreamDone    bool
	recvErr           error
	datagramsRejected bool

	clearer streamClearer
}

var _ datagramStream = &stateTrackingStream{}

type streamClearer interface {
	clearStream(quic.StreamID)
}

func newStateTrackingStream(s *quic.Stream, clearer streamClearer, sendDatagram func(prefix, b []byte) error) *stateTrackingStream {
	t := &stateTrackingStream{
		Stream:       s,
		clearer:      clearer,
		sendDatagram: sendDatagram,
		hasData:      make(chan struct{}, 1),
		queueLen:     datagramQueueLen(streamDatagramQueueLen),
	}

	context.AfterFunc(s.Context(), t.closeSend)

	return t
}

func (s *stateTrackingStream) limit() int {
	if s.queueLen > 0 {
		return s.queueLen
	}
	return streamDatagramQueueLen
}

func (s *stateTrackingStream) closeSend() {
	s.mx.Lock()
	defer s.mx.Unlock()

	// clear the stream the first time both the send
	// and receive are finished
	if !s.sendStreamDone {
		if s.recvErr != nil {
			s.clearer.clearStream(s.StreamID())
		}
		s.sendStreamDone = true
	}
}

func (s *stateTrackingStream) closeReceive(e error) {
	s.mx.Lock()
	defer s.mx.Unlock()

	// clear the stream the first time both the send
	// and receive are finished
	if s.recvErr == nil {
		if s.sendStreamDone {
			s.clearer.clearStream(s.StreamID())
		}
		s.recvErr = e
		s.signalHasDatagram()
	}
}

func (s *stateTrackingStream) Close() error {
	s.closeSend()
	return s.Stream.Close()
}

func (s *stateTrackingStream) CancelWrite(e quic.StreamErrorCode) {
	s.closeSend()
	s.Stream.CancelWrite(e)
}

func (s *stateTrackingStream) Write(b []byte) (int, error) {
	n, err := s.Stream.Write(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeSend()
	}
	return n, err
}

func (s *stateTrackingStream) TryWriteAll(b []byte) error {
	err := s.Stream.TryWriteAll(b)
	if err != nil && !errors.Is(err, quic.ErrWouldBlock) {
		s.closeSend()
	}
	return err
}

func (s *stateTrackingStream) CancelRead(e quic.StreamErrorCode) {
	s.closeReceive(&quic.StreamError{StreamID: s.StreamID(), ErrorCode: e})
	s.Stream.CancelRead(e)
}

func (s *stateTrackingStream) Read(b []byte) (int, error) {
	n, err := s.Stream.Read(b)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		s.closeReceive(err)
	}
	return n, err
}

func (s *stateTrackingStream) SendDatagramWithPrefix(prefix, b []byte) error {
	if err := context.Cause(s.Context()); err != nil {
		return err
	}
	return s.sendDatagram(prefix, b)
}

func (s *stateTrackingStream) signalHasDatagram() {
	select {
	case s.hasData <- struct{}{}:
	default:
	}
}

// RejectDatagrams makes HTTP Datagrams received for this stream abort it.
func (s *stateTrackingStream) RejectDatagrams() {
	s.mx.Lock()
	s.datagramsRejected = true
	rcvdDatagram := len(s.queue) > 0 || (s.ring != nil && !s.ring.Empty())
	s.queue = nil
	if s.ring != nil {
		s.ring.Clear()
	}
	s.mx.Unlock()

	if rcvdDatagram {
		s.abortOnDatagram()
	}
}

// abortOnDatagram aborts the stream, unless the receive side is closed:
// datagrams received after that are dropped.
func (s *stateTrackingStream) abortOnDatagram() {
	// the callback runs synchronously if the final size is already known
	finalSizeKnown := make(chan struct{})
	s.SetReceiveFinalSizeCallback(func(int64) { close(finalSizeKnown) })
	select {
	case <-finalSizeKnown:
	default:
		s.CancelRead(quic.StreamErrorCode(ErrCodeDatagramError))
		s.CancelWrite(quic.StreamErrorCode(ErrCodeDatagramError))
	}
}

func (s *stateTrackingStream) enqueueDatagram(data []byte) {
	s.mx.Lock()
	if s.datagramsRejected && s.recvErr == nil {
		s.mx.Unlock()
		s.abortOnDatagram()
		return
	}
	defer s.mx.Unlock()

	if s.recvErr != nil {
		return
	}
	if s.useRing {
		if s.ring == nil {
			s.ring = new(ringbuffer.RingBuffer[[]byte])
			s.ring.Init(s.limit())
		}
		if s.ring.Len() >= s.limit() {
			return
		}
		s.ring.PushBack(data)
	} else {
		if len(s.queue) >= s.limit() {
			return
		}
		s.queue = append(s.queue, data)
	}
	s.signalHasDatagram()
}

func (s *stateTrackingStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
start:
	s.mx.Lock()
	if s.ring != nil && !s.ring.Empty() {
		data := s.ring.PopFront()
		s.mx.Unlock()
		return data, nil
	}
	if len(s.queue) > 0 {
		data := s.queue[0]
		s.queue = s.queue[1:]
		s.mx.Unlock()
		return data, nil
	}
	if receiveErr := s.recvErr; receiveErr != nil {
		s.mx.Unlock()
		return nil, receiveErr
	}
	s.mx.Unlock()

	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-s.hasData:
	}
	goto start
}

// ReceiveDatagrams waits like ReceiveDatagram for one datagram, then also
// returns datagrams that are already queued, up to len(dst), without waiting.
// Draining a burst in one call saves a wakeup per datagram.
func (s *stateTrackingStream) ReceiveDatagrams(ctx context.Context, dst [][]byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if err := context.Cause(ctx); err != nil {
		return 0, err
	}
	for {
		s.mx.Lock()
		n := 0
		if s.ring != nil {
			for n < len(dst) && !s.ring.Empty() {
				dst[n] = s.ring.PopFront()
				n++
			}
		}
		if m := min(len(dst)-n, len(s.queue)); m > 0 {
			copy(dst[n:], s.queue[:m])
			clear(s.queue[:m])
			s.queue = s.queue[m:]
			n += m
		}
		if n > 0 {
			s.mx.Unlock()
			return n, nil
		}
		if receiveErr := s.recvErr; receiveErr != nil {
			s.mx.Unlock()
			return 0, receiveErr
		}
		s.mx.Unlock()

		select {
		case <-ctx.Done():
			return 0, context.Cause(ctx)
		case <-s.hasData:
		}
	}
}

func (s *stateTrackingStream) QUICStream() *quic.Stream {
	return s.Stream
}
