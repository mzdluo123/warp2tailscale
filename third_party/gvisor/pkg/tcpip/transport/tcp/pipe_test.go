package tcp

import (
	"math/rand/v2"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// referencePipe is RFC 6675 SetPipe applied to every SMSS piece in turn.
func referencePipe(s *sender) int {
	board := s.ep.scoreboard
	smss := seqnum.Size(board.SMSS())
	pipe := 0
	for s1 := s.writeList.Front(); s1 != nil && s.isAssignedSequenceNumber(s1); s1 = s1.Next() {
		size := s1.payloadSize()
		if size == 0 {
			break
		}
		if !s1.sequenceNumber.LessThan(s.SndNxt) {
			continue
		}
		segEnd := s1.sequenceNumber.Add(seqnum.Size(size))
		for start := s1.sequenceNumber; start.LessThan(segEnd); start = start.Add(smss) {
			end := start.Add(smss)
			if segEnd.LessThan(end) {
				end = segEnd
			}
			sb := header.SACKBlock{Start: start, End: end}
			if board.IsSACKED(sb) {
				continue
			}
			if !board.IsRangeLost(sb) {
				pipe++
			}
			if s1.sequenceNumber.LessThanEq(s.FastRecovery.HighRxt) {
				pipe++
			}
		}
	}
	return pipe
}

func TestSetPipeMatchesPerPieceCount(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 0))
	st := stack.New(stack.Options{Clock: faketime.NewManualClock()})
	defer st.Close()
	for iter := range 3000 {
		mss := []uint16{7, 100, 1200}[rng.IntN(3)]
		base := seqnum.Value(rng.Uint32())
		board := NewSACKScoreboard(mss, base)
		s := &sender{ep: &Endpoint{stack: st, scoreboard: board}}
		s.ep.SACKPermitted = true
		s.FastRecovery.Active = true
		s.MaxPayloadSize = int(mss)
		s.SndUna = base
		s.staleAckedEnd = base

		var segs []*segment
		off := seqnum.Size(0)
		for n := 1 + rng.IntN(40); n > 0; n-- {
			size := 1 + rng.IntN(5*int(mss))
			seg := &segment{sequenceNumber: base.Add(off), flags: header.TCPFlagAck, xmitCount: 1}
			seg.txSizePlusOne = int32(size + 1)
			segs = append(segs, seg)
			s.writeList.PushBack(seg)
			off += seqnum.Size(size)
		}
		s.SndNxt = base.Add(off)
		if rng.IntN(4) == 0 && len(segs) > 1 {
			// Part of the queue is not yet sent.
			s.SndNxt = segs[rng.IntN(len(segs))].sequenceNumber
		}
		for n := rng.IntN(12); n > 0; n-- {
			start := seqnum.Size(1 + rng.IntN(int(off)))
			length := seqnum.Size(1 + rng.IntN(3*int(mss)))
			if start+length > off {
				length = off - start
			}
			if length > 0 {
				board.Insert(header.SACKBlock{Start: base.Add(start), End: base.Add(start + length)})
			}
		}
		stale := rng.IntN(4) == 0
		for _, seg := range segs {
			seg.acked = board.IsSACKED(seg.sackBlock())
			if stale {
				// After an RTO, acked flags outlive the cleared scoreboard.
				seg.acked = rng.IntN(2) == 0
			}
		}
		if stale {
			s.staleAckedEnd = base.Add(off)
		}
		s.FastRecovery.HighRxt = base.Add(seqnum.Size(rng.IntN(int(off)+1))) - 1
		s.SetPipe()
		if want := referencePipe(s); s.Outstanding != want {
			t.Fatalf("iteration %d: pipe %d, want %d (board %v)", iter, s.Outstanding, want, board)
		}
	}
}

func TestSACKScoreboardMatchesByteSet(t *testing.T) {
	rng := rand.New(rand.NewPCG(2, 0))
	for iter := range 2000 {
		base := seqnum.Value(rng.Uint32())
		board := NewSACKScoreboard(10, base)
		var set [400]bool
		for range 30 {
			if rng.IntN(5) == 0 {
				cut := rng.IntN(len(set))
				board.Delete(base.Add(seqnum.Size(cut)))
				for i := range cut {
					set[i] = false
				}
				continue
			}
			start := rng.IntN(len(set) - 1)
			end := start + 1 + rng.IntN(min(40, len(set)-start-1))
			board.Insert(header.SACKBlock{Start: base.Add(seqnum.Size(start)), End: base.Add(seqnum.Size(end))})
			for i := start; i < end; i++ {
				set[i] = true
			}
		}
		total := seqnum.Size(0)
		for _, b := range set {
			if b {
				total++
			}
		}
		if board.Sacked() != total {
			t.Fatalf("iteration %d: %d bytes SACKed, want %d", iter, board.Sacked(), total)
		}
		var prev header.SACKBlock
		for i, r := range board.ranges {
			if i > 0 && !prev.End.LessThan(r.Start) {
				t.Fatalf("iteration %d: ranges %v and %v touch", iter, prev, r)
			}
			prev = r
		}
		for range 50 {
			start := rng.IntN(len(set) - 1)
			end := start + 1 + rng.IntN(len(set)-start-1)
			covered := true
			for j := start; j < end; j++ {
				covered = covered && set[j]
			}
			if got := board.IsSACKED(header.SACKBlock{Start: base.Add(seqnum.Size(start)), End: base.Add(seqnum.Size(end))}); got != covered {
				t.Fatalf("iteration %d: IsSACKED [%d,%d) = %t", iter, start, end, got)
			}
		}
	}
}
