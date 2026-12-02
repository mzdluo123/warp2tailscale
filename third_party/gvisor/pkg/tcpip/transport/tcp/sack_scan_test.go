package tcp

import (
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

func TestSACKScan(t *testing.T) {
	for _, base := range []seqnum.Value{0, 0xffffff00} {
		for _, smss := range []uint16{16, 1460, 40000} {
			s := NewSACKScoreboard(smss, base)
			for _, n := range []seqnum.Size{0, 31, 72, 151, 237, 288} {
				s.Insert(header.SACKBlock{Start: base.Add(n), End: base.Add(n + 19)})
			}
			for _, length := range []seqnum.Size{1, 17, 48, 512} {
				var scratch [maxSACKBlocks]header.SACKBlock
				scan := s.scan(scratch[:0])
				for i := range 330 {
					r := header.SACKBlock{Start: base.Add(seqnum.Size(i)), End: base.Add(seqnum.Size(i) + length)}
					sacked, lost := scan.classify(r)
					if sacked != s.IsSACKED(r) || lost != s.IsRangeLost(r) {
						t.Fatalf("MSS %d range %v: sacked=%t lost=%t", smss, r, sacked, lost)
					}
				}
			}
		}
	}
}

// Two jumbo MSS exceed 16 bits. One 16 KiB SACK block above a hole
// cannot declare that hole lost on byte count alone.
func TestSACKLargeMSS(t *testing.T) {
	s := NewSACKScoreboard(40000, 0)
	s.Insert(header.SACKBlock{Start: 40000, End: 56000})
	hole := header.SACKBlock{Start: 0, End: 40000}
	var scratch [maxSACKBlocks]header.SACKBlock
	scan := s.scan(scratch[:0])
	if _, lost := scan.classify(hole); lost || s.IsRangeLost(hole) {
		t.Fatal("declared loss below the byte threshold")
	}
}

func BenchmarkSACKScan(b *testing.B) {
	s := NewSACKScoreboard(1200, 0)
	for i := range 50 {
		start := seqnum.Value(i * 20 * 1200)
		s.Insert(header.SACKBlock{Start: start, End: start.Add(19 * 1200)})
	}
	for _, scanOnce := range []bool{false, true} {
		name := "tree"
		if scanOnce {
			name = "scan"
		}
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				var scratch [maxSACKBlocks]header.SACKBlock
				var scan sackScan
				if scanOnce {
					scan = s.scan(scratch[:0])
				}
				for i := range 1000 {
					start := seqnum.Value(i * 1200)
					r := header.SACKBlock{Start: start, End: start.Add(1200)}
					if scanOnce {
						scan.classify(r)
					} else if !s.IsSACKED(r) {
						s.IsRangeLost(r)
					}
				}
			}
		})
	}
}

func TestSACKMergeAtCapacity(t *testing.T) {
	const mss = 1200
	base := seqnum.Value(0xfffffc00)
	board := NewSACKScoreboard(mss, base)
	block := func(first, end int) header.SACKBlock {
		return header.SACKBlock{Start: base.Add(seqnum.Size(first * mss)), End: base.Add(seqnum.Size(end * mss))}
	}
	for i := range maxSACKBlocks {
		board.Insert(block(2*i, 2*i+1))
	}
	// A disjoint range exceeds the budget, but filling an existing hole
	// releases a slot for the next report.
	extra := block(2*maxSACKBlocks, 2*maxSACKBlocks+1)
	high := board.MaxSACKED()
	board.Insert(extra)
	if board.IsSACKED(extra) || board.MaxSACKED() != high {
		t.Fatal("accepted a disjoint range beyond capacity")
	}
	board.Insert(block(1, 2))
	if !board.IsSACKED(block(0, 3)) {
		t.Fatal("full scoreboard ignored a hole repair")
	}
	board.Insert(extra)
	if !board.IsSACKED(extra) || board.Sacked() != (maxSACKBlocks+2)*mss {
		t.Fatalf("failed to reuse merged slot, SACKed bytes = %d", board.Sacked())
	}
}

func TestSACKPrefixAcrossWrap(t *testing.T) {
	base := seqnum.Value(0xfffffff0)
	board := NewSACKScoreboard(16, base)
	board.Insert(header.SACKBlock{Start: base.Add(5), End: base.Add(21)})
	board.Insert(header.SACKBlock{Start: base.Add(28), End: base.Add(30)})
	var blocks [maxSACKBlocks]header.SACKBlock
	scan := board.scan(blocks[:0])
	for _, test := range []struct {
		start, end, length seqnum.Size
		covered            bool
	}{
		{0, 32, 5, false},
		{5, 19, 14, true},
		{19, 32, 2, true},
		{21, 32, 7, false},
		{28, 32, 2, true},
		{30, 32, 2, false},
	} {
		length, covered := scan.prefix(header.SACKBlock{Start: base.Add(test.start), End: base.Add(test.end)})
		if length != test.length || covered != test.covered {
			t.Fatalf("[%d,%d) prefix length=%d covered=%t, want %d/%t", test.start, test.end, length, covered, test.length, test.covered)
		}
	}
}
