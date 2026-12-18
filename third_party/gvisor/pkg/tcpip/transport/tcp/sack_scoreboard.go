// Copyright 2018 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tcp

import (
	"fmt"
	"slices"
	"strings"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

const (
	// maxSACKBlocks is the maximum number of distinct SACKBlocks the
	// scoreboard will track. At capacity, existing blocks can still
	// grow or merge.
	maxSACKBlocks = 512
)

// SACKScoreboard stores a set of disjoint SACK ranges.
//
// The ranges are kept in a slice sorted by sequence number. At most
// maxSACKBlocks ranges of 8 bytes each fit in 4 KiB, so moving a tail on
// insert or delete is cheaper than a tree, and an in-order scan reads the
// slice directly instead of copying it out of a tree on every ACK.
//
// +stateify savable
type SACKScoreboard struct {
	// smss is defined in RFC5681 as following:
	//
	//    The SMSS is the size of the largest segment that the sender can
	//    transmit.  This value can be based on the maximum transmission unit
	//    of the network, the path MTU discovery [RFC1191, RFC4821] algorithm,
	//    RMSS (see next item), or other factors.  The size does not include
	//    the TCP/IP headers and options.
	smss      uint16
	maxSACKED seqnum.Value
	sacked    seqnum.Size        `state:"nosave"`
	ranges    []header.SACKBlock `state:"nosave"`
}

// NewSACKScoreboard returns a new SACK Scoreboard.
func NewSACKScoreboard(smss uint16, iss seqnum.Value) *SACKScoreboard {
	return &SACKScoreboard{
		smss:      smss,
		maxSACKED: iss,
	}
}

// Reset erases all known range information from the SACK scoreboard.
func (s *SACKScoreboard) Reset() {
	s.ranges = s.ranges[:0]
	s.sacked = 0
}

// search returns the index of the first range that ends at or after seq.
// Ranges are disjoint and sorted, so their ends are sorted as well.
func (s *SACKScoreboard) search(seq seqnum.Value) int {
	lo, hi := 0, len(s.ranges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if s.ranges[mid].End.LessThan(seq) {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// Insert inserts/merges the provided SACKBlock into the scoreboard.
// Ranges that overlap or abut r merge with it. It returns the stored range
// that now holds r, or false when the scoreboard is full.
func (s *SACKScoreboard) Insert(r header.SACKBlock) (header.SACKBlock, bool) {
	i := s.search(r.Start)
	merged := r
	var removed seqnum.Size
	j := i
	for ; j < len(s.ranges) && s.ranges[j].Start.LessThanEq(merged.End); j++ {
		sb := s.ranges[j]
		if sb.Start.LessThan(merged.Start) {
			merged.Start = sb.Start
		}
		if merged.End.LessThan(sb.End) {
			merged.End = sb.End
		}
		removed += sb.Start.Size(sb.End)
	}
	if i == j && len(s.ranges) >= maxSACKBlocks {
		return header.SACKBlock{}, false
	}
	if s.maxSACKED.LessThan(merged.End - 1) {
		s.maxSACKED = merged.End - 1
	}
	s.sacked += merged.Start.Size(merged.End) - removed
	switch {
	case i == j:
		s.ranges = slices.Insert(s.ranges, i, merged)
	default:
		s.ranges[i] = merged
		s.ranges = slices.Delete(s.ranges, i+1, j)
	}
	return merged, true
}

// IsSACKED returns true if the a given range of sequence numbers denoted by r
// are already covered by SACK information in the scoreboard.
func (s *SACKScoreboard) IsSACKED(r header.SACKBlock) bool {
	i := s.search(r.End)
	return i < len(s.ranges) && s.ranges[i].Contains(r)
}

// String returns human-readable state of the scoreboard structure.
func (s *SACKScoreboard) String() string {
	var str strings.Builder
	str.WriteString("SACKScoreboard: {")
	for _, sb := range s.ranges {
		fmt.Fprintf(&str, "%v,", sb)
	}
	str.WriteString("}\n")
	return str.String()
}

// Delete removes all SACK information prior to seq.
func (s *SACKScoreboard) Delete(seq seqnum.Value) {
	// Keep ranges that end after seq; trim the one that straddles it.
	k := 0
	for k < len(s.ranges) && s.ranges[k].End.LessThanEq(seq) {
		s.sacked -= s.ranges[k].Start.Size(s.ranges[k].End)
		k++
	}
	s.ranges = slices.Delete(s.ranges, 0, k)
	if len(s.ranges) > 0 && s.ranges[0].Start.LessThan(seq) {
		s.sacked -= s.ranges[0].Start.Size(seq)
		s.ranges[0].Start = seq
	}
}

// Copy provides a copy of the SACK scoreboard.
func (s *SACKScoreboard) Copy() (sackBlocks []header.SACKBlock, maxSACKED seqnum.Value) {
	return slices.Clone(s.ranges), s.maxSACKED
}

// IsRangeLost implements the IsLost(SeqNum) operation defined in RFC 6675
// section 4 but operates on a range of sequence numbers and returns true if
// there are at least nDupAckThreshold SACK blocks greater than the range being
// checked or if more than (nDupAckThreshold-1)*s.smss bytes have been SACKED
// with sequence numbers greater than the block being checked.
func (s *SACKScoreboard) IsRangeLost(r header.SACKBlock) bool {
	if s.Empty() {
		return false
	}
	// The range starting at or below r.Start either contains r, ends before
	// it, or covers a prefix of it.
	i := s.search(r.Start)
	if i < len(s.ranges) && s.ranges[i].Start.LessThanEq(r.Start) {
		if s.ranges[i].Contains(r) {
			return false
		}
		if !s.ranges[i].End.LessThanEq(r.Start) {
			r.Start = s.ranges[i].End
		}
		i++
	}
	nDupSACK := 0
	nDupSACKBytes := seqnum.Size(0)
	for _, sacked := range s.ranges[i:] {
		if sacked.Contains(r) {
			return false
		}
		nDupSACKBytes += sacked.Start.Size(sacked.End)
		nDupSACK++
		if nDupSACK >= nDupAckThreshold || nDupSACKBytes > (nDupAckThreshold-1)*seqnum.Size(s.smss) {
			return true
		}
	}
	return false
}

// IsLost implements the IsLost(SeqNum) operation defined in RFC 6675 section 4.
// See IsRangeLost for the loss thresholds.
func (s *SACKScoreboard) IsLost(seq seqnum.Value) bool {
	return s.IsRangeLost(header.SACKBlock{Start: seq, End: seq.Add(1)})
}

// Empty returns true if the SACK scoreboard has no entries, false otherwise.
func (s *SACKScoreboard) Empty() bool {
	return len(s.ranges) == 0
}

// lossBound returns a sequence below which every unSACKed byte is lost by
// IsRangeLost: nDupAckThreshold ranges or more than (nDupAckThreshold-1)
// SMSS of SACKed bytes start above it.
func (s *SACKScoreboard) lossBound() (seqnum.Value, bool) {
	n := len(s.ranges)
	var bound seqnum.Value
	bounded := false
	if n >= nDupAckThreshold {
		bound, bounded = s.ranges[n-nDupAckThreshold].Start, true
	}
	threshold := (nDupAckThreshold - 1) * seqnum.Size(s.smss)
	var bytes seqnum.Size
	for i := n - 1; i >= 0; i-- {
		bytes += s.ranges[i].Start.Size(s.ranges[i].End)
		if bytes > threshold {
			if !bounded || bound.LessThan(s.ranges[i].Start) {
				bound, bounded = s.ranges[i].Start, true
			}
			break
		}
	}
	return bound, bounded
}

// Len returns the number of disjoint ranges in the scoreboard.
func (s *SACKScoreboard) Len() int {
	return len(s.ranges)
}

// Last returns the highest range, if any.
func (s *SACKScoreboard) Last() (header.SACKBlock, bool) {
	if len(s.ranges) == 0 {
		return header.SACKBlock{}, false
	}
	return s.ranges[len(s.ranges)-1], true
}

// Sacked returns the current number of bytes held in the SACK scoreboard.
func (s *SACKScoreboard) Sacked() seqnum.Size {
	return s.sacked
}

// MaxSACKED returns the highest sequence number ever inserted in the SACK
// scoreboard.
func (s *SACKScoreboard) MaxSACKED() seqnum.Value {
	return s.maxSACKED
}

// SMSS returns the sender's MSS as held by the SACK scoreboard.
func (s *SACKScoreboard) SMSS() uint16 {
	return s.smss
}

// sackScan answers SetPipe's queries in ascending sequence order.
type sackScan struct {
	remaining []header.SACKBlock
	bytes     seqnum.Size
	threshold seqnum.Size
}

// scan reads the ranges in place. The scoreboard must not change while the
// returned scan is in use.
func (s *SACKScoreboard) scan() sackScan {
	return sackScan{remaining: s.ranges, bytes: s.sacked, threshold: (nDupAckThreshold - 1) * seqnum.Size(s.smss)}
}

func (s *sackScan) advance(start seqnum.Value) {
	for len(s.remaining) > 0 && s.remaining[0].End.LessThanEq(start) {
		s.bytes -= s.remaining[0].Start.Size(s.remaining[0].End)
		s.remaining = s.remaining[1:]
	}
}

// prefix returns the initial contiguous run of acknowledged or missing bytes
// in r. Recovery can skip or retransmit this run without crossing a SACK edge.
func (s *sackScan) prefix(r header.SACKBlock) (seqnum.Size, bool) {
	s.advance(r.Start)
	size := r.Start.Size(r.End)
	if len(s.remaining) == 0 {
		return size, false
	}
	first := s.remaining[0]
	if r.Start.LessThan(first.Start) {
		return min(size, r.Start.Size(first.Start)), false
	}
	return min(size, r.Start.Size(first.End)), true
}

func (s *sackScan) classify(r header.SACKBlock) (sacked, lost bool) {
	s.advance(r.Start)
	count, bytes := len(s.remaining), s.bytes
	if count > 0 && s.remaining[0].Start.LessThanEq(r.Start) {
		first := s.remaining[0]
		if first.Contains(r) {
			return true, false
		}
		// A block covering only the prefix does not count toward IsLost.
		count--
		bytes -= first.Start.Size(first.End)
	}
	return false, count >= nDupAckThreshold || bytes > s.threshold
}

// pipePieces returns SetPipe's contribution of [start, end) split into SMSS
// pieces from start: for each piece not covered by a single range, one if it
// is not lost plus rxt. It answers the same as classify on every piece, but
// handles runs of pieces that share an answer together.
func (s *sackScan) pipePieces(start, end seqnum.Value, smss seqnum.Size, rxt int) int {
	pieces := func(from, to seqnum.Value) int {
		return int((uint64(from.Size(to)) + uint64(smss) - 1) / uint64(smss))
	}
	pipe := 0
	for start.LessThan(end) {
		s.advance(start)
		if len(s.remaining) == 0 {
			// Nothing above is SACKed, so no piece is lost.
			return pipe + pieces(start, end)*(1+rxt)
		}
		first := s.remaining[0]
		if start.LessThan(first.Start) {
			// Every piece starting below the next range is uncovered and
			// sees the same ranges above it.
			stop := first.Start
			if end.LessThan(stop) {
				stop = end
			}
			n := pieces(start, stop)
			_, lost := s.classify(header.SACKBlock{Start: start, End: start.Add(smss)})
			if !lost {
				pipe += n
			}
			pipe += n * rxt
			start = start.Add(seqnum.Size(n) * smss)
			continue
		}
		// start lies within first. Pieces ending inside it are SACKed.
		if end.LessThanEq(first.End) {
			return pipe
		}
		k := seqnum.Size(uint64(start.Size(first.End)) / uint64(smss))
		start = start.Add(k * smss)
		if start == first.End {
			continue
		}
		// This piece straddles the end of first.
		piece := header.SACKBlock{Start: start, End: start.Add(smss)}
		if end.LessThan(piece.End) {
			piece.End = end
		}
		if _, lost := s.classify(piece); !lost {
			pipe++
		}
		pipe += rxt
		start = piece.End
	}
	return pipe
}
