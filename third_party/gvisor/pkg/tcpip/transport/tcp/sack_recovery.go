// Copyright 2020 The gVisor Authors.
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
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// sackRecovery stores the variables related to TCP SACK loss recovery
// algorithm.
//
// +stateify savable
type sackRecovery struct {
	s *sender
}

func newSACKRecovery(s *sender) *sackRecovery {
	return &sackRecovery{s: s}
}

// handleSACKRecovery implements the loss recovery phase as described in RFC6675
// section 5, step C.
// +checklocks:sr.s.ep.mu
func (sr *sackRecovery) handleSACKRecovery(limit int, end seqnum.Value) (dataSent bool) {
	snd := sr.s
	// handleRcvdSegment updated Pipe after processing the SACK blocks
	// and after advancing SndUna. On fast retransmit resendSegment
	// updated it again after setting HighRxt.

	// Each retransmission stays within one SMSS. New data can use GSO:
	// the peer still sees individual MSS-sized TCP segments.
	smss := int(snd.ep.scoreboard.SMSS())
	limit = min(limit, smss)
	newDataLimit := limit
	if snd.gso && limit == snd.MaxPayloadSize && limit == smss {
		newDataLimit = int(snd.ep.gso.MaxSize - header.TCPTotalHeaderMaximumSize - 1)
		if b, ok := snd.cc.(*bbrController); ok {
			newDataLimit = min(newDataLimit, b.settings.PacingBurst*smss)
		}
	}

	if snd.Outstanding >= snd.SndCwnd {
		return false
	}
	// ACK processing holds the endpoint lock. All NextSeg calls for this ACK
	// can use the same scoreboard snapshot, even when the hint moves back.
	var blocks [maxSACKBlocks]header.SACKBlock
	scan := snd.ep.scoreboard.scan(blocks[:0])
	nextSegHint := snd.writeList.Front()
	for snd.Outstanding < snd.SndCwnd {
		var nextSeg *segment
		var rescueRtx bool
		nextSeg, nextSegHint, rescueRtx = snd.NextSeg(nextSegHint, scan)
		if nextSeg == nil {
			return dataSent
		}
		if !snd.isAssignedSequenceNumber(nextSeg) || snd.SndNxt.LessThanEq(nextSeg.sequenceNumber) {
			// New data being sent.

			// Step C.3 described below is handled by
			// maybeSendSegment which increments sndNxt when
			// a segment is transmitted.
			//
			// Step C.3 "If any of the data octets sent in
			// (C.1) are above HighData, HighData must be
			// updated to reflect the transmission of
			// previously unsent data."
			//
			// Bound the aggregate by the available congestion window.
			available := uint64(snd.SndCwnd-snd.Outstanding) * uint64(smss)
			segmentLimit := int(min(uint64(newDataLimit), available))
			if sent := snd.maybeSendSegment(nextSeg, segmentLimit, end); !sent {
				return dataSent
			}
			dataSent = true
			snd.Outstanding += snd.pCount(nextSeg, smss)
			snd.updateWriteNext(nextSeg.Next())
			continue
		}

		// Now handle the retransmission case where we matched either step 1,3 or 4
		// of the NextSeg algorithm.
		// RFC 6675, Step C.4.
		//
		// "The estimate of the amount of data outstanding in the network
		// must be updated by incrementing pipe by the number of octets
		// transmitted in (C.1)."
		if b, ok := snd.cc.(*brutalController); ok {
			size := nextSeg.payloadSize()
			if size > 0 && b.segmentBudget(nextSeg, size, size) == 0 {
				return dataSent
			}
		}
		snd.Outstanding++
		dataSent = true
		snd.sendSegment(nextSeg)

		segEnd := nextSeg.sequenceNumber.Add(nextSeg.logicalLen())
		if rescueRtx {
			// We do the last part of rule (4) of NextSeg here to update
			// RescueRxt as until this point we don't know if we are going
			// to use the rescue transmission.
			snd.FastRecovery.RescueRxt = snd.FastRecovery.Last
		} else {
			// RFC 6675, Step C.2
			//
			// "If any of the data octets sent in (C.1) are below
			// HighData, HighRxt MUST be set to the highest sequence
			// number of the retransmitted segment unless NextSeg ()
			// rule (4) was invoked for this retransmission."
			snd.FastRecovery.HighRxt = segEnd - 1
		}
	}
	return dataSent
}

// +checklocks:sr.s.ep.mu
// +checklocksexclude:sr.s.rtt.rttMutex
func (sr *sackRecovery) DoRecovery(rcvdSeg *segment, fastRetransmit bool) {
	snd := sr.s
	if fastRetransmit {
		snd.resendSegment()
	}

	// We are in fast recovery mode. Ignore the ack if it's out of range.
	if ack := rcvdSeg.ackNumber; !ack.InRange(snd.SndUna, snd.SndNxt+1) {
		return
	}

	// RFC 6675 recovery algorithm step C 1-5.
	end := snd.SndUna.Add(snd.SndWnd)
	dataSent := sr.handleSACKRecovery(snd.MaxPayloadSize, end)
	snd.postXmit(dataSent, true /* shouldScheduleProbe */)
}
