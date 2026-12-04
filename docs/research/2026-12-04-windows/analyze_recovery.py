"""Relate one Windows TCP download's ACKs to packet arrivals and optional sender events."""
import argparse
import bisect
import collections
import gzip
import json
from pathlib import Path
import statistics
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "2026-12-03-tcp"))
from capture_stats import merge, options, packets

SEQ_MOD = 1 << 32
TRACE_RECORD = struct.Struct("<QIIIIBBHI")


def tcp_flow(pcap, port):
    """Yield relative sequence numbers for a single connection shorter than 4 GiB."""
    base = None
    scale = 1
    for time_ns, proto, size, ip_header, tcp in packets(pcap):
        if proto != 6 or len(tcp) < 20:
            continue
        src, dst, seq, ack = struct.unpack_from("!HHII", tcp)
        if {src, dst} != {1080, port}:
            continue
        flags, header = tcp[13], (tcp[12] >> 4) * 4
        opts = dict(options(tcp[20:header]))
        if flags & 2:
            if src == port:
                scale = 1 << int.from_bytes(opts.get(3, b""), "big")
            else:
                base = seq
            continue
        if flags & 5:
            break
        if base is None:
            continue
        if src == 1080:
            start = (seq - base) % SEQ_MOD
            yield time_ns // 1000, base, "data", (start, start + size - ip_header - header)
        elif flags & 16:
            blocks = [((lo-base) % SEQ_MOD, (hi-base) % SEQ_MOD)
                      for lo, hi in struct.iter_unpack("!II", opts.get(5, b""))]
            window = int.from_bytes(tcp[14:16], "big") * scale
            yield time_ns // 1000, base, "ack", ((ack-base) % SEQ_MOD, window, blocks)


def relation(ranges, start, end, ack):
    i = bisect.bisect_left(ranges, (start,))
    if (i and ranges[i-1][1] > start) or (i < len(ranges) and ranges[i][0] < end):
        return None
    left = i > 0 and ranges[i-1][1] == start
    right = i < len(ranges) and ranges[i][0] == end
    if start == ack:
        return "head"
    if left and right:
        return "bridge"
    if left:
        return "left"
    if right:
        return "right"
    return "new"


def analyze_receiver(pcap, port):
    ranges, gaps, anchors = [], [], []
    admission = collections.defaultdict(lambda: [0, 0])
    ack = arrival = pending = base = None
    window = packets_seen = duplicates = opened = 0
    for t, base, kind, values in tcp_flow(pcap, port):
        if kind == "data":
            start, end = values
            pending = None
            if end <= start:
                continue
            if packets_seen % 250 == 0:
                anchors.append((start, t))
            packets_seen += 1
            if ack is None:
                continue
            if arrival is None and start <= ack < end:
                arrival = t
            if ack <= start and end <= ack + window:
                side = relation(ranges, start, end, ack)
                if side:
                    pending = (start, end, side, len(ranges))
            continue
        next_ack, next_window, blocks = values
        if ack is not None and next_ack < ack:
            pending = None
            continue
        if pending:
            start, end, side, count = pending
            key = ("full" if count >= 48 else "lower") + "-" + side
            tally = admission[key]
            tally[0] += 1
            tally[1] += next_ack >= end or any(lo <= start < end <= hi for lo, hi in blocks)
        pending = None
        if ack is None or next_ack > ack:
            if duplicates >= 3 and arrival is not None and t - opened >= 200_000:
                gaps.append((ack, opened, arrival, t))
            opened, arrival, duplicates = t, None, 0
        else:
            duplicates += 1
        ack, window = next_ack, next_window
        ranges = [(max(ack, lo), hi) for lo, hi in ranges if hi > ack]
        for lo, hi in blocks:
            if hi > max(ack, lo):
                merge(ranges, max(ack, lo), hi)
    if base is None or not anchors:
        raise ValueError("missing handshake or payload for the specified client port")
    return base, admission, gaps, anchors


def prior_arrivals(pcap, port, gaps):
    starts = [seq for seq, *_ in gaps]
    timestamps = collections.defaultdict(list)
    for t, _, kind, values in tcp_flow(pcap, port):
        if kind == "data":
            lo, hi = values
            for i in range(bisect.bisect_left(starts, lo), bisect.bisect_left(starts, hi)):
                timestamps[starts[i]].append(t)
    ages = []
    before_head = copies = 0
    for seq, opened, filled, _ in gaps:
        times = timestamps[seq]
        count = bisect.bisect_left(times, filled)
        copies += count
        if count:
            ages.append((filled-times[0])/1000)
            before_head += times[0] < opened
    return dict(gaps=len(gaps), already_seen=len(ages), prior_deliveries=copies,
                already_seen_before_head=before_head,
                median_age_ms=round(statistics.median(ages), 1) if ages else None)


def sender_summary(path, base, gaps, anchors):
    wanted = sorted({seq for seq, *_ in (*gaps, *anchors)})
    events = collections.defaultdict(list)
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rb") as f:
        while batch := f.read(8192 * TRACE_RECORD.size):
            for t, seq, size, _, _, kind, attempt, ranges, rtt in TRACE_RECORD.iter_unpack(batch):
                start = (seq-base) % SEQ_MOD
                for i in range(bisect.bisect_left(wanted, start),
                               bisect.bisect_left(wanted, start + size)):
                    events[wanted[i]].append((t, kind, attempt, ranges, rtt))
    offsets = []
    for seq, arrived in anchors:
        sends = [e for e in events[seq] if e[1] == 2]
        if len(sends) == 1 and sends[0][2] == 1:
            offsets.append(arrived - sends[0][0])
    if not offsets:
        raise ValueError("no unambiguous single-transmission clock anchors")
    offsets.sort()
    low, median, high = [offsets[len(offsets)*p//100] for p in (5, 50, 95)]
    values = collections.defaultdict(list)
    for seq, opened, filled, advanced in gaps:
        sends = [e for e in events[seq] if e[1] == 2 and e[0] <= filled-low+3000]
        if not sends:
            continue
        sent, _, attempt, ranges, rtt = sends[-1]
        marks = [e[0] for e in events[seq] if e[1] == 1 and e[0] <= sent]
        if marks:
            values["mark_to_send"].append((sent-marks[-1])/1000)
        values["stall"].append((advanced-opened)/1000)
        values["attempt"].append(attempt)
        values["delay_after_first"].append((sent-sends[0][0])/1000)
        values["estimated_arrival_err"].append((filled-sent-median)/1000)
        values["rack_at_send"].append(rtt)
        values["ranges"].append(ranges)
    summaries = {k: [len(v), round(statistics.median(v), 2), round(sorted(v)[9*len(v)//10], 2)]
                 for k, v in values.items()}
    return dict(gaps=len(gaps), matched=len(values["stall"]), anchors=len(offsets),
                offset_p05_p50_p95_ms=[round(x/1000, 2) for x in (low, median, high)],
                summaries=summaries)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap")
    parser.add_argument("client_port", type=int)
    parser.add_argument("--trace", help="32-byte little-endian server trace for this connection")
    args = parser.parse_args()
    base, admission, gaps, anchors = analyze_receiver(args.pcap, args.client_port)
    result = dict(admission=admission, prior=prior_arrivals(args.pcap, args.client_port, gaps))
    if args.trace:
        result["sender"] = sender_summary(args.trace, base, gaps, anchors)
    print(json.dumps(result, indent=2))
