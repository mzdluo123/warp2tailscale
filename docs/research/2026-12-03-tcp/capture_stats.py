"""Measure receiver ACK stalls and match native IPv4 WireGuard data across two captures.

Reads little-endian classic pcap (dumpcap -F pcap or tcpdump), Ethernet or raw IPv4.
Prints summaries only. Keep the original, potentially sensitive captures private.
"""
import argparse
import base64
import bisect
import collections
import gzip
import json
import math
import struct


def packets(path, until=None):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rb") as f:
        header = f.read(24)
        divisor = {b"\xd4\xc3\xb2\xa1": 1_000_000,
                   b"\x4d\x3c\xb2\xa1": 1_000_000_000}[header[:4]]
        link = struct.unpack_from("<I", header, 20)[0]
        offset = {1: 14, 101: 0}[link]
        while header := f.read(16):
            sec, frac, size, _ = struct.unpack("<IIII", header)
            if until is not None and sec > until:
                break
            frame = f.read(size)
            if len(frame) != size:
                raise EOFError(path)
            if link == 1 and frame[12:14] != b"\x08\x00":
                continue
            ip = frame[offset:]
            if len(ip) >= 20 and ip[0] >> 4 == 4:
                total = int.from_bytes(ip[2:4], "big")
                ihl = (ip[0] & 15) * 4
                yield sec*1_000_000_000 + frac*(1_000_000_000//divisor), ip[9], total, ihl, ip[ihl:]


def quantile(values, q):
    if not values:
        return None
    return sorted(values)[max(0, math.ceil(len(values)*q)-1)]


def merge(ranges, start, end):
    i = bisect.bisect_left(ranges, (start,))
    if i and ranges[i-1][1] >= start:
        i -= 1
    j = i
    while j < len(ranges) and ranges[j][0] <= end:
        start = min(start, ranges[j][0])
        end = max(end, ranges[j][1])
        j += 1
    ranges[i:j] = [(start, end)]


def options(raw):
    while raw and raw[0]:
        if raw[0] == 1:
            raw = raw[1:]
            continue
        if len(raw) < 2 or not 2 <= raw[1] <= len(raw):
            raise ValueError("truncated TCP option")
        yield raw[0], raw[2:raw[1]]
        raw = raw[raw[1]:]


def inner(path, port):
    base = scale = ack = None
    ranges = []
    received = []
    payload = 0
    ack_window = last_window = 0
    excess_bytes = known_sack_bytes = 0
    candidate = None
    reports = {"below48": [0, 0], "at48": [0, 0]}
    counts = collections.Counter()
    windows, spans, stalls = [], [], []
    start = arrival = duplicates = 0
    for t, proto, total, ihl, tcp in packets(path):
        if proto != 6 or len(tcp) < 20:
            continue
        src, dst, seq, raw_ack = struct.unpack_from("!HHII", tcp)
        if {src, dst} != {1080, port}:
            continue
        h = (tcp[12] >> 4)*4
        flags = tcp[13]
        opts = dict(options(tcp[20:h]))
        if flags & 2:
            if src == port:
                scale = 1 << int.from_bytes(opts.get(3, b""), "big")
            else:
                base = seq
            continue
        if flags & 5:
            break
        if base is None or scale is None:
            raise ValueError("capture missed handshake")
        if src == 1080:
            rel = (seq-base) % 2**32
            length = total-ihl-h
            candidate = None
            if length:
                end = rel + length
                if ack is not None:
                    excess_bytes += min(length, max(0, end-ack-last_window))
                    k = bisect.bisect_right(ranges, (rel, 2**33))-1
                    if k >= 0 and ranges[k][1] >= end:
                        known_sack_bytes += length
                    # A first arrival which would add an island to the last
                    # ACK's SACK history, wholly within its advertised window.
                    fresh = bisect.bisect_left(received, (rel,))
                    i = bisect.bisect_left(ranges, (rel,))
                    if (ack < rel and end <= ack+last_window and len(ranges) <= 48
                            and (fresh == 0 or received[fresh-1][1] <= rel)
                            and (fresh == len(received) or received[fresh][0] >= end)
                            and (i == 0 or ranges[i-1][1] < rel)
                            and (i == len(ranges) or ranges[i][0] > end)):
                        candidate = (rel, end, len(ranges))
                payload += length
                merge(received, rel, rel+length)
            if ack is not None and not arrival and rel <= ack < rel + length:
                arrival = t
            continue
        if not flags & 16:
            continue
        current = (raw_ack-base) % 2**32
        wnd = int.from_bytes(tcp[14:16], "big")*scale
        last_window = wnd
        if candidate and current == ack:
            left, right, prior = candidate
            blocks = struct.iter_unpack("!II", opts.get(5, b""))
            reported = any((l-base)%2**32 <= left and (r-base)%2**32 >= right
                           for l,r in blocks)
            bucket = reports["at48" if prior == 48 else "below48"]
            bucket[0] += 1
            bucket[1] += reported
        candidate = None
        if ack is None or current > ack:
            if ack is not None and duplicates >= 3 and t-start >= 200_000_000 and arrival:
                stalls.append(((t-start)/1e6, (t-arrival)/1e6, current-ack, ack_window))
            ack, start, arrival, duplicates = current, t, 0, 0
            ack_window = wnd
        elif current < ack:
            continue
        else:
            duplicates += 1
        ranges[:] = [(max(left, ack), right) for left, right in ranges if right > ack]
        for left, right in struct.iter_unpack("!II", opts.get(5, b"")):
            left, right = (left-base) % 2**32, (right-base) % 2**32
            if right > max(ack, left):
                merge(ranges, max(ack, left), right)
        windows.append(wnd)
        spans.append(ranges[-1][1]-ack if ranges else 0)
        counts[len(ranges)] += 1
    if not counts:
        raise ValueError("no client ACKs")
    unique = sum(right-left for left, right in received)
    return dict(tcp_payload=payload, repeated_payload=payload-unique,
        beyond_window_bytes=excess_bytes, already_sacked_bytes=known_sack_bytes,
        first_island_next_ack_eligible_reported=reports,
        stall_start_window_bytes_p50=quantile([s[3] for s in stalls], .5),
        acks=len(windows), max_ranges=max(counts), acks_at_48=counts[48],
        zero_window_acks=windows.count(0), min_window_bytes=min(windows),
        median_window_bytes=quantile(windows, .5), p95_sack_span_bytes=quantile(spans, .95),
        qualified_stalls=len(stalls), stall_ms_p50=quantile([s[0] for s in stalls], .5),
        fill_to_ack_ms_p50=quantile([s[1] for s in stalls], .5),
        ack_advance_bytes_p50=quantile([s[2] for s in stalls], .5))


def wg(path, until=None, src_port=None):
    for t, proto, total, _, udp in packets(path, until):
        if proto == 17 and len(udp) >= 24 and udp[8:12] == b"\x04\x00\x00\x00":
            if src_port is not None and int.from_bytes(udp[:2], "big") != src_port:
                continue
            key, counter = struct.unpack_from("<IQ", udp, 12)
            yield t, key, counter, total


def receiver_counters(path, src_port=None):
    seen = collections.defaultdict(set)
    for _, key, counter, size in wg(path, src_port=src_port):
        if 1100 <= size <= 1500:
            seen[key].add(counter)
    return seen


def pack(seen):
    output = {}
    for key, counters in seen.items():
        lo = min(counters)
        bits = bytearray((max(counters)-lo)//8+1)
        for c in counters:
            bits[(c-lo)//8] |= 1 << ((c-lo) % 8)
        output[str(key)] = [lo, base64.b64encode(bits).decode()]
    return output


def unpack(data):
    seen = {}
    for key, (lo, encoded) in data.items():
        bits = base64.b64decode(encoded)
        seen[int(key)] = {lo+i*8+j for i,v in enumerate(bits) for j in range(8) if v & (1 << j)}
    return seen


def outer(tx, seen, until=None, start=None, src_port=None, rolling_peak=False):
    # Scope each receiver index separately to handle key rotations. Use the
    # first and last received large counter to trim capture-boundary censoring.
    limits = {k: (min(v), max(v)) for k, v in seen.items() if len(v) >= 100}
    batches = collections.defaultdict(list)
    matched = set()
    oversized = 0
    ten_second = collections.defaultdict(lambda: [0, 0, 0])
    recent = collections.deque()
    recent_bytes = peak_bytes = 0
    for t, key, counter, size in wg(tx, until, src_port):
        if key not in limits or not limits[key][0] <= counter <= limits[key][1]:
            continue
        if rolling_peak:
            # Interface capture timestamps can be slightly out of order across queues.
            now = max(t, recent[-1][0]) if recent else t
            while recent and recent[0][0] <= now - 10_000_000_000:
                recent_bytes -= recent.popleft()[1]
            recent.append((now, size))
            recent_bytes += size
            peak_bytes = max(peak_bytes, recent_bytes)
        if start is not None:
            index = math.floor((t/1e9-start)/10)
            if 0 <= index < 12:
                window = ten_second[index]
                window[0] += size
                if 1100 <= size <= 1500:
                    window[1] += 1
                    window[2] += counter not in seen[key]
        if size > 1500:
            oversized += 1
        if 1100 <= size <= 1500:
            matched.add((key, counter))
            batches[t//1_000_000].append(counter in seen[key])
    if not batches:
        raise ValueError("no matching WireGuard capture interval")
    buckets = collections.defaultdict(lambda: [0, 0])
    sizes = []
    runs = []
    seqs = collections.defaultdict(dict)
    for key, counter in matched:
        seqs[key][counter] = counter in seen[key]
    for stream in seqs.values():
        run = 0
        for _, delivered in sorted(stream.items()):
            if delivered:
                if run:
                    runs.append(run)
                run = 0
            else:
                run += 1
        if run:
            runs.append(run)
    for batch in batches.values():
        n = len(batch)
        sizes.append(n)
        bucket = "1-2" if n <= 2 else "3-5" if n <= 5 else "6+"
        buckets[bucket][0] += n
        buckets[bucket][1] += n-sum(batch)
    result = dict(tx_10s_ipbytes_large_missing=[ten_second[i] for i in range(12)] if start is not None else [],
        large_tx=sum(sizes), large_unmatched_rx=sum(v[1] for v in buckets.values()),
        rx_missing_tx=sum((k, c) not in matched for k in limits for c in seen[k]),
        oversized_tx=oversized, active_ms_p50=quantile(sizes,.5), active_ms_p99=quantile(sizes,.99),
        max_per_ms=max(sizes), batches_tx_missing=dict(buckets),
        missing_run_p95=quantile(runs,.95), missing_run_max=max(runs,default=0))
    if rolling_peak:
        result["peak_rolling_10s_ipbytes"] = peak_bytes
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="mode", required=True)
    i = sub.add_parser("inner")
    i.add_argument("pcap")
    i.add_argument("port", type=int)
    o = sub.add_parser("outer")
    o.add_argument("tx")
    o.add_argument("rx")
    export = sub.add_parser("pack-rx")
    export.add_argument("pcap")
    for command in (export, o):
        command.add_argument("--src-port", type=int, help="match the exit node's observed UDP source port")
    o.add_argument("--rolling-peak", action="store_true", help="also measure the largest sliding 10-second IPv4 byte count")
    o.add_argument("--bitmap", action="store_true", help="rx is JSON from pack-rx")
    o.add_argument("--until", type=int, help="stop after this server Unix second")
    o.add_argument("--start", type=float, help="client launch Unix time for 10-second buckets")
    a = p.parse_args()
    if a.mode == "inner":
        data = inner(a.pcap, a.port)
    elif a.mode == "pack-rx":
        data = pack(receiver_counters(a.pcap, a.src_port))
    else:
        if a.bitmap:
            with open(a.rx) as stream:
                seen = unpack(json.load(stream))
        else:
            seen = receiver_counters(a.rx, a.src_port)
        data = outer(a.tx, seen, a.until, a.start, a.src_port, a.rolling_peak)
    print(json.dumps(data))
