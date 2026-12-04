"""Summarize native Windows runs, including ACKs within each measured GSO interval."""
import csv
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "2026-12-03-tcp"))
from capture_stats import merge, options, packets, quantile


def summarize_acks(path, start, end):
    ranges = []
    stalls = []
    origin = ack = previous = None
    duplicates = max_ranges = at48 = zero = samples = 0
    for t, proto, _, _, tcp in packets(path):
        if t > end:
            break
        if proto != 6 or len(tcp) < 20:
            continue
        src, dst, seq, raw_ack = struct.unpack_from("!HHII", tcp)
        if src == 44872 and tcp[13] & 2:
            origin = seq
        if dst != 44872 or origin is None or tcp[13] & 7 or not tcp[13] & 16:
            continue
        value = (raw_ack-origin) % 2**32
        if ack is not None and value < ack:
            continue
        if value != ack:
            if previous is not None and previous >= start and duplicates >= 3 and t-previous >= 200_000_000:
                stalls.append((t-previous)/1e6)
            ack, previous, duplicates = value, t, 0
            ranges = [(max(ack, a), b) for a, b in ranges if b > ack]
        else:
            duplicates += 1
        sack = dict(options(tcp[20:(tcp[12] >> 4)*4])).get(5, b"")
        for left, right in struct.iter_unpack("!II", sack):
            left = max(ack, (left-origin) % 2**32)
            right = (right-origin) % 2**32
            if left < right:
                merge(ranges, left, right)
        if t >= start:
            samples += 1
            max_ranges = max(max_ranges, len(ranges))
            at48 += len(ranges) == 48
            zero += tcp[14:16] == bytes(2)
    if not samples:
        raise ValueError(f"No receiver ACKs in measured interval of {path}")
    return [samples, max_ranges, at48, zero, len(stalls), quantile(stalls, .9)]


def main(folder):
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow("gso,mode,seed,down_loss_pct,mbps,seconds,zero_5s,budget_waits,partial_samples,acks,max_ranges,acks_at48,zero_rwnd,stalls_200ms,stall_p90_ms".split(","))
    for status in ("win-status", "agg-status"):
        for line in (folder/status).read_text().splitlines():
            name = line.split()[0]
            mode, seed, loss = name.split('-')[-3:]
            path = folder/name
            data = json.loads(path.with_suffix(".json").read_text())
            assert not data["errors"]
            logs = path.with_suffix(".log").read_text()
            def last(key):
                series = re.findall(rf"\b{key}=(\d+)", logs)
                return int(series[-1]) if series else ""
            values = []
            if "epoch" in data:
                start = data["epoch"]
                values = summarize_acks(path.with_suffix(".pcap"), start, start + round(1e9*data["seconds"]))
            out.writerow([int(status == "agg-status"), mode, seed, loss, round(data["mbps"], 3),
                          round(data["seconds"], 3), data["windows"].count(0), last("budget_waits"),
                          last("partial_samples"), *(values or [""]*6)])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
