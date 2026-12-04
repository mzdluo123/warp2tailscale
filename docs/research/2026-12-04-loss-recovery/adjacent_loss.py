"""Conditional non-arrival of pairs of large WireGuard packets captured at both ends."""
import csv
from pathlib import Path
import sys

docs = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(docs/"2026-12-03-tcp"))
from capture_stats import receiver_counters, wg


def summarize(tx, rx, port):
    seen = receiver_counters(rx, port)
    bounds = {k: (min(v), max(v)) for k, v in seen.items() if len(v) >= 100}
    transmitted = {}
    for _, key, seq, size in wg(tx, src_port=port):
        if key in bounds and bounds[key][0] <= seq <= bounds[key][1] and 1100 <= size <= 1500:
            transmitted.setdefault(key, {})[seq] = seq not in seen[key]
    if not transmitted:
        raise ValueError("no matched counter interval")
    for stride in (1, 4, 16, 64):
        pairs = first = joint = 0
        for stream in transmitted.values():
            for seq, missed in stream.items():
                if seq + stride in stream:
                    pairs += 1
                    first += missed
                    joint += missed and stream[seq + stride]
        if pairs and first:
            yield stride, pairs, first, joint, round(100*first/pairs, 3), round(100*joint/first, 3)


if __name__ == "__main__":
    root = docs.parents[1]/"evidence"
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(["trial", "counter_distance", "eligible_pairs", "first_unseen", "both_unseen",
                  "first_unseen_pct", "second_unseen_given_first_unseen_pct"])
    for trial, folder, tx, port in [
        ("winI", "tcp-2026-12-03", "compensation-tx", 27347),
        ("productionFirst", "tcp-2026-12-04", "productionFirst-tx", 1723),
    ]:
        for row in summarize(root/folder/f"{tx}.pcap.gz", root/folder/f"{trial}-outer.pcap.gz", port):
            out.writerow([trial, *row])
