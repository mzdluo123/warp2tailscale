"""Count newly reported bytes on nonadvancing ACKs inside completed head stalls."""
import bisect
import csv
import json
import sys
from pathlib import Path

docs = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(docs / "2026-12-04-windows"))
from analyze_recovery import tcp_flow
from capture_stats import merge, quantile


def inspect(path, port):
    ack = None
    ranges = []
    stalls = []
    for t, _, kind, values in tcp_flow(path, port):
        if kind == "data":
            lo, hi = values
            if ack is not None and lo <= ack < hi:
                filled = True
            continue
        current, _, blocks = values
        if ack is not None and current < ack:
            continue
        advanced = ack is None or current > ack
        if advanced:
            if ack is not None and t-start >= 200_000 and filled and repeats+fresh >= 3:
                stalls.append((repeats, fresh, (t-last_progress)/1000))
            ack, start, last_progress, filled = current, t, t, False
            repeats = fresh = 0
            ranges[:] = [(max(l, ack), r) for l, r in ranges if r > ack]
        reported = False
        for left, r in blocks:
            l = max(ack, left)
            if r <= l:
                continue
            i = bisect.bisect_right(ranges, (l, 2**33))-1
            if i < 0 or ranges[i][1] < r:
                reported = True
                merge(ranges, l, r)
        if not advanced:
            if reported:
                fresh += 1
                last_progress = t
            else:
                repeats += 1
    return [len(stalls), sum(s[0] for s in stalls), sum(s[1] for s in stalls),
            sum(s[0] > s[1] for s in stalls), sum(s[1] == 0 for s in stalls),
            quantile([round(s[2], 2) for s in stalls], .5)]


if __name__ == "__main__":
    root = docs.parents[1] / "evidence"
    old = json.loads((docs / "2026-12-03-tcp/trials.json").read_text())
    latest = list(csv.DictReader((docs / "2026-12-04-windows/trials.csv").open()))
    trials = [(r["name"], r["source_port"], "03") for r in old if r["name"] in ("winI","winJ","winK","winL")]
    trials += [(r["trial"], int(r["client_tcp_port"]), "04") for r in latest if r["trial"] in
               ("productionFirst","productionRestart","portA1","portB1","portB2","portA2")]
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["trial","stalls","unchanged_acks","new_sack_acks","majority_unchanged_stalls","no_new_sack_stalls","last_progress_to_advance_p50_ms"])
    for name, port, day in trials:
        writer.writerow([name, *inspect(root/f"tcp-2026-12-{day}"/f"{name}-inner.pcap.gz",port)])
