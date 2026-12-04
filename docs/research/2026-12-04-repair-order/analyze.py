"""Join sampled sender decisions to the receiver by sequence interval and cumulative ACK."""
import collections
import csv
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "2026-12-04-windows"))
from analyze_recovery import SEQ_MOD, relation, tcp_flow
from capture_stats import merge, quantile


def decisions(path):
    rows = []
    for line in path.read_text().splitlines():
        if "repair-order port=" in line:
            rows.append({k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)})
    if not rows:
        raise ValueError(f"no sender samples in {path}")
    return rows


def match_receiver(capture, port, rows):
    wanted = collections.defaultdict(list)
    arrivals = collections.Counter()
    responses = {}
    for row in rows:
        wanted[row["seq"], row["size"], row["una"]].append(row)
    ack = pending = None
    ranges = []
    for _, base, kind, event in tcp_flow(capture, port):
        if kind == "data":
            start, end = event
            pending = None
            if ack is None or end <= start:
                continue
            key = ((base + start) % SEQ_MOD, end - start, (base + ack) % SEQ_MOD)
            if key in wanted:
                arrivals[key] += 1
                pending = (key, start, end, relation(ranges, start, end, ack))
            continue
        new_ack, _, blocks = event
        if ack is not None and new_ack < ack:
            pending = None
            continue
        if pending:
            key, start, end, side = pending
            reported = new_ack >= end or any(lo <= start and end <= hi for lo, hi in blocks)
            responses[key] = (side, reported, new_ack > ack)
        pending = None
        if new_ack != ack:
            ranges = [(max(new_ack, a), b) for a, b in ranges if b > new_ack]
        ack = new_ack
        for left, right in blocks:
            if right > max(ack, left):
                merge(ranges, max(ack, left), right)
    tally = collections.Counter()
    for key, (side, reported, advancing) in responses.items():
        if len(wanted[key]) != 1 or arrivals[key] != 1:
            continue
        tally["matched"] += 1
        if wanted[key][0]["first"] != wanted[key][0]["seq"]:
            tally["matched_bypass"] += 1
            if side == "bridge" and reported:
                tally["matched_bypass_bridge_reported"] += 1
        if side in ("head", "bridge"):
            tally[side] += 1
            tally[side + "_reported"] += reported
            tally[side + "_advanced"] += advancing
    return tally


def summarize(root, name):
    def value(suffix):
        return (root / f"{name}.{suffix}").read_text()
    body, outer, inner = (json.loads(value(ext)) for ext in ("json", "outer", "inner"))
    rows = decisions(root / f"{name}.trace")
    assert all(row["port"] == body["port"] for row in rows)
    assert all(row["holes"] >= 1 for row in rows)
    assert [r["sends"] for r in rows] == list(range(1, rows[-1]["sends"] + 1, 127))
    joins = match_receiver(root / f"{name}-inner.pcap", body["port"], rows)
    pressure = [r for r in rows if r["ranges"] >= 48]
    alternatives = [r for r in pressure if r["bridges"] and r["bridge"] != r["first"]]
    cpu0, cpu1, stop = map(float, value("cpu").split())
    proc0, ticks0, ms0 = value("wincpu0").split()
    proc1, ticks1, ms1 = value("wincpu1").split()
    client_cpu = (int(ticks1)-int(ticks0))*.01/(int(ms1)-int(ms0)) if proc0 == proc1 else None
    t0, byte0 = body["samples"][0]
    return {
        "trial": name, "policy": "bridge" if re.search(r"mode=bridge\b", value("trace")) else "oldest",
        "extra_loss_pct": 13 if name.startswith("h") else 0, "samples": len(rows),
        "multiple_holes": sum(r["holes"] > 1 for r in rows),
        "holes_p50": quantile([r["holes"] for r in rows], .5),
        "holes_p90": quantile([r["holes"] for r in rows], .9),
        "pressure_samples": len(pressure),
        "oldest_is_head": sum(r["first"] == r["una"] for r in rows),
        "sampled_bypasses": sum(r["first"] != r["seq"] for r in rows),
        "bridge_alternative": len(alternatives),
        "head_vs_bridge": sum(r["first"] == r["una"] for r in alternatives),
        "alternative_extra_seq_bytes_p50": quantile([(r["bridge"]-r["first"]) % SEQ_MOD for r in alternatives], .5),
        "repairs_at_last_sample": rows[-1]["sends"], "bypasses_at_last_sample": rows[-1]["bypasses"],
        **{key: joins[key] for key in ("matched", "head", "head_advanced", "bridge", "bridge_reported", "matched_bypass", "matched_bypass_bridge_reported")},
        "body_mbps": round(body["mbps"], 3),
        "after_first_10s_mbps": round((body["body_bytes"]-byte0)*8e-6/(body["elapsed"]-t0), 3),
        "service_cpu_pct": round((cpu1-cpu0)*1e-7/(stop-float(value("utc"))), 1),
        "windows_tailscale_cpu_pct": round(client_cpu, 1) if client_cpu is not None else None,
        "outer_large_unseen_pct": round(100*outer["large_unmatched_rx"]/outer["large_tx"], 3),
        "peak_10s_outer_mbps": round(8e-7*max(row[0] for row in outer["tx_10s_ipbytes_large_missing"]), 2),
        "receiver_stalls": inner["qualified_stalls"], "stall_p50_ms": inner["stall_ms_p50"],
        "median_rwnd_bytes": inner["median_window_bytes"], "zero_rwnd": inner["zero_window_acks"],
        "body_bytes": body["body_bytes"], "ttfb_s": round(body["ttfb"], 3),
    }


if __name__ == "__main__":
    root = Path(sys.argv[1])
    writer = None
    for trial in sys.argv[2:]:
        result = summarize(root, trial)
        if writer is None:
            writer = csv.DictWriter(sys.stdout, fieldnames=result, lineterminator="\n")
            writer.writeheader()
        writer.writerow(result)
