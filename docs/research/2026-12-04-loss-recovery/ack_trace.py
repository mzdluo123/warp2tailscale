"""Count DSACKs and cumulative ACKs that advance into a previously reported SACK range."""
import csv
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "2026-12-03-tcp"))
from capture_stats import merge, options, packets


def summarize(path, port):
    base = ack = None
    ranges = []
    reports = advances = inside = acks = older_reports = max_lag = 0
    for _, proto, _, _, packet in packets(path):
        if proto != 6 or len(packet) < 20:
            continue
        src, dst, seq, raw_ack = struct.unpack_from("!HHII", packet)
        flags = packet[13]
        if (src, dst) == (1080, port) and flags & 2:
            base = seq
        if (src, dst) != (port, 1080) or base is None or flags & 7 or not flags & 16:
            continue
        acks += 1
        current = (raw_ack - base) % 2**32
        # Each measured response fits within one TCP sequence space.
        if ack is None or current > ack:
            advances += 1
            while ranges and ranges[0][1] <= current:
                ranges.pop(0)
            if ranges and ranges[0][0] <= current < ranges[0][1]:
                inside += 1
            ack = current
        raw = dict(options(packet[20:4*(packet[12] >> 4)])).get(5, b"")
        blocks = [((lo-base) % 2**32, (hi-base) % 2**32)
                  for lo, hi in struct.iter_unpack("!II", raw)]
        if blocks:
            lo, hi = blocks[0]
            if hi <= current or (len(blocks) > 1 and blocks[1][0] <= lo < hi <= blocks[1][1]):
                reports += 1
                if hi <= current:
                    lag = current-lo
                    max_lag = max(max_lag, lag)
                    older_reports += lag > 256*1024
        for lo, hi in blocks:
            if ack < lo < hi:
                merge(ranges, lo, hi)
    return acks, reports, advances, inside, older_reports, max_lag


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["trial", "acks", "dsack_reports", "cumulative_advances_including_first",
                     "advances_into_known_sack", "dsacks_start_over_256kib_behind_ack",
                     "max_dsack_start_lag_bytes"])
    for name in sys.argv[2:]:
        port = json.loads((folder / f"{name}.json").read_text())["port"]
        writer.writerow([name, *summarize(folder / f"{name}-inner.pcap", port)])
