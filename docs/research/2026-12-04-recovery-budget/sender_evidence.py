"""Same-clock lower bounds from sender trace samples, without assuming symmetric RTT."""
import bisect
import csv
import gzip
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/"2026-12-04-windows"))
from analyze_recovery import TRACE_RECORD
from capture_stats import quantile


def inspect(path):
    with gzip.open(path, "rb") as f:
        events = list(TRACE_RECORD.iter_unpack(f.read()))
    origin = next(s for t,s,n,a,h,k,attempt,_,rtt in events if k == 2 and attempt == 1)
    relative = lambda v: (v-origin) % 2**32
    first = sorted((relative(s), relative(s)+n, t) for t,s,n,a,h,k,attempt,_,rtt in events if k==2 and attempt==1)
    starts = [s for s,e,t in first]
    assert all(first[i][1] <= first[i+1][0] for i in range(len(first)-1))
    wait = []
    head = primary = seen = None
    sends = remarked = proof = 0
    for t,s,n,a,h,k,attempt,ranges,rtt in events:
        if a != head:
            head, primary, seen = a, None, None
        if primary is not None and h != a and ranges:
            right = relative(h)-1
            i = bisect.bisect_right(starts, right)-1
            if i >= 0 and right < first[i][1] and first[i][2] > primary and seen is None:
                seen = t
                proof += 1
        if s != a:
            continue
        if k == 1 and primary is not None:
            remarked += 1
            if seen is not None:
                wait.append((t-seen)/1000)
            primary = seen = None
        elif k == 2 and attempt >= 2:
            sends += 1
            primary, seen = t,None
    return [sends, proof, remarked, len(wait), quantile(wait,.5), quantile(wait,.9)]


writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["flow","head_repairs","later_send_sack_evidence","remarked","remarked_with_evidence","observed_wait_p50_ms","observed_wait_p90_ms"])
for name in ["base","stBase"]:
    writer.writerow([name,*inspect(here.parents[2]/"evidence/tcp-2026-12-04"/f"{name}.trace.gz")])
