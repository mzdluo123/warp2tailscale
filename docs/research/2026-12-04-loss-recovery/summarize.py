"""Export completed single-connection runs with matching server policy and loss counters."""
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys


def summarize(folder, name):
    def read(ext):
        return (folder/f"{name}.{ext}").read_text().strip()
    body = json.loads(read("json"))
    records = read("mode")
    port = body["port"]
    mode, stress = re.search(rf"recovery study mode=(\w+) stress=(\w+) port={port}\b", records).groups()
    copies = [int(v) for v in re.findall(rf"delivery-study port={port} mode={mode} extra_copies=(\d+)", records)]
    injected = re.search(rf"gap study port={port} attempted=(\d+) injected_losses=(\d+)", records)
    total, lost = map(int, injected.groups()) if injected else (0,0)
    if (stress == "true") != bool(total):
        raise ValueError(f"{name}: incomplete loss counters")
    t0, byte0 = body["samples"][0]
    path = re.search(r"via [0-9.]+:(\d+) in ([0-9.]+)ms", read("prepath"))
    row = dict(trial=name, start_utc=datetime.fromtimestamp(float(read("utc")), timezone.utc).isoformat(timespec="seconds"),
               policy=mode, injected_loss_enabled=stress, direct_udp_port=int(path[1]),
               direct_ping_ms=float(path[2]), seconds=round(body["elapsed"],2), body_mbps=round(body["mbps"],3),
               after_first_10s_mbps=round((body["body_bytes"]-byte0)*8e-6/(body["elapsed"]-t0),3),
               body_bytes=body["body_bytes"], injected_pct=round(100*lost/total,3) if total else 0,
               copy_segments=max(copies) if copies else None)
    diagnostic = re.findall(rf"delivery-study port={port} mode={mode} .*?expected_dsack=(\d+) max_reo_ms=(\d+)", records)
    if diagnostic:
        row["dsack_matching_copied_bytes"] = max(int(x) for x, _ in diagnostic)
        row["max_rack_reordering_ms"] = max(int(x) for _, x in diagnostic)
    if (folder/f"{name}.outer").exists():
        inner, outer = (json.loads(read(ext)) for ext in ("inner","outer"))
        cpu0,cpu1,end = map(float,read("cpu").split())
        id0,ticks0,ms0 = read("wincpu0").split()
        id1,ticks1,ms1 = read("wincpu1").split()
        row.update(service_cpu_pct=round((cpu1-cpu0)*1e-7/(end-float(read("utc"))),2),
                   windows_tailscale_cpu_pct=round((int(ticks1)-int(ticks0))*.01/(int(ms1)-int(ms0)),2) if id0==id1 else None,
                   outer_large_unseen_pct=round(100*outer["large_unmatched_rx"]/outer["large_tx"],3),
                   peak_10s_outer_mbps=round(8e-7*max(b[0] for b in outer["tx_10s_ipbytes_large_missing"]),2),
                   max_ranges=inner["max_ranges"], acks_at_48=inner["acks_at_48"],
                   ack_count=inner["acks"], median_rwnd_bytes=inner["median_window_bytes"],
                   tcp_payload=inner["tcp_payload"], repeated_payload=inner["repeated_payload"],
                   stall_p50_ms=inner["stall_ms_p50"])
    return row


if __name__ == "__main__":
    rows = [summarize(Path(sys.argv[1]), n) for n in sys.argv[2:]]
    fields = list(dict.fromkeys(k for r in rows for k in r))
    writer = csv.DictWriter(sys.stdout, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
