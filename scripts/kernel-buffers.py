"""Sample the exit's two TCP legs and local pipes during a download benchmark."""

import array
import fcntl
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import termios
import time


proc = Path('/proc') / sys.argv[1]
end = float(sys.argv[2])


def namespaces():
    # The kernel exit keeps one thread in the private WireGuard namespace.
    found = {}
    for task in (proc / 'task').iterdir():
        try:
            devices = (task / 'net/dev').read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        for device in ('wan', 'wg0'):
            if f'{device}:' in devices and device not in found:
                found[device] = os.open(task / 'ns/net', os.O_RDONLY)
    return found['wan'], found['wg0']


def sockets(ns, port):
    # Origin sockets are dialed in the host namespace. Transparent sockets
    # keep the original destination as their local address inside wg0.
    out = subprocess.check_output([
        'nsenter', f'--net=/proc/{os.getpid()}/fd/{ns}', 'ss', '-HntOmi',
        'state', 'established', port, '=', ':8080',
    ], text=True)
    rx = tx = credit = queued = unsent = 0
    lines = out.splitlines()
    for line in lines:
        # r and w are charged skb memory. t can overlap w, rb/tb are limits,
        # and f is precharged credit, not queued payload.
        memory = re.search(r'skmem:\(([^)]+)\)', line)
        if not memory:
            raise RuntimeError(f'missing socket memory: {line}')
        m = {k: int(v) for k, v in re.findall(r'([a-z]+)(-?\d+)', memory[1])}
        rx += m['r']
        tx += m['w']
        credit += m['f']
        queued += sum(map(int, line.split()[:2]))
        pending = re.search(r'notsent:(\d+)', line)
        if pending:
            unsent += int(pending[1])
    return len(lines), rx, tx, credit, queued, unsent


def pipes():
    # Inspect each anonymous pipe once, without consuming bytes. The relay
    # can return or close a pipe concurrently with this snapshot.
    seen = set()
    used = capacity = 0
    for entry in (proc / 'fd').iterdir():
        try:
            name = os.readlink(entry)
            if not name.startswith('pipe:[') or name in seen:
                continue
            fd = os.open(entry, os.O_RDONLY | os.O_NONBLOCK)
        except FileNotFoundError:
            continue
        try:
            if os.fstat(fd).st_ino != int(name[6:-1]):
                continue
            seen.add(name)
            size = array.array('i', [0])
            fcntl.ioctl(fd, termios.FIONREAD, size)
            used += size[0]
            capacity += fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ)
        finally:
            os.close(fd)
    return used, capacity


host, private = namespaces()
samples = []
while time.monotonic() < end:
    started = time.monotonic()
    a, ar, aw, af, aq, _ = sockets(host, 'dport')
    b, br, bw, bf, bq, unsent = sockets(private, 'sport')
    used, capacity = pipes()
    rss = int(re.search(r'VmRSS:\s+(\d+)', (proc / 'status').read_text())[1]) * 1024
    samples.append(dict(origin=a, peer=b, tcp=ar+aw+br+bw, origin_rx=ar, peer_tx=bw,
                        credit=af+bf, queues=aq+bq, unsent=unsent, pipe_data=used,
                        pipe_capacity=capacity, rss=rss))
    time.sleep(max(0, min(end, started + 0.5) - time.monotonic()))

print(f'Exit buffers ({len(samples)} samples, mean/peak MiB unless noted):')
for name in samples[0]:
    values = [s[name] for s in samples]
    if name in ('origin', 'peer'):
        print(f'  {name} sockets min/max: {min(values)}/{max(values)}')
        if max(values) == 0:
            raise SystemExit(f'No {name} TCP sockets sampled')
    else:
        print(f'  {name}: {statistics.mean(values)/2**20:.3f}/{max(values)/2**20:.3f}')
