"""Read a single HTTP body on Windows and report five-second delivery windows."""
import argparse
import http.client
import json
import threading
import time


def measure(host, seconds, warmup, mode):
    conn = http.client.HTTPConnection(host, 44872, timeout=20)
    conn.request("GET", f"/body?mode={mode}")
    response = conn.getresponse()
    if response.status != 200 or int(response.getheader("Content-Length", 0)) != 1 << 30:
        raise ValueError("unexpected test response")
    block_size = 32768
    first = response.read(block_size)
    if first != bytes(i % 251 for i in range(block_size)):
        raise ValueError("unexpected initial body contents")
    conn.sock.settimeout(None)
    total = len(first)
    errors = []

    def receive():
        nonlocal total
        try:
            while chunk := response.read(block_size):
                total += len(chunk)
        except OSError as error:
            errors.append(str(error))

    threading.Thread(target=receive, daemon=True).start()
    time.sleep(warmup)
    epoch = time.time_ns()
    start = time.monotonic()
    points = [total]
    for offset in range(0, seconds, 5):
        deadline = start + min(seconds, offset + 5)
        time.sleep(max(0, deadline - time.monotonic()))
        points.append(total)
    elapsed = time.monotonic() - start
    return dict(epoch=epoch, seconds=elapsed, initial=points[0], body=points[-1],
                mbps=8e-6*(points[-1]-points[0])/elapsed, errors=errors,
                windows=[b-a for a, b in zip(points, points[1:])])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("seconds", type=int)
    parser.add_argument("warmup", type=int)
    parser.add_argument("mode", choices=("base", "pair"))
    args = parser.parse_args()
    if args.seconds <= 0 or args.warmup < 0:
        parser.error("expected positive measurement time and nonnegative warmup")
    print(json.dumps(measure(args.host, args.seconds, args.warmup, args.mode)), flush=True)
