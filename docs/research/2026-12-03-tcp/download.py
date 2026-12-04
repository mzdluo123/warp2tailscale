"""One verified HTTPS body over an explicitly selected HTTP CONNECT proxy."""
import argparse
import base64
import ctypes
import http.client
import json
import math
import os
import socket
import ssl
import threading
import time


def receiver_stats(sock):
    """Try IPv4 TCP ESTATS Rec on the connected Windows socket."""
    if os.name != "nt":
        return {"available": False}
    iphlp = ctypes.windll.iphlpapi
    local, remote = sock.getsockname(), sock.getpeername()
    row = (ctypes.c_uint32 * 5)(
        5, int.from_bytes(socket.inet_aton(local[0]), "little"), socket.htons(local[1]),
        int.from_bytes(socket.inet_aton(remote[0]), "little"), socket.htons(remote[1]),
    )
    enabled = ctypes.c_ubyte(1)
    rc = iphlp.SetPerTcpConnectionEStats(ctypes.byref(row), 5, ctypes.byref(enabled), 0, 1, 0)
    class Rec(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint32) for name in (
            "rwin", "maxwin", "minwin", "limit", "episodes", "dups", "ce", "ecn",
            "nonces", "span", "maxspan")] + [
                ("app", ctypes.c_size_t), ("maxapp", ctypes.c_size_t), ("scale", ctypes.c_ubyte)]
    data = Rec()
    collecting = ctypes.c_ubyte()
    read = iphlp.GetPerTcpConnectionEStats(ctypes.byref(row), 5, ctypes.byref(collecting),
        0, 1, None, 0, 0, ctypes.byref(data), 0, ctypes.sizeof(data))
    result = {"enable_status": rc, "read_status": read, "available": not read and bool(collecting.value)}
    if result["available"]:
        result.update(window=data.rwin, span=data.span)
    return result


def main():
    p = argparse.ArgumentParser()
    for key in ("proxy", "origin_ip", "origin_host", "path", "user", "target"):
        p.add_argument(key)
    p.add_argument("--seconds", type=float, default=125)
    a = p.parse_args()
    if not math.isfinite(a.seconds) or a.seconds <= 0:
        p.error("--seconds must be positive and finite")
    ctx = ssl.create_default_context()
    start = time.monotonic()
    cpu = time.process_time()
    host, port = a.proxy.rsplit(":", 1)
    password = a.target if a.target.lower() == "bbr" else f"{a.target}@2"
    token = base64.b64encode(f"{a.user}:{password}".encode()).decode()
    with socket.create_connection((host, int(port)), timeout=30) as sock:
        port = sock.getsockname()[1]
        stats = receiver_stats(sock)
        authority = a.origin_ip + ":443"
        sock.sendall((f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
                      f"Proxy-Authorization: Basic {token}\r\n\r\n").encode())
        with http.client.HTTPResponse(sock) as proxy:
            proxy.begin()
            if proxy.status != 200:
                raise ValueError(f"CONNECT {proxy.status}")
        with ctx.wrap_socket(sock, server_hostname=a.origin_host) as tls:
            tls.sendall((f"GET {a.path} HTTP/1.1\r\nHost: {a.origin_host}\r\n"
                         "Accept-Encoding: identity\r\nConnection: close\r\n\r\n").encode())
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                if (response.status != 200 or response.chunked or response.length is None
                        or response.getheader("Content-Encoding") not in (None, "identity")):
                    raise ValueError(f"unexpected origin response {response.status}")
                ttfb = time.monotonic() - start
                # Sample wall time even when TCP has no in-order data for
                # longer than a reporting interval. Only the reader touches fp.
                samples = []
                total = 0
                errors = []
                finished = threading.Event()
                lock = threading.Lock()
                tls.settimeout(None)

                def receive():
                    nonlocal total
                    try:
                        while True:
                            block = response.read1(256 * 1024)
                            if not block:
                                break
                            with lock:
                                total += len(block)
                    except OSError as exc:
                        errors.append(exc)
                    finally:
                        finished.set()

                reader = threading.Thread(target=receive)
                reader.start()
                try:
                    for deadline in range(10, math.ceil(a.seconds) + 10, 10):
                        deadline = min(deadline, a.seconds)
                        if finished.wait(max(0, start+deadline-time.monotonic())):
                            raise RuntimeError("connection closed before deadline") from (
                                errors[0] if errors else None)
                        with lock:
                            elapsed = time.monotonic() - start
                            measured_bytes = total
                        samples.append([round(elapsed, 4), measured_bytes])
                        if deadline == a.seconds:
                            break
                finally:
                    if stats["available"]:
                        stats["last"] = receiver_stats(tls)
                    try:
                        tls.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    reader.join()
    print(json.dumps(dict(port=port, elapsed=elapsed, ttfb=ttfb, body_bytes=measured_bytes,
        mbps=measured_bytes*8e-6/elapsed, python_cpu_seconds=time.process_time()-cpu,
        estats=stats, samples=samples)), flush=True)


if __name__ == "__main__":
    main()
