"""Isolated origin and client for bench-tailscale-download.sh W2_KERNEL_SMOKE."""
import http.client
import ipaddress
import socket
import struct
import subprocess
import sys
import threading

ORIGINS = ("11.0.0.1", "2001:4860:ffff::1")
QUESTION = b"\x06origin\x04test\0"


def answer(q):
    addr = ipaddress.ip_address(ORIGINS[q[-4:-2] == b"\0\x1c"]).packed
    return (q[:2] + bytes.fromhex("8180 0001 0001 0000 0000") + q[12:] +
            b"\xc0\x0c" + q[-4:] + struct.pack("!IH", 30, len(addr)) + addr)


def dns(c):
    with c, c.makefile("rb") as f:
        while header := f.read(2):
            r = answer(f.read(int.from_bytes(header, "big")))
            c.sendall(struct.pack("!H", len(r)) + r)


def datagrams(s, port):
    while True:
        data, remote = s.recvfrom(65535)
        s.sendto(answer(data) if port == 53 else data, remote)


def origin():
    for family, host in zip((socket.AF_INET, socket.AF_INET6), ORIGINS):
        for port in (53, 9090):
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.bind((host, port))
            threading.Thread(target=datagrams, args=(sock, port), daemon=True).start()
    with socket.create_server((ORIGINS[0], 53)) as listener:
        while True:
            threading.Thread(target=dns, args=(listener.accept()[0],), daemon=True).start()


def check_answer(q, reply):
    # A cached response has a smaller TTL than the original.
    offset = len(q) + 6
    ttl = int.from_bytes(reply[offset:offset+4], "big")
    assert 0 < ttl <= 30
    assert reply[:offset] + struct.pack("!I", 30) + reply[offset+4:] == answer(q)


def check(node, host):
    ip = ipaddress.ip_address(host)
    family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    q = bytes.fromhex("1234 0100 0001 0000 0000 0000") + QUESTION
    q += struct.pack("!HH", 1 if ip.version == 4 else 28, 1)
    for port in (9090, 53):
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.connect((host, port))
            for _ in range(3):
                udp.send(q)
                assert udp.recv(4096) == (q if port == 9090 else answer(q))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns_proxy:
        dns_proxy.connect(("100.100.100.100", 53))
        dns_proxy.send(q)
        check_answer(q, dns_proxy.recv(4096))
    print(host, "UDP + DNS + client DNS OK")
    for addr in (host, node):
        subprocess.run(["ping", "-n", "-c1", "-W3", addr], check=True)
    # No host owns this address. A local auto-reply would mask a failed probe.
    absent = str(ip + 1)
    result = subprocess.run(["ping", "-n", "-c1", "-W1", absent], stdout=subprocess.DEVNULL)
    assert result.returncode == 1, absent
    c = http.client.HTTPConnection(node, 52525)
    c.request("POST", "/dns-query", q, {"Content-Type": "application/dns-message"})
    r = c.getresponse()
    reply = r.read()
    assert r.status == 200
    check_answer(q, reply)
    c.close()
    print(node, "PeerAPI DNS OK")
    authority = node if ip.version == 4 else f"[{node}]"
    for proxy, flags in (("http", []), ("http", ["--proxytunnel"]), ("socks5h", [])):
        data = subprocess.check_output(["curl", "-fsS", "--max-time", "8", "--noproxy", "",
                                        *flags, "-x", f"{proxy}://{authority}:1080",
                                        "http://origin.test:8080/probe"])
        assert data == b"warpbench-origin"
        print(node, proxy, flags, "OK")
    with socket.create_connection((node, 1080)) as c, socket.socket(family, socket.SOCK_DGRAM) as udp:
        c.sendall(bytes.fromhex("050100"))
        assert c.recv(2, socket.MSG_WAITALL) == b"\x05\0"
        c.sendall(bytes.fromhex("05030001 00000000 0000"))
        head = c.recv(4, socket.MSG_WAITALL)
        assert head[:3] == b"\x05\0\0", head
        bind = c.recv(6 if head[3] == 1 else 18, socket.MSG_WAITALL)
        udp.connect((node, int.from_bytes(bind[-2:], "big")))
        packet = bytes([0, 0, 0, head[3]]) + ip.packed + struct.pack("!H", 9090) + q
        udp.send(packet)
        assert udp.recv(4096) == packet
        print(node, "SOCKS5 UDP OK")


if sys.argv[1] == "origin":
    origin()
else:
    socket.setdefaulttimeout(6)
    for node, host in zip(sys.argv[1:], ORIGINS):
        check(node, host)
