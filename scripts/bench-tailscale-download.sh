#!/usr/bin/env bash
# Run a local Linux stock-client download through a per-datagram WAN emulator.
# W2_WARP_BIN_DIR selects the full-exit benchmark (w2-exit and w2-peer).
# W2_KERNEL_SMOKE=1 uses cmd/exitnode as W2_KERNEL_EXIT and tests dual-stack services instead of throughput.
# W2_KERNEL_EXIT selects the experimental kernel binary (direct full exit only).
# W2_KERNEL_IO_URING=true requires active io_uring splice in kernel smoke and download runs.
# W2_KERNEL_BUFFERS=1 samples both TCP legs and pipe backlog in kernel downloads.
# W2_BENCH_CONFIG selects a local template for congestion and TCP settings.
# W2_EGRESS selects warp/direct. W2_BRUTAL_MBPS selects a per-peer target.
# W2_ONE_WAY_MS and W2_LOSS_PERCENT apply to both WAN directions.
# W2_DOWN_LOSS_PERCENT and W2_UP_LOSS_PERCENT override loss per direction.
# W2_MIN_MBPS gates mean application goodput after warmup.
# W2_MIN_INTERVAL_MBPS gates the slowest measured interval (up to 10 seconds).
# W2_MAX_PROCS and W2_RECEIVE_BYTES configure the full exit process.
# W2_NETEM=off skips netem for kernels without it (no added delay or loss,
# DERP limits via nftables); W2_NFT_LOSS_PERMILLE then drops forwarded UDP at
# random in both directions. W2_WARMUP sets the seconds before measuring.
# W2_ORIGIN_TXQUEUE sets the simulated gateway's TUN queue (default 500).
# W2_CPUPROFILE writes an exit CPU profile (exitbench builds of w2-exit),
# timed by W2_CPUPROFILE_DELAY and W2_CPUPROFILE_SECONDS.
set -euo pipefail
if (( $# < 5 || $# > 7 )); then
  echo "Usage: $0 EXITBENCH_BINARY TAILSCALE_BINARY_DIR SERVER_CPU SEND_BYTES STREAMS [SEED [SECONDS]]" >&2
  exit 2
fi
io_uring=${W2_KERNEL_IO_URING:-false}
[[ $io_uring =~ ^(true|false)$ ]] || exit 2
if [[ $io_uring == true && -z ${W2_KERNEL_EXIT:-} ]]; then
  echo "W2_KERNEL_IO_URING=true requires W2_KERNEL_EXIT" >&2
  exit 2
fi
if [[ ${W2_DOWNLOAD_NETNS:-} != 1 ]]; then
  exec sudo unshare --net --mount --fork --kill-child env W2_DOWNLOAD_NETNS=1 \
    W2_KERNEL_IO_URING="$io_uring" W2_KERNEL_BUFFERS="${W2_KERNEL_BUFFERS:-}" \
    W2_KERNEL_ROTATE="${W2_KERNEL_ROTATE:-false}" W2_KERNEL_NAT="${W2_KERNEL_NAT:-false}" \
    W2_KERNEL_SMOKE="${W2_KERNEL_SMOKE:-}" W2_KERNEL_EXIT="${W2_KERNEL_EXIT:-}" W2_BENCH_CONFIG="${W2_BENCH_CONFIG:-}" \
    W2_EGRESS="${W2_EGRESS:-warp}" W2_BRUTAL_MBPS="${W2_BRUTAL_MBPS:-}" \
    W2_ONE_WAY_MS="${W2_ONE_WAY_MS:-90}" W2_LOSS_PERCENT="${W2_LOSS_PERCENT:-5}" \
    W2_DOWN_LOSS_PERCENT="${W2_DOWN_LOSS_PERCENT:-}" W2_UP_LOSS_PERCENT="${W2_UP_LOSS_PERCENT:-}" \
    W2_MAX_PROCS="${W2_MAX_PROCS:-1}" W2_MIN_MBPS="${W2_MIN_MBPS:-0}" \
    W2_MIN_INTERVAL_MBPS="${W2_MIN_INTERVAL_MBPS:-0}" \
    W2_RECEIVE_BYTES="${W2_RECEIVE_BYTES:-4194304}" W2_WARP_BIN_DIR="${W2_WARP_BIN_DIR:-}" \
    W2_NETEM="${W2_NETEM:-on}" W2_NFT_LOSS_PERMILLE="${W2_NFT_LOSS_PERMILLE:-}" W2_WARMUP="${W2_WARMUP:-18}" \
    W2_ORIGIN_TXQUEUE="${W2_ORIGIN_TXQUEUE:-500}" W2_CPUPROFILE="${W2_CPUPROFILE:-}" \
    W2_CPUPROFILE_DELAY="${W2_CPUPROFILE_DELAY:-}" W2_CPUPROFILE_SECONDS="${W2_CPUPROFILE_SECONDS:-}" bash "$0" "$@"
fi
if [[ $(ip -o link show | wc -l) -ne 1 ]] || ! ip link show lo >/dev/null; then
  echo "Expected a fresh network namespace with loopback only" >&2
  exit 1
fi
server_bin=$(realpath "$1")
client_bin=$(realpath "$2")
cpu=$3
buffer=$4
flows=$5
seed=${6:-49}
seconds=${7:-30}
[[ -x $server_bin && -x $client_bin/tailscaled && -x $client_bin/tailscale ]]
[[ $cpu =~ ^[0-9]+([-,][0-9]+)*$ && $buffer =~ ^[0-9]+$ && $flows =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ && $seconds =~ ^[0-9]+$ ]]
(( buffer >= 4096 && buffer <= 67108864 && flows >= 1 && flows <= 512 && seconds >= 10 && seconds <= 180 ))
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy TS_DEBUG_DISABLE_UDP_GSO
export NO_PROXY='*' TS_NO_LOGS_NO_SUPPORT=true

work=$(mktemp -d)
cleanup() {
  if (( $? != 0 )); then
    for log in "$work"/*.log; do
      if [[ -f $log ]]; then tail -n 12 "$log" >&2 || true; fi
    done
  fi
  touch "$work/done"
  if [[ -n ${client_pid:-} ]]; then kill "$client_pid" 2>/dev/null || true; fi
  if [[ -n ${server_pid:-} ]]; then kill "$server_pid" 2>/dev/null || true; fi
  for pid in ${fixture_pid:-} ${gateway_pid:-} ${control_pid:-}; do kill "$pid" 2>/dev/null || true; done
  if [[ -n ${W2_KERNEL_EXIT:-} && -n ${client_pid:-} ]]; then
    # The direct-only peer has no DERP fallback during client shutdown.
    for ((i=0; i<20; i++)); do kill -0 "$client_pid" 2>/dev/null || break; sleep .1; done
    kill -KILL "$client_pid" 2>/dev/null || true
  fi
  wait || true
  rm -rf "$work"
}
trap cleanup EXIT
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
ip netns add client
ip netns add router
ip link add wan type veth peer name west netns router
ip -n router link add east type veth peer name wan netns client
ip addr add 192.0.2.1/30 dev wan
ip -n router addr add 192.0.2.2/30 dev west
ip -n router addr add 198.51.100.1/30 dev east
ip -n client addr add 198.51.100.2/30 dev wan
ip link set lo up
ip link set wan up
ip -n client link set lo up
ip -n client link set wan up
ip -n router link set lo up
ip -n router link set west up
ip -n router link set east up
ip route add default via 192.0.2.2
ip -n client route add default via 198.51.100.1
router=(ip netns exec router)
client=(ip netns exec client)
"${router[@]}" sysctl -qw net.ipv4.ip_forward=1
# Segment on each host before packets reach the router's loss sampler.
ethtool -K wan tx-udp-segmentation off
"${client[@]}" ethtool -K wan tx-udp-segmentation off
netem=1
[[ ${W2_NETEM:-on} == off ]] && netem=0
# Without netem, filter in nftables. "fwd" is an nftables keyword.
nft_chain() { "${router[@]}" nft -f - <<<"table inet $1 { chain $2 { type filter hook forward priority 0; }; }"; }
if (( netem )); then
  for dev in east west; do
    loss=${W2_DOWN_LOSS_PERCENT:-${W2_LOSS_PERCENT:-5}}
    if [[ $dev == west ]]; then loss=${W2_UP_LOSS_PERCENT:-${W2_LOSS_PERCENT:-5}}; fi
    "${router[@]}" ethtool -K "$dev" gro off
    "${router[@]}" tc qdisc add dev "$dev" root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    "${router[@]}" tc qdisc add dev "$dev" parent 1:3 handle 30: netem delay "${W2_ONE_WAY_MS:-90}ms" loss random "${loss}%" rate 1gbit limit 24000 seed "$seed"
    "${router[@]}" tc filter add dev "$dev" parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff flowid 1:3
    seed=$((seed+1))
  done
elif [[ -n ${W2_NFT_LOSS_PERMILLE:-} ]]; then
  [[ $W2_NFT_LOSS_PERMILLE =~ ^[0-9]+$ ]] && (( W2_NFT_LOSS_PERMILLE <= 1000 )) || exit 2
  nft_chain wanloss randomdrop
  "${router[@]}" nft add rule inet wanloss randomdrop meta l4proto udp numgen random mod 1000 lt "$W2_NFT_LOSS_PERMILLE" drop
fi

target=""
if [[ ${W2_KERNEL_SMOKE:-} == 1 ]]; then
  [[ -n ${W2_KERNEL_EXIT:-} && -d /proc/sys/net/ipv6 ]] || exit 2
fi
if [[ -n ${W2_KERNEL_EXIT:-} ]]; then
  [[ -x $W2_KERNEL_EXIT && -n ${W2_WARP_BIN_DIR:-} && ${W2_EGRESS:-warp} == direct && -z ${W2_BRUTAL_MBPS:-} ]] || exit 2
fi
if [[ -n ${W2_WARP_BIN_DIR:-} ]]; then
  mode=${W2_EGRESS:-warp}
  [[ $mode == warp || $mode == direct ]] || exit 2
  [[ -x $W2_WARP_BIN_DIR/w2-peer && ( -x $W2_WARP_BIN_DIR/w2-exit || -n ${W2_KERNEL_EXIT:-} ) ]]
  receive=${W2_RECEIVE_BYTES:-4194304}
  [[ $receive =~ ^[0-9]+$ ]] && (( receive >= 4096 && receive <= 67108864 )) || exit 2
  # The client cannot route directly to this isolated HTTP origin.
  ip netns add gateway
  gateway=(ip netns exec gateway)
  ip link add warp0 type veth peer name outer0 netns gateway
  ip addr add 10.8.0.1/30 dev warp0
  ip link set warp0 up
  ip -n gateway addr add 10.8.0.2/30 dev outer0
  ip -n gateway link set outer0 up
  ip -n gateway link set lo up
  "${gateway[@]}" ip tuntap add mode tun dev origin0
  ip -n gateway addr add 11.0.0.1/32 dev origin0
  ip -n gateway link set origin0 mtu 1280 txqueuelen "${W2_ORIGIN_TXQUEUE:-500}" up
  ip -n gateway route add 172.16.0.2/32 dev origin0
  # Public-shaped origin addresses exist only inside these namespaces.
  [[ ! -d /proc/sys/net/ipv6 ]] || ip -n gateway -6 addr add 2001:4860:ffff::1/128 dev origin0 nodad
  [[ ! -d /proc/sys/net/ipv6 ]] || ip -n gateway -6 route add fd00::2/128 dev origin0
  if [[ $mode == direct ]]; then
    sysctl -qw net.ipv4.ping_group_range="0 0"  # exit process runs as root in this namespace
    ip route add 11.0.0.1/32 via 10.8.0.2
    [[ ! -d /proc/sys/net/ipv6 ]] || ip -6 addr add fd08::1/64 dev warp0 nodad
    [[ ! -d /proc/sys/net/ipv6 ]] || ip -n gateway -6 addr add fd08::2/64 dev outer0 nodad
    [[ ! -d /proc/sys/net/ipv6 ]] || ip -6 route add 2001:4860:ffff::1/128 via fd08::2
  fi
  for role in client gateway; do
    openssl ecparam -name prime256v1 -genkey -noout -out "$work/$role.key"
  done
  openssl req -new -x509 -key "$work/gateway.key" -subj /CN=warpbench -days 1 -out "$work/gateway.crt"
  python3 - "$work" <<'CONFIG'
import base64, json, os, subprocess, sys
from pathlib import Path
d = Path(sys.argv[1])
def ec(role, *args):
    return subprocess.check_output(["openssl", "ec", "-in", d / (role + ".key"), *args], stderr=subprocess.DEVNULL)
os.umask(0o077)
(d / "warp.json").write_text(json.dumps(dict(private_key=base64.b64encode(ec("client", "-outform", "DER")).decode(),
    endpoint_pub_key=ec("gateway", "-pubout").decode(), endpoint_v4="10.8.0.2", ipv4="172.16.0.2", ipv6="fd00::2")))
CONFIG
  "${gateway[@]}" "$W2_WARP_BIN_DIR/w2-peer" "$work/gateway.crt" "$work/gateway.key" >"$work/gateway.log" 2>&1 &
  gateway_pid=$!
  TMPDIR="$work" "$server_bin" -test.run '^TestDownloadControl$' -test.v -exitbench-download-dir="$work" >"$work/control.log" 2>&1 &
  control_pid=$!
  for ((i=0; i<100; i++)); do [[ -f $work/control ]] && break; sleep .1; done
  [[ -s $work/control ]]
  if [[ ${W2_KERNEL_SMOKE:-} == 1 ]]; then
    [[ ${W2_KERNEL_NAT:-false} =~ ^(true|false)$ ]] || exit 2
    if [[ ${W2_KERNEL_NAT:-false} == true ]]; then
      # Isolated benchmark namespace only. Disable host ping sockets to catch fallback.
      sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.ping_group_range="65534 65534"
    fi
    fixture="$(dirname "$0")/kernel-smoke.py"
    rotation=0s
    if [[ ${W2_KERNEL_ROTATE:-false} == true ]]; then rotation=20s; fi
    "${gateway[@]}" python3 "$fixture" origin &
    fixture_pid=$!
    cat >"$work/kernel.yaml" <<EOF
mode: kernel
tailscale: {hostname: warpbench}
kernel: {nat: ${W2_KERNEL_NAT:-false}, io_uring: $io_uring, endpoint: auto, port_rotation: $rotation, control: "$(cat "$work/control")", state_file: "$work/kernel.json"}
dns: {upstreams: ["11.0.0.1:53"]}
proxy: {enabled: true, listen: ":1080"}
policy: {udp: all, icmp: true}
EOF
    GOMAXPROCS=1 taskset -c "$cpu" "$W2_KERNEL_EXIT" -config "$work/kernel.yaml" >"$work/server.log" 2>&1 &
  elif [[ -n ${W2_KERNEL_EXIT:-} ]]; then
    GOMAXPROCS=${W2_MAX_PROCS:-1} taskset -c "$cpu" "$W2_KERNEL_EXIT" -io-uring="$io_uring" -control "$(cat "$work/control")" \
      -hostname warpbench -endpoint 192.0.2.1 -state "$work/kernel.json" >"$work/server.log" 2>&1 &
  else
    template=${W2_BENCH_CONFIG:-$(dirname "$0")/../config.example.yaml}
    sed -e "s|^    config_path: .*|    config_path: $work/warp.json|" -e "s|^  state_dir: .*|  state_dir: $work/server-state|" \
        -e 's/hostname: .*/hostname: warpbench/' -e "s/^  client_send_buffer_bytes: .*/  client_send_buffer_bytes: $buffer/" \
        -e 's/^  type: .*/  type: bbr/' -e 's/^    server_upload_mbps: .*/    server_upload_mbps: 0/' \
        -e 's/^    client_download_mbps: .*/    client_download_mbps: 0/' \
        "$template" >"$work/exit.yaml"
    if [[ -n ${W2_BRUTAL_MBPS:-} ]]; then
      [[ $W2_BRUTAL_MBPS =~ ^[0-9]+([.][0-9]+)?$ ]] || exit 2
      sed -i -e 's/^  type: bbr/  type: brutal/' \
        -e "s/^    target_mbps_per_peer: .*/    target_mbps_per_peer: $W2_BRUTAL_MBPS/" "$work/exit.yaml"
    fi
    [[ ${W2_MAX_PROCS:-1} =~ ^[1-9][0-9]*$ ]] || exit 2
    sed -i "s/^  max_procs: .*/  max_procs: ${W2_MAX_PROCS:-1}/" "$work/exit.yaml"
    sed -i "s/^  mode: .*/  mode: $mode/" "$work/exit.yaml"
    TS_CONTROL_URL="$(cat "$work/control")" GOMAXPROCS=${W2_MAX_PROCS:-1} taskset -c "$cpu" "$W2_WARP_BIN_DIR/w2-exit" -config "$work/exit.yaml" -tcp-receive-buffer "$receive" >"$work/server.log" 2>&1 &
  fi
  server_pid=$!
  target=11.0.0.1
else
  TMPDIR="$work" GOMAXPROCS=1 taskset -c "$cpu" "$server_bin" -test.run '^TestExitDownloadServer$' -test.v \
    -exitbench-download-dir="$work" -exitbench-download-send-bytes="$buffer" >"$work/server.log" 2>&1 &
  server_pid=$!
fi
accept_dns=false
daemon=("${client[@]}")
if [[ ${W2_KERNEL_SMOKE:-} == 1 ]]; then
  # tailscaled can rename resolv.conf. Isolate the directory, not just the file.
  mkdir "$work/etc"
  touch "$work/etc/resolv.conf"
  accept_dns=true
  daemon+=(unshare --mount --propagation private bash -ec '
    mount --bind "$1" /etc
    mount -t tmpfs tmpfs /run
    shift
    exec env TS_DEBUG_DNS_MODE=direct "$@"
  ' bash "$work/etc")
fi
"${daemon[@]}" "$client_bin/tailscaled" --state=mem: --statedir="$work/state" \
  --socket="$work/sock" --port=43102 >"$work/client.log" 2>&1 &
client_pid=$!
for ((i=0; i<300; i++)); do
  [[ -f $work/ready ]] && break
  kill -0 "$server_pid" 2>/dev/null || break
  sleep .1
done
if [[ ! -f $work/ready ]]; then cat "$work/server.log" >&2; exit 1; fi
mapfile -t info <"$work/ready"
ts=("${client[@]}" "$client_bin/tailscale" --socket="$work/sock")
"${ts[@]}" up --login-server="${info[0]}" --accept-dns="$accept_dns" --netfilter-mode=off --hostname=stock --timeout=30s
# Exercise cold direct discovery on the first TCP request in kernel mode.
if [[ -z ${W2_KERNEL_EXIT:-} ]]; then
  "${ts[@]}" ping --until-direct=true --c=20 --timeout=1s "${info[1]}" | tee "$work/ping"
  grep -q 'via 192.0.2.1:' "$work/ping"
fi
if [[ -z $target ]]; then
  if (( netem )); then
    "${router[@]}" tc filter add dev east parent 1: protocol ip prio 2 u32 match ip protocol 6 0xff match ip sport "${info[2]}" 0xffff action drop
  else
    nft_chain derp relay
    "${router[@]}" nft add rule inet derp relay iifname west tcp sport "${info[2]}" drop
  fi
else
  # Keep test coordination reachable after installing the default exit route.
  # Allow DERP discovery, bounding any relayed download to 0.064 Mbit/s.
  # ARP validation must also resolve the directly connected WAN gateway via wan.
  ip -n client rule add priority 4999 to 198.51.100.1/32 lookup main
  ip -n client rule add priority 5000 to 192.0.2.1/32 lookup main
  if (( netem )); then
    "${router[@]}" tc qdisc add dev east parent 1:2 handle 20: tbf rate 64kbit burst 4kb latency 200ms
    "${router[@]}" tc filter add dev east parent 1: protocol ip prio 2 u32 match ip protocol 6 0xff match ip sport "${info[2]}" 0xffff flowid 1:2
  else
    nft_chain derp relay
    "${router[@]}" nft add rule inet derp relay iifname west tcp sport "${info[2]}" limit rate over 8 kbytes/second drop
  fi
  "${ts[@]}" set --exit-node="${info[1]}"
  "${client[@]}" ip route get "$target" | grep 'dev tailscale0'
  if [[ $mode == warp ]]; then
    for ((i=0; i<100; i++)); do grep -q 'MASQUE connected ready=true' "$work/server.log" && break; sleep .1; done
    grep 'MASQUE connected ready=true' "$work/server.log"
  fi
  origins=(11.0.0.1)
  [[ ! -d /proc/sys/net/ipv6 ]] || origins+=('[2001:4860:ffff::1]')
  for origin in "${origins[@]}"; do
    [[ $("${client[@]}" curl -gsSf --retry 2 --max-time 15 "http://$origin:8080/probe") == warpbench-origin ]]
  done
  if [[ -n ${W2_KERNEL_EXIT:-} ]]; then
    "${ts[@]}" status | grep 'direct 192.0.2.1:'
    grep 'kernel exit' "$work/server.log"
    if [[ $io_uring == true ]] && ! grep -F 'io_uring splice active' "$work/server.log"; then
      echo "io_uring splice was requested but did not activate" >&2
      grep -F 'io_uring' "$work/server.log" >&2 || true
      exit 1
    fi
    if [[ ${W2_KERNEL_SMOKE:-} == 1 ]]; then
      if [[ ${W2_KERNEL_NAT:-false} == true ]]; then grep 'kernel NAT .*IPv6=true' "$work/server.log"; fi
      node6=$("${ts[@]}" status --json | python3 -c '
import json, sys
print(next(ip for p in json.load(sys.stdin)["Peer"].values() for ip in p["TailscaleIPs"] if ":" in ip))')
      "${client[@]}" python3 -u "$fixture" "${info[1]}" "$node6"
      if [[ ${W2_KERNEL_ROTATE:-false} == true ]]; then
        for i in {1..250}; do
          grep -q 'kernel port rotated' "$work/server.log" && break
          sleep .1
        done
        newport=$(sed -n 's/.*kernel port rotated old=[0-9]* new=\([0-9]*\).*/\1/p' "$work/server.log" | tail -1)
        [[ -n $newport ]]
        [[ $("${client[@]}" curl -gsSf --max-time 15 http://11.0.0.1:8080/probe) == warpbench-origin ]]
        "${ts[@]}" status | grep -F "direct 192.0.2.1:$newport,"
      fi
      if [[ ${W2_KERNEL_NAT:-false} == true ]]; then
        link=$(sed -n 's/.*kernel NAT link=\([^ ]*\).*/\1/p' "$work/server.log")
        [[ $link =~ ^w2[0-9a-f]{12}$ ]]
        kill "$server_pid"
        wait "$server_pid"
        server_pid=""
        if ip link show "$link" 2>/dev/null || nft list table inet "$link" 2>/dev/null; then
          echo "NAT resources survived shutdown" >&2
          exit 1
        fi
      fi
      exit 0
    fi
    echo "CPU and RSS below cover the process only, excluding kernel WG workers and socket memory."
  else
    grep 'advertised exit routes' "$work/server.log"
  fi
fi
sampler=""
if [[ ${W2_KERNEL_BUFFERS:-} == 1 ]]; then
  [[ -n ${W2_KERNEL_EXIT:-} ]] || exit 2
  sampler="$(dirname "$0")/kernel-buffers.py"
fi
result=0
"${client[@]}" python3 - "${target:-${info[1]}}" "$server_pid" "$flows" "$seconds" "$target" "$sampler" <<'PY' || result=$?
import datetime
import http.client
import os
import math
import re
import subprocess
import sys
import threading
import time

peer, pid, count, seconds, warp_origin, sampler = sys.argv[1:]
seconds = int(seconds)

def minimum_mbps(name):
    try:
        value = float(os.environ.get(name, 0))
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value < 0:
        raise SystemExit(f"{name} must be a finite, nonnegative number")
    return value

minimum_mean = minimum_mbps("W2_MIN_MBPS")
minimum_interval = minimum_mbps("W2_MIN_INTERVAL_MBPS")
received = [0] * int(count)
errors = []
def download(i):
    # readinto waits for a full buffer. Count slow streams at finer resolution
    # when measuring loss, rather than rounding each stream down by up to 1 MiB.
    buf = memoryview(bytearray(16384 if sampler else 1 << 20))
    try:
        conn = http.client.HTTPConnection(peer, 8080, timeout=90)
        while True:
            conn.request("GET", "/?mib=256")
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError(f"HTTP {response.status}")
            length = 0
            while n := response.readinto(buf):
                length += n
                received[i] += n
            if length != 256 << 20:
                raise RuntimeError(f"incomplete response ({length} bytes)")
    except Exception as exc:
        errors.append(str(exc))

def cpu_seconds():
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().split()
    return sum(map(int, fields[13:15])) / os.sysconf("SC_CLK_TCK")

for i in range(len(received)):
    threading.Thread(target=download, args=(i,), daemon=True).start()
    if warp_origin:
        time.sleep(.02)  # avoid synchronizing hundreds of upstream TCP handshakes
time.sleep(int(os.environ.get("W2_WARMUP", "18")))
before = received.copy()
start = time.monotonic()
cpu_start = cpu_seconds()
monitor = subprocess.Popen([sys.executable, sampler, pid, str(start + seconds)]) if sampler else None
print(f"measurement start {datetime.datetime.now().astimezone().isoformat()}", flush=True)
ping = subprocess.Popen(["ping", "-n", "-i", "0.25", "-w", str(seconds), peer],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
last_bytes = sum(before)
last_time = start
stalled_intervals = 0
slowest_mbps = math.inf
for offset in range(0, seconds, 10):
    time.sleep(min(10, seconds-offset))
    now = time.monotonic()
    current = sum(received)
    if current == last_bytes:
        stalled_intervals += 1
    mbps = (current-last_bytes)*8/1e6/(now-last_time)
    slowest_mbps = min(slowest_mbps, mbps)
    print(f"interval {mbps:.2f} Mbit/s", flush=True)
    last_time, last_bytes = now, current
elapsed = time.monotonic() - start
cpu = cpu_seconds() - cpu_start
deltas = [n - old for n, old in zip(received, before)]
total = sum(deltas)
with open(f"/proc/{pid}/status") as f:
    peak = next(line.strip() for line in f if line.startswith("VmHWM:"))
print(f"{total*8/1e6/elapsed:.2f} Mbit/s, CPU {cpu/elapsed:.1%}, "
      f"{sum(n>0 for n in deltas)}/{count} active streams, {peak}")
ping_output, _ = ping.communicate(timeout=5)
if monitor and monitor.wait(timeout=5):
    raise SystemExit("Exit buffer sampling failed")
rtts = sorted(float(x) for x in re.findall(r"time=([0-9.]+) ms", ping_output))
if rtts:
    print(f"loaded ICMP RTT P95 {rtts[math.ceil(.95*len(rtts))-1]:.1f} ms ({len(rtts)} replies)")
print(f"slowest interval {slowest_mbps:.2f} Mbit/s")
if total*8/1e6/elapsed < minimum_mean:
    raise SystemExit("Receiver throughput below requested threshold")
if slowest_mbps < minimum_interval:
    raise SystemExit(f"Slowest interval {slowest_mbps:.2f} Mbit/s below requested {minimum_interval:g} Mbit/s")
if errors or min(deltas) == 0 or stalled_intervals:
    raise SystemExit(f"Download failed: {errors}, {deltas.count(0)} inactive streams, "
                     f"{stalled_intervals} intervals without payload")
PY
"${ts[@]}" status
if [[ -n $target ]]; then
  # The profile controls per-flow logging through logging.quiet_flows.
  grep -F ' cc=bbr ' "$work/server.log" || true
  ip -n gateway -s link show origin0
  "${gateway[@]}" nstat -az TcpOutSegs TcpRetransSegs UdpRcvbufErrors
fi
if (( netem )); then
  for dev in east west; do "${router[@]}" tc -s qdisc show dev "$dev"; done
else
  "${router[@]}" nft list ruleset
fi
exit "$result"
