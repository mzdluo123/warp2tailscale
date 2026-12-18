#!/usr/bin/env bash
# One-step installer for the warp2tailscale exit node (systemd, Linux amd64/arm64).
#
#   curl -fsSL https://raw.githubusercontent.com/mzdluo123/warp2tailscale/main/scripts/install.sh \
#     | sudo bash -s -- --hostname my-exit --authkey tskey-auth-...
#
# Re-running upgrades the binary and keeps /etc/warp2tailscale/config.yaml and the
# Tailscale identity in /var/lib/warp2tailscale. Run with --help for all options.
set -euo pipefail

REPO=mzdluo123/warp2tailscale
PREFIX=/opt/warp2tailscale
ETC=/etc/warp2tailscale
STATE=/var/lib/warp2tailscale
UNIT=/etc/systemd/system/warp2tailscale.service
SVC_USER=warp2tailscale

hostname_=$(hostname -s 2>/dev/null || echo warp2tailscale-exit)
authkey=${TS_AUTHKEY:-}
egress=direct
version=latest
binary=
usque=
proxy=true
cc=brutal
brutal_mbps=80

usage() {
  cat <<'EOF'
Usage: install.sh [options]

  --hostname NAME   Tailscale machine name (default: this host's name)
  --authkey KEY     Tailscale auth key for the first login (or env TS_AUTHKEY;
                    prompted when missing and the node has never logged in)
  --egress MODE     direct (default) or warp
  --usque PATH      usque binary for the one-time WARP registration (warp only)
  --version TAG     release tag to install (default: latest)
  --binary PATH     install this local exitnode binary instead of downloading
  --no-proxy        disable the Tailnet HTTP/SOCKS5 proxy on :1080
  --cc NAME         congestion control for Exit Node and proxy traffic:
                    brutal (default), bbr, cubic or reno
  --brutal-mbps N   per-device Brutal download rate in Mbps (default: 80)
  -h, --help        show this help

Options other than --version/--binary apply only when no config exists yet.
EOF
}

die() { echo "install.sh: $*" >&2; exit 1; }
log() { echo "==> $*"; }

while (($#)); do
  case $1 in
    --hostname) hostname_=${2:?}; shift 2 ;;
    --authkey) authkey=${2:?}; shift 2 ;;
    --egress) egress=${2:?}; shift 2 ;;
    --usque) usque=${2:?}; shift 2 ;;
    --version) version=${2:?}; shift 2 ;;
    --binary) binary=${2:?}; shift 2 ;;
    --no-proxy) proxy=false; shift ;;
    --cc) cc=${2:?}; shift 2 ;;
    --brutal-mbps) brutal_mbps=${2:?}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

[[ $(id -u) -eq 0 ]] || die "run as root (e.g. via sudo)"
[[ $(uname -s) == Linux ]] || die "only Linux is supported"
command -v systemctl >/dev/null || die "systemd is required"
case $egress in direct|warp) ;; *) die "--egress must be direct or warp" ;; esac
case $cc in brutal|bbr|cubic|reno) ;; *) die "--cc must be brutal, bbr, cubic or reno" ;; esac
[[ $brutal_mbps =~ ^[0-9]+([.][0-9]+)?$ ]] || die "--brutal-mbps must be a number"
case $(uname -m) in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() { # url dest
  if command -v curl >/dev/null; then curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null; then wget -q -O "$2" "$1"
  else die "curl or wget is required"; fi
}

if [[ -n $binary ]]; then
  [[ -f $binary ]] || die "no such binary: $binary"
  cp "$binary" "$tmp/exitnode"
else
  asset=exitnode-linux-$arch
  if [[ $version == latest ]]; then
    base=https://github.com/$REPO/releases/latest/download
  else
    base=https://github.com/$REPO/releases/download/$version
  fi
  log "Downloading $asset ($version)"
  fetch "$base/$asset" "$tmp/$asset"
  fetch "$base/SHA256SUMS.txt" "$tmp/SHA256SUMS.txt"
  (cd "$tmp" && grep " $asset\$" SHA256SUMS.txt | sha256sum -c --quiet -) || die "checksum mismatch for $asset"
  mv "$tmp/$asset" "$tmp/exitnode"
fi
chmod 755 "$tmp/exitnode"

id "$SVC_USER" >/dev/null 2>&1 ||
  useradd --system --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
install -d -m 755 "$PREFIX" "$ETC"
install -d -m 700 -o "$SVC_USER" -g "$SVC_USER" "$STATE" "$STATE/state" "$STATE/state/tsnet"

if [[ -f $ETC/config.yaml ]]; then
  if grep -qE '^warp:|bbrProfile:|tcp_send_buffer_bytes:|max_pacing_bytes_per_second:|^  (ipv4|ipv6|transport|mtu|reconnect_delay|fail_closed|default_congestion|default_brutal_mbps):' "$ETC/config.yaml"; then
    die "$ETC/config.yaml uses the pre-v0.2.0 layout; migrate it to config.example.yaml (or delete it to regenerate) and rerun"
  fi
  log "Keeping existing $ETC/config.yaml"
  egress=$(sed -n 's/^  mode: *\([a-z]*\).*/\1/p' "$ETC/config.yaml" | head -n1)
  egress=${egress:-direct}
else
  if [[ $egress == warp ]]; then
    warp_section='  warp:
    config_path: ./state/warp/config.json
'
  else
    warp_section=
  fi
  log "Writing $ETC/config.yaml (egress: $egress, congestion: $cc, Brutal: $brutal_mbps Mbps)"
  cat >"$tmp/config.yaml" <<EOF
tailscale:
  hostname: $hostname_
  port: 0
  state_dir: ./state/tsnet
egress:
  mode: $egress
${warp_section}congestion:
  type: $cc
  bbr:
    profile: standard
  brutal:
    server_upload_mbps: 1000
    client_download_mbps: $brutal_mbps
tcp:
  rack_loss_detection: true
  send_buffer_bytes: 16777216
  receive_buffer_bytes: 4194304
policy:
  udp: all
  block_quic_443: true
  icmp: true
proxy:
  enabled: $proxy
  listen: ":1080"
  congestion: $cc
  max_brutal_mbps: 1000
logging:
  quiet_flows: true
runtime:
  max_procs: 1
  udp_gso: true
EOF
  install -m 640 -g "$SVC_USER" "$tmp/config.yaml" "$ETC/config.yaml"
fi

if [[ $egress == warp && ! -s $STATE/state/warp/config.json ]]; then
  [[ -n $usque ]] || die "--egress warp needs --usque PATH for the one-time WARP registration (see README)"
  install -d -m 700 -o "$SVC_USER" -g "$SVC_USER" "$STATE/state/warp"
  install -m 700 -o "$SVC_USER" "$usque" "$STATE/usque"
  log "Registering WARP (accepts the Cloudflare terms of service)"
  (cd "$STATE" && runuser -u "$SVC_USER" -- sh -c 'umask 077 && ./usque -c state/warp/config.json register -a')
  rm -f "$STATE/usque"
fi

# ICMP echo as an unprivileged user, and UDP socket buffers large enough for quic-go/WireGuard.
cat >/etc/sysctl.d/90-warp2tailscale.conf <<'EOF'
net.ipv4.ping_group_range = 0 2147483647
net.core.rmem_max = 7500000
net.core.wmem_max = 7500000
EOF
# Containers may not allow every key; the service still runs without them.
for kv in 'net/ipv4/ping_group_range=0 2147483647' net/core/rmem_max=7500000 net/core/wmem_max=7500000; do
  (echo "${kv#*=}" >"/proc/sys/${kv%%=*}") 2>/dev/null || echo "warning: cannot set ${kv%%=*}" >&2
done

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)
if [[ -f $script_dir/../deploy/warp2tailscale.service ]]; then
  cp "$script_dir/../deploy/warp2tailscale.service" "$tmp/unit"
else
  ref=main; [[ $version == latest ]] || ref=$version
  fetch "https://raw.githubusercontent.com/$REPO/$ref/deploy/warp2tailscale.service" "$tmp/unit"
fi
install -m 644 "$tmp/unit" "$UNIT"

systemctl stop warp2tailscale 2>/dev/null || true
install -m 755 "$tmp/exitnode" "$PREFIX/exitnode"

dropin=$UNIT.d/authkey.conf
keyfile=$ETC/authkey.env
# shellcheck disable=SC2329 # invoked from the EXIT trap
cleanup_key() { rm -f "$dropin" "$keyfile"; rmdir "$UNIT.d" 2>/dev/null || true; systemctl daemon-reload; }
if [[ ! -s $STATE/state/tsnet/tailscaled.state ]]; then
  if [[ -z $authkey ]]; then
    [[ -r /dev/tty ]] || die "first login needs --authkey or TS_AUTHKEY"
    read -rsp 'Tailscale auth key: ' authkey </dev/tty; echo
  fi
  [[ -n $authkey ]] || die "empty Tailscale auth key"
  (umask 077 && printf 'TS_AUTHKEY=%s\n' "$authkey" >"$keyfile")
  install -d "$UNIT.d"
  printf '[Service]\nEnvironmentFile=%s\n' "$keyfile" >"$dropin"
  trap 'cleanup_key; rm -rf "$tmp"' EXIT
fi

systemctl daemon-reload
systemctl enable warp2tailscale >/dev/null 2>&1
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl start warp2tailscale

log "Waiting for the node to join the tailnet"
for _ in $(seq 60); do
  if grep -q 'advertised exit routes' < <(journalctl -u warp2tailscale --since "$since" --no-pager -o cat); then
    log "warp2tailscale is running as '$(sed -n 's/^  hostname: *//p' "$ETC/config.yaml" | head -n1)' (egress: $egress)"
    echo "    Approve the exit node in the Tailscale admin console if auto-approval is off."
    echo "    Logs: journalctl -u warp2tailscale -f"
    exit 0
  fi
  systemctl is-active --quiet warp2tailscale || break
  sleep 1
done
journalctl -u warp2tailscale --since "$since" --no-pager -n 30 -o cat >&2
die "the service did not come up; see the log above"
