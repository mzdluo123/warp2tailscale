#!/usr/bin/env bash
# Keep third_party/<fork> reproducible as "upstream module version + patches".
#
#   scripts/forks.sh verify [fork...]   rebuild from upstream + patches, compare
#   scripts/forks.sh regen  [fork...]   rewrite patches/<fork>/ from third_party
#   scripts/forks.sh rebase <fork> <new-version>
#                                       apply the patches to a newer upstream
#                                       and report conflicts (writes nothing
#                                       under third_party)
#
# patches/forks.txt lists "<dir> <module> <version>". Patches are grouped by
# directory (one file per Go package) and applied in the order of
# patches/<fork>/series. patches/<fork>/omitted.txt lists upstream files that
# are intentionally not vendored. Upstream sources come from the Go module
# proxy, so the module version must be the one the fork was taken from.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
manifest=$root/patches/forks.txt
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

forks() {
  if (($#)); then printf '%s\n' "$@"; else awk '!/^#/ && NF {print $1}' "$manifest"; fi
}
field() { awk -v d="$1" -v n="$2" '$1 == d {print $n}' "$manifest"; }

# upstream <module> <version> <dest>: a git repository holding the pristine module.
upstream() {
  local dir
  local info
  info=$(cd "$work" && GOFLAGS=-mod=mod go mod download -json "$1@$2" || true)
  dir=$(sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p' <<<"$info")
  [[ -n $dir ]] || {
    echo "cannot download $1@$2" >&2
    sed -n 's/^[[:space:]]*"Error": //p' <<<"$info" >&2
    return 1
  }
  mkdir -p "$3"
  cp -R "$dir/." "$3/"
  chmod -R u+w "$3"
  git -C "$3" init -q
  git -C "$3" add -A -f
  git -C "$3" -c user.name=forks -c user.email=forks@localhost commit -qm upstream
}

tracked() { git -C "$root" ls-files -co --exclude-standard -- "third_party/$1" | sed "s|^third_party/$1/||" | sort; }

regen() {
  local name=$1 module version up out
  module=$(field "$name" 2) version=$(field "$name" 3)
  up=$work/$name out=$root/patches/$name
  upstream "$module" "$version" "$up" || exit 1
  (cd "$up" && git ls-files | sort) >"$work/$name.upstream"
  tracked "$name" >"$work/$name.fork"
  rm -rf "$out"
  mkdir -p "$out"
  comm -23 "$work/$name.upstream" "$work/$name.fork" >"$out/omitted.txt"
  # Overlay the fork onto upstream and record every difference by directory.
  if [[ -s $out/omitted.txt ]]; then
    (cd "$up" && xargs -d '\n' git rm -q -- <"$out/omitted.txt")
    git -C "$up" -c user.name=forks -c user.email=forks@localhost commit -qm omitted
  fi
  (cd "$root/third_party/$name" && tar -cf - -T "$work/$name.fork") | (cd "$up" && tar -xf -)
  git -C "$up" add -A -f
  git -C "$up" diff --cached --name-only | xargs -r -n1 dirname | sort -u >"$work/$name.dirs"
  : >"$out/series"
  while IFS= read -r d; do
    local patch
    patch=$(tr '/' '_' <<<"$d").patch
    [[ $d == . ]] && patch=root.patch
    # Only this directory's own files: Go packages map to directories.
    git -C "$up" diff --cached --binary --full-index -- $(git -C "$up" diff --cached --name-only -- "$d" |
      awk -v d="$d" '{ p = $0; sub(/\/[^\/]*$/, "", p); if (index($0, "/") == 0) p = "."; if (p == d) print }') >"$out/$patch"
    echo "$patch" >>"$out/series"
  done <"$work/$name.dirs"
  echo "$name: $(wc -l <"$out/series") patches, $(git -C "$up" diff --cached --shortstat)"
}

# build <fork> <dest-dir> [new-version]: upstream minus omitted files plus
# patches. With new-version, the pristine base stays in history so that
# git apply --3way can merge each patch onto the newer upstream.
build() {
  local name=$1 dest=$2 next=${3:-} p
  upstream "$(field "$name" 2)" "$(field "$name" 3)" "$dest" || exit 1
  if [[ -n $next ]]; then
    upstream "$(field "$name" 2)" "$next" "$work/next" || exit 1
    git -C "$dest" rm -rqf .
    rm -rf "$work/next/.git"
    cp -R "$work/next/." "$dest/"
    rm -rf "$work/next"
    git -C "$dest" add -A -f
    git -C "$dest" -c user.name=forks -c user.email=forks@localhost commit -qm "upstream $next"
  fi
  if [[ -s $root/patches/$name/omitted.txt ]]; then
    (cd "$dest" && xargs -d '\n' rm -f -- <"$root/patches/$name/omitted.txt")
  fi
  local failed=0
  while IFS= read -r p; do
    if ! git -C "$dest" apply --whitespace=nowarn ${next:+--3way} "$root/patches/$name/$p" 2>"$work/apply.err"; then
      echo "$name: $p does not apply cleanly" >&2
      grep -v '^Falling back\|^Applied patch' "$work/apply.err" | sed 's/^/  /' >&2
      failed=1
    fi
  done <"$root/patches/$name/series"
  return $failed
}

verify() {
  local name=$1
  local out=$work/$name
  build "$name" "$out"
  rm -rf "$out/.git"
  (cd "$out" && find . -type f | sed 's|^\./||' | sort) >"$work/$name.built"
  tracked "$name" >"$work/$name.fork"
  if ! diff -u "$work/$name.built" "$work/$name.fork" >"$work/$name.files"; then
    echo "$name: file list differs from upstream + patches (run scripts/forks.sh regen $name):" >&2
    grep '^[-+][^-+]' "$work/$name.files" | head -20 >&2
    return 1
  fi
  local bad=0
  while IFS= read -r f; do
    cmp -s "$out/$f" "$root/third_party/$name/$f" || { echo "$name: $f differs" >&2; bad=1; }
  done <"$work/$name.fork"
  ((bad == 0)) || { echo "$name: run scripts/forks.sh regen $name" >&2; return 1; }
  echo "$name: matches $(field "$name" 2)@$(field "$name" 3) + $(wc -l <"$root/patches/$name/series") patches"
}

cmd=${1:-verify}
shift || true
case $cmd in
  verify)
    status=0
    for f in $(forks "$@"); do verify "$f" || status=1; done
    exit $status
    ;;
  regen)
    for f in $(forks "$@"); do regen "$f"; done
    ;;
  rebase)
    (($# == 2)) || { echo "usage: $0 rebase <fork> <new-version>" >&2; exit 2; }
    out=${REBASE_OUT:-$root/.rebase/$1-$2}
    [[ ! -e $out ]] || { echo "$out exists; remove it or set REBASE_OUT" >&2; exit 2; }
    status=0
    build "$1" "$work/$1" "$2" || status=1
    mkdir -p "$(dirname "$out")"
    cp -R "$work/$1" "$out"
    if ((status == 0)); then
      echo "$1: every patch applies to $(field "$1" 2)@$2 in $out"
    else
      echo "$1: conflicts are marked in $out (git -C $out status)" >&2
    fi
    echo "After review: replace third_party/$1 with $out minus .git, set the version in patches/forks.txt, run $0 regen $1"
    exit $status
    ;;
  *) echo "usage: $0 verify|regen [fork...] | rebase <fork> <version>" >&2; exit 2 ;;
esac
