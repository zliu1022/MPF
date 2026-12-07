#!/bin/sh
# Build static Linux release binaries for x86_64, armv7, and aarch64 (Raspberry Pi).
#
# Targets:
#   x86_64-unknown-linux-musl       -> mpf-x86_64  (x86_64 Linux servers, PCs, x86 routers)
#   armv7-unknown-linux-musleabihf  -> mpf-armv7   (32-bit ARMv7 routers, Raspberry Pi 2/3 32-bit OS)
#   aarch64-unknown-linux-musl      -> mpf-aarch64 (Raspberry Pi 3/4/5 64-bit OS, ARM64 Linux servers)
#
# Output:
#   dist/<version>-g<short>/ containing binaries, VERSION, SHA256SUMS,
#   LICENSE, THIRD_PARTY_NOTICES.md, and APACHE-2.0.txt.
#
# Options:
#   GATE=0        Skip unit tests and S2c simulation gate (default: GATE=1)
#   GATE_RUNS=N   Number of S2c gate runs (default: 1; use 3 for release sign-off)
#   TARGETS="..." Space-separated targets to build (default: all three musl targets)
#
# Linking uses rust-lld so no external musl cross-GCC toolchain is required.
set -e
cd "$(dirname "$0")/.."

export PATH="$HOME/.cargo/bin:$PATH"
GIT=$(git rev-parse --short=8 HEAD 2>/dev/null || echo unknown)
DIRTY=$(git status --porcelain 2>/dev/null | grep -q . && echo "-dirty" || true)
export MPF_GIT="${GIT}${DIRTY}"
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
T=${CARGO_TARGET_DIR:-target}
OUT="dist/${VER}-g${MPF_GIT}"
TARGETS=${TARGETS:-"x86_64-unknown-linux-musl armv7-unknown-linux-musleabihf aarch64-unknown-linux-musl"}

if [ "${GATE:-1}" != 0 ]; then
  echo "== gate 1/2: cargo test"
  cargo test --release
  echo "== gate 2/2: bench S2c_single_300rtt"
  cargo build --release -q
  RUNS=${GATE_RUNS:-1}
  i=1
  while [ "$i" -le "$RUNS" ]; do
    echo "   run $i/$RUNS..."
    "$T/release/mpf" bench --scenario S2c_single_300rtt --no-out
    i=$((i + 1))
  done
  GATE_LINE="gate=passed $(date -u +%Y-%m-%dT%H:%M:%SZ): cargo test + S2c_single_300rtt ($RUNS/$RUNS)"
else
  echo "== host build (for version metadata)"
  cargo build --release -q
  GATE_LINE="gate=skipped (GATE=0)"
fi

mkdir -p "$OUT"
BINS=""
export RUSTFLAGS="${LINUX_RUSTFLAGS:--C linker=rust-lld}"
for target in $TARGETS; do
  case "$target" in
    x86_64-unknown-linux-musl)      name="mpf-x86_64" ;;
    armv7-unknown-linux-musleabihf) name="mpf-armv7" ;;
    aarch64-unknown-linux-musl)     name="mpf-aarch64" ;;
    *)                              name="mpf-$target" ;;
  esac
  echo "== building $target -> $name"
  cargo build --release --target "$target"
  cp "$T/$target/release/mpf" "$OUT/$name"
  BINS="$BINS $name"
done
unset RUSTFLAGS

cp LICENSE THIRD_PARTY_NOTICES.md licenses/APACHE-2.0.txt "$OUT/"

PROTO=$("$T/release/mpf" version | sed -n 's/.*protocol v\([0-9]*\).*/\1/p')
{
  echo "mpf $VER git $MPF_GIT protocol v$PROTO"
  echo "name=mpf"
  echo "version=$VER"
  echo "git=$MPF_GIT"
  echo "protocol=$PROTO"
  echo "built=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "$GATE_LINE"
} > "$OUT/VERSION"

(
  cd "$OUT"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum $BINS > SHA256SUMS
  else
    shasum -a 256 $BINS > SHA256SUMS
  fi
)

echo
echo "== artifacts: $OUT"
ls -la "$OUT"
cat "$OUT/VERSION" "$OUT/SHA256SUMS"
