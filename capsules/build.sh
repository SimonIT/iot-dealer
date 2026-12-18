#!/bin/sh
# Builds a capsule into a `.cwasm` that can be uploaded on the dealer's /add-payload page.
#
# Usage: capsules/build.sh <capsule dir> [output.cwasm]
# Needs `wasm-tools` in $PATH (`cargo binstall wasm-tools`) and trevm, which laze downloads into
# iot-device/build/imports/trevm on the first device build.
set -e

TOOLCHAIN=nightly-2026-04-28
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TREVM=$ROOT/iot-device/build/imports/trevm

CAPSULE=$(cd "$1" && pwd)
OUTPUT=$(realpath -m "${2:-$CAPSULE/$(basename "$CAPSULE").cwasm}")

# precompile_wasm.rs builds into ./temp and writes ./temp.wasm, so run it from the capsule.
cd "$CAPSULE"
cargo +$TOOLCHAIN -Z script "$TREVM/precompile_wasm.rs" \
    --path "$CAPSULE/Cargo.toml" \
    --config "$TREVM/payloads/.cargo/config.toml" \
    --toolchain +$TOOLCHAIN \
    -o "$OUTPUT"
rm -f temp.wasm
echo "Built $OUTPUT"
