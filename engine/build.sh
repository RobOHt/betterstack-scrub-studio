#!/bin/sh
# Builds public/engine.wasm. Needs Rust with the wasm32-unknown-unknown target.
set -e
cd "$(dirname "$0")"
out="${CARGO_TARGET_DIR:-$PWD/target}"
# Keep this machine's folder names out of the file.
hide() { printf ' --remap-path-prefix=%s=%s' "$1" "$2"; }
export RUSTFLAGS="--cap-lints warn$(hide "$PWD" /engine)$(hide "$out" /target)$(hide "${CARGO_HOME:-$HOME/.cargo}" /cargo)$(hide "$(rustc --print sysroot)" /rust)"
cargo build --release --target wasm32-unknown-unknown
cp "$out/wasm32-unknown-unknown/release/scrub_wasm.wasm" ../public/engine.wasm
ls -l ../public/engine.wasm
