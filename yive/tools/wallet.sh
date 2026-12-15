#!/usr/bin/env bash
# Build the browser wallet (wallet.yive.org) into ../wallet/pkg.
# Needs: rustup target add wasm32-unknown-unknown; cargo install wasm-bindgen-cli --version 0.2.130
set -euo pipefail
cd "$(dirname "$0")/.."
# Keep local folder names, which can contain a person's name, out of the files.
ROOT=$(cygpath -w "$PWD" 2>/dev/null || echo "$PWD")
CARGO=$(cygpath -w "${CARGO_HOME:-$HOME/.cargo}" 2>/dev/null || echo "${CARGO_HOME:-$HOME/.cargo}")
RUSTUP=$(cygpath -w "${RUSTUP_HOME:-$HOME/.rustup}" 2>/dev/null || echo "${RUSTUP_HOME:-$HOME/.rustup}")
flags=(--cfg 'getrandom_backend="wasm_js"' "--remap-path-prefix=$ROOT=yive" "--remap-path-prefix=$CARGO=cargo" "--remap-path-prefix=$RUSTUP=rustup")
export CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")"
cargo rustc --lib --crate-type cdylib --locked \
  --target wasm32-unknown-unknown --no-default-features --features web --release
wasm-bindgen --target web --no-typescript --out-dir ../wallet/pkg target/wasm32-unknown-unknown/release/yive.wasm
