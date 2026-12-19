#!/usr/bin/env bash
# Runs the crate's tests with an ordinary Rust toolchain. The sources are in
# Rattle's Rust dialect, which plain Rust also compiles, so this checks the
# answers in seconds. Only `bazel build //...` proves anything.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$root/tools/rustc-check"
mkdir -p "$work/src" "$work/examples"
cp "$root"/hibira/src/*.rs "$work/src/"
cp "$root/examples/auth_server/src/main.rs" "$work/examples/auth_server.rs"
cat > "$work/Cargo.toml" <<'TOML'
[package]
name = "hibira"
version = "0.0.0"
edition = "2024"
publish = false

[lib]
path = "src/lib.rs"
TOML
cd "$work"
cargo test --quiet
cargo build --quiet --example auth_server
