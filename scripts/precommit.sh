#!/usr/bin/env bash
set -euo pipefail

echo "Running workspace checks..."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features

echo "Precommit checks passed."
