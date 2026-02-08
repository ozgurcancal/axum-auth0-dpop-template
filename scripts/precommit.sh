#!/usr/bin/env bash
set -euo pipefail

echo "Running backend checks..."
cargo fmt --manifest-path backend/Cargo.toml --all -- --check
cargo clippy --manifest-path backend/Cargo.toml --all-targets --all-features -- -D warnings
cargo test --manifest-path backend/Cargo.toml

echo "Running edge checks..."
cargo fmt --manifest-path infra/pingora/Cargo.toml --all -- --check
cargo clippy --manifest-path infra/pingora/Cargo.toml --all-targets --all-features -- -D warnings
cargo test --manifest-path infra/pingora/Cargo.toml

echo "Precommit checks passed."
