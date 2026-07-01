# CI — native-ossl

This directory contains the CI pipeline script and supporting files for the
native-ossl workspace.

## Overview

| File | Purpose |
|------|---------|
| `local-ci.sh` | Bash script that mirrors `.github/workflows/ci.yml` for local development |
| `rust-valgrind.supp` | Valgrind suppressions for Rust standard-library false positives |

## Triggers and runners

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs on:

- Every push to `main`
- Every pull request targeting `main`

The upstream rustls compatibility canary (`.github/workflows/rustls-canary.yml`)
runs on:

- Weekly schedule (Monday 06:00 UTC)
- Manual dispatch (`workflow_dispatch`)

Both workflows run on the `vdali` self-hosted runner inside the
`quay.io/hummingbird/rust:latest-builder` container.

## Native packages required

The container image includes the Rust toolchain.  Each job also installs:

```
tar gzip gcc gcc-c++ make openssl-devel llvm pkgconf-pkg-config clang
```

`openssl-devel` is required because `native-ossl-sys` links against the
system OpenSSL and generates bindings with `bindgen` at build time.

## Caching strategy

| Cache | Key | Used by |
|-------|-----|---------|
| Cargo registry | `cargo-registry-v1-<Cargo.lock hash>` | build, clippy, doc, test |
| Cargo git | `cargo-git-v1-<Cargo.lock hash>` | build |
| Debug artifacts | `cargo-target-debug-stable-v1-<sha>` | clippy, doc, test |

## Job dependency graph

```
build ──┬── clippy
        ├── doc
        └── test

fmt ──────── (independent)
lint-workflows ── (independent)
canary ────── (independent, not included in 'all')
```

## Job reference

| Job | `--no-deps` command | Description |
|-----|---------------------|-------------|
| `build` | `cargo build --workspace --all-targets` | Compile the full workspace |
| `fmt` | `cargo fmt --all -- --check` | Verify rustfmt formatting |
| `lint-workflows` | `actionlint` / `yamllint` | Validate GitHub Actions YAMLs |
| `clippy` | `cargo clippy --all-targets -- -D warnings` | Lint with pedantic clippy |
| `doc` | `cargo doc --workspace --no-deps` | Build rustdoc (+ mdbook if present) |
| `test` | `cargo test --workspace --all-targets` | Run the full test suite |
| `canary` | patches `Cargo.toml` + build/clippy/test | Build and test against upstream `rustls` main (requires network; not included in `all`) |

## Using local-ci.sh

```bash
# Run all jobs in order
./contrib/ci/local-ci.sh all

# Run specific jobs (dependencies are auto-satisfied)
./contrib/ci/local-ci.sh build test

# Run a single job without auto-running its deps
./contrib/ci/local-ci.sh --no-deps clippy

# Disable colour output
./contrib/ci/local-ci.sh --no-color all

# Run tests under Valgrind
./contrib/ci/local-ci.sh --valgrind test

# Use an isolated build directory
CARGO_TARGET_DIR=/tmp/native-ossl-target ./contrib/ci/local-ci.sh all

# List available job names
./contrib/ci/local-ci.sh --list
```

## Optional tools

| Tool | Install | Used by |
|------|---------|---------|
| `actionlint` | [github.com/rhysd/actionlint](https://github.com/rhysd/actionlint) | `lint-workflows` (preferred) |
| `yamllint` | `pip install yamllint` | `lint-workflows` (fallback) |
| `valgrind` | system package | `--valgrind` flag |
| `mdbook` | `cargo install mdbook` | `doc` (optional book build) |
