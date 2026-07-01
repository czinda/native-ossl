#!/usr/bin/env bash
# local-ci.sh — run the CI pipeline locally, mirroring .github/workflows/ci.yml
#
# Usage:
#   ./local-ci.sh all                    # run all jobs
#   ./local-ci.sh build fmt clippy       # run specific jobs
#   ./local-ci.sh --list                 # print available job names
#   ./local-ci.sh --no-color all         # disable ANSI colours
#   ./local-ci.sh --valgrind test        # run tests under Valgrind
#   ./local-ci.sh canary                 # test against upstream rustls main
#   CARGO_TARGET_DIR=/tmp/native-ossl-target ./local-ci.sh all   # isolated build dir

# Require bash 4+
if [ "${BASH_VERSINFO:-0}" -lt 4 ]; then
    echo "error: bash 4 or later is required (you have ${BASH_VERSION:-unknown})" >&2
    exit 1
fi

set -euo pipefail

# ── Colour helpers ──────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# NO_COLOR env var baseline (flags may override below).
if [[ "${NO_COLOR:-}" == "1" ]]; then
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''
fi

# ── Flag parsing ─────────────────────────────────────────────────────────────
VALGRIND=0
NO_DEPS=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-color)
            RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''
            shift ;;
        --valgrind)
            VALGRIND=1
            shift ;;
        --no-deps)
            NO_DEPS=1
            shift ;;
        *) break ;;
    esac
done

# ── Locate repo root ────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [[ ! -f "$REPO_ROOT/Cargo.toml" ]]; then
    echo "error: must be run from the repository root (Cargo.toml not found)" >&2
    exit 1
fi

cd "$REPO_ROOT"

# ── Optional isolated target directory ──────────────────────────────────────
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    export CARGO_TARGET_DIR
    echo -e "${CYAN}Using CARGO_TARGET_DIR=${CARGO_TARGET_DIR}${NC}"
fi

export CARGO_TERM_COLOR=always
export RUSTDOCFLAGS="-D warnings"

# ── Tool detection ───────────────────────────────────────────────────────────

has_cargo=0
has_rustfmt=0
has_clippy=0
has_valgrind=0
has_actionlint=0
has_mdbook=0
has_yamllint=0

detect_tools() {
    echo -e "${BOLD}${CYAN}Tool availability check:${NC}"

    if command -v cargo >/dev/null 2>&1; then
        has_cargo=1
        echo -e "  ${GREEN}✓${NC} cargo $(cargo --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} cargo (install from https://rustup.rs/)"
    fi

    if cargo fmt --version >/dev/null 2>&1; then
        has_rustfmt=1
        echo -e "  ${GREEN}✓${NC} rustfmt $(cargo fmt --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} rustfmt (install with: rustup component add rustfmt)"
    fi

    if cargo clippy --version >/dev/null 2>&1; then
        has_clippy=1
        echo -e "  ${GREEN}✓${NC} clippy $(cargo clippy --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} clippy (install with: rustup component add clippy)"
    fi

    if command -v valgrind >/dev/null 2>&1; then
        has_valgrind=1
        echo -e "  ${GREEN}✓${NC} valgrind $(valgrind --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} valgrind (optional, needed for --valgrind flag)"
    fi

    if command -v actionlint >/dev/null 2>&1; then
        has_actionlint=1
        echo -e "  ${GREEN}✓${NC} actionlint $(actionlint --version | cut -d' ' -f3)"
    else
        echo -e "  ${YELLOW}○${NC} actionlint (optional, for workflow validation)"
    fi

    if command -v yamllint >/dev/null 2>&1; then
        has_yamllint=1
        echo -e "  ${GREEN}✓${NC} yamllint"
    else
        echo -e "  ${YELLOW}○${NC} yamllint (optional, install with: pip install yamllint)"
    fi

    if command -v mdbook >/dev/null 2>&1; then
        has_mdbook=1
        echo -e "  ${GREEN}✓${NC} mdbook $(mdbook --version | cut -d' ' -f2)"
    else
        echo -e "  ${YELLOW}○${NC} mdbook (optional, install with: cargo install mdbook)"
    fi

    echo ""
}

# Run tool detection unless --list or --help
if [[ "${1:-}" != "--list" && "${1:-}" != "--help" && "${1:-}" != "-h" && $# -gt 0 ]]; then
    detect_tools
fi

# ── Valgrind setup ───────────────────────────────────────────────────────────
if [[ "$VALGRIND" == "1" ]]; then
    if ! command -v valgrind >/dev/null 2>&1; then
        echo "error: --valgrind requested but valgrind is not installed" >&2
        exit 1
    fi
    _VALGRIND_OPTS="--error-exitcode=1 --leak-check=full --show-leak-kinds=all --suppressions=$SCRIPT_DIR/rust-valgrind.supp"
    _TARGET_TRIPLE=$(rustc --print host-tuple)
    _TARGET_RUNNER_VAR="CARGO_TARGET_$(printf '%s' "$_TARGET_TRIPLE" | tr '[:lower:]-' '[:upper:]_')_RUNNER"
    export "${_TARGET_RUNNER_VAR}=valgrind ${_VALGRIND_OPTS}"
    echo -e "${CYAN}Valgrind enabled (${_TARGET_TRIPLE}) — Rust test binaries will run under valgrind${NC}"
    unset _VALGRIND_OPTS _TARGET_TRIPLE _TARGET_RUNNER_VAR
fi

# ── Job tracking ────────────────────────────────────────────────────────────
declare -A JOB_STATUS=()
declare -A JOB_SECS=()
FAILED_JOBS=()

ALL_JOBS=(build fmt lint-workflows clippy doc test)

# Job dependencies — mirrors the 'needs:' fields in .github/workflows/ci.yml.
declare -A JOB_DEPS=(
    [clippy]="build"
    [doc]="build"
    [test]="build"
    # canary: no deps — it patches Cargo.toml and does its own full build cycle
)

# ── Utilities ───────────────────────────────────────────────────────────────
step() { echo -e "\n${BOLD}${BLUE}▶ $*${NC}"; }
ok()   { echo -e "${GREEN}✔  $*${NC}"; }
fail() { echo -e "${RED}✘  $*${NC}"; }
warn() { echo -e "${YELLOW}!  $*${NC}"; }

run_job() {
    local name="$1"
    shift

    if [[ "$NO_DEPS" == "0" ]]; then
        local dep
        for dep in ${JOB_DEPS[$name]:-}; do
            if [[ -z "${JOB_STATUS[$dep]:-}" ]]; then
                dispatch_job "$dep"
            fi
            if [[ "${JOB_STATUS[$dep]}" != "PASS" ]]; then
                JOB_STATUS[$name]="SKIP"
                warn "[$name] skipped — '$dep' did not pass"
                return 0
            fi
        done
    fi

    local t0; t0=$(date +%s)
    step "[$name]"
    if "$@"; then
        local t1; t1=$(date +%s)
        JOB_STATUS[$name]="PASS"
        JOB_SECS[$name]=$((t1 - t0))
        ok "[$name] passed (${JOB_SECS[$name]}s)"
    else
        local t1; t1=$(date +%s)
        JOB_STATUS[$name]="FAIL"
        JOB_SECS[$name]=$((t1 - t0))
        FAILED_JOBS+=("$name")
        fail "[$name] FAILED (${JOB_SECS[$name]}s)"
    fi
}

# ── Individual job implementations ──────────────────────────────────────────

job_build() {
    if [[ "$has_cargo" -eq 0 ]]; then
        fail "cargo is required but not found (install from https://rustup.rs/)"
        return 1
    fi

    echo "Building workspace (debug, all targets)…"
    cargo build --workspace --all-targets
}

job_fmt() {
    if [[ "$has_cargo" -eq 0 ]]; then
        fail "cargo is required but not found"
        return 1
    fi
    if [[ "$has_rustfmt" -eq 0 ]]; then
        fail "rustfmt is required (install with: rustup component add rustfmt)"
        return 1
    fi

    echo "Checking formatting…"
    cargo fmt --all -- --check
}

job_lint_workflows() {
    echo "Validating GitHub Actions workflow files…"

    local workflows=()
    while IFS= read -r -d '' f; do
        workflows+=("$f")
    done < <(find .github/workflows -name '*.yml' -print0 2>/dev/null)

    if [[ ${#workflows[@]} -eq 0 ]]; then
        warn "No workflow files found in .github/workflows/"
        return 0
    fi

    echo "Found ${#workflows[@]} workflow file(s)"

    if [[ "$has_actionlint" -eq 1 ]]; then
        echo "Using actionlint…"
        actionlint "${workflows[@]}"
        return
    fi

    warn "actionlint not found — falling back to yamllint (install from: https://github.com/rhysd/actionlint)"

    if [[ "$has_yamllint" -eq 1 ]]; then
        yamllint \
            -d "{extends: default, rules: {truthy: disable, line-length: {max: 120}}}" \
            "${workflows[@]}"
    else
        warn "yamllint not found — skipping workflow validation"
        warn "Install with: pip install yamllint  (or install actionlint)"
        return 0
    fi
}

job_clippy() {
    if [[ "$has_cargo" -eq 0 ]]; then
        fail "cargo is required but not found"
        return 1
    fi
    if [[ "$has_clippy" -eq 0 ]]; then
        fail "clippy is required (install with: rustup component add clippy)"
        return 1
    fi

    echo "Running Clippy…"
    cargo clippy --all-targets -- -D warnings
}

job_doc() {
    if [[ "$has_cargo" -eq 0 ]]; then
        fail "cargo is required but not found"
        return 1
    fi

    echo "Building rustdoc…"
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps || return 1

    if [[ "$has_mdbook" -eq 0 ]]; then
        warn "mdbook not found — skipping book build (install with: cargo install mdbook)"
        return 0
    fi

    if [[ -f docs/book.toml ]]; then
        echo "Building mdBook…"
        mdbook build docs/
    fi
}

job_test() {
    if [[ "$has_cargo" -eq 0 ]]; then
        fail "cargo is required but not found"
        return 1
    fi

    echo "Running full test suite…"
    # Use explicit || return so failures propagate even when called from an `if`
    # statement (which suppresses set -e for the entire function body).
    cargo test --workspace --all-targets || return 1
    cargo build -p native-ossl --examples || return 1
    while IFS= read -r atest; do
        atest="${atest#"${atest%%[![:space:]]*}"}"
        [[ -z "$atest" ]] && continue
        echo
        echo "Running example '$atest':"
        echo "------------------------"
        cargo run -p native-ossl --example "$atest" -- --no-capture || return 1
    done < <(cargo run -p native-ossl --color never --example 2>&1 | grep -E '^   ')
}

# ── Canary — test against upstream rustls main ──────────────────────────────
# Not included in ALL_JOBS; must be requested explicitly.
# Requires network access and temporarily patches Cargo.toml.
job_canary() {
    if [[ "$has_cargo" -eq 0 ]]; then
        fail "cargo is required but not found"
        return 1
    fi

    local root_backup="Cargo.toml.canary-backup"
    local sub_backup="rustls-native-ossl/Cargo.toml.canary-backup"

    for bak in "$root_backup" "$sub_backup"; do
        if [[ -f "$bak" ]]; then
            local orig="${bak%.canary-backup}"
            echo -e "${YELLOW}WARNING: stale $bak found — a previous canary run may have been interrupted${NC}"
            echo "Restoring $orig and continuing…"
            mv "$bak" "$orig"
        fi
    done

    echo "Patching Cargo.toml files to use rustls/rustls-pki-types from git main…"
    cp Cargo.toml "$root_backup"
    cp rustls-native-ossl/Cargo.toml "$sub_backup"
    # shellcheck disable=SC2064
    trap "
        for bak in '$root_backup' '$sub_backup'; do
            orig=\"\${bak%.canary-backup}\"
            if [[ -f \"\$bak\" ]]; then
                mv \"\$bak\" \"\$orig\" && echo \"Restored \$orig\" || echo \"WARNING: failed to restore \$orig\" >&2
            fi
        done
    " RETURN

    # Replace workspace dependencies with git sources so any upstream
    # version (including 0.24.0-dev) is accepted without [patch] compat issues
    sed -i 's|^rustls[[:space:]]*=.*|rustls = { git = "https://github.com/rustls/rustls", branch = "main", default-features = false }|' Cargo.toml
    sed -i 's|^rustls-pki-types[[:space:]]*=.*|rustls-pki-types = { git = "https://github.com/rustls/pki-types", branch = "main" }|' Cargo.toml

    # Verify root Cargo.toml substitutions succeeded
    grep -q 'git = "https://github.com/rustls/rustls"' Cargo.toml \
        || { fail "sed substitution failed: rustls git source not found in Cargo.toml"; return 1; }
    grep -q 'git = "https://github.com/rustls/pki-types"' Cargo.toml \
        || { fail "sed substitution failed: rustls-pki-types git source not found in Cargo.toml"; return 1; }

    # 0.24 removed the "std" and "tls12" features (always enabled);
    # "webpki" must be explicitly enabled (was default in 0.23)
    sed -i 's|rustls = { workspace = true, features = \["std"\] }|rustls = { workspace = true, features = ["webpki"] }|' rustls-native-ossl/Cargo.toml
    sed -i 's|tls12[[:space:]]*=.*\["rustls/tls12"\]|tls12 = []|' rustls-native-ossl/Cargo.toml

    # Verify subcrate Cargo.toml substitutions succeeded
    grep -q 'features = \["webpki"\]' rustls-native-ossl/Cargo.toml \
        || { fail "sed substitution failed: webpki feature not found in rustls-native-ossl/Cargo.toml"; return 1; }
    grep -q '^tls12 = \[\]' rustls-native-ossl/Cargo.toml \
        || { fail "sed substitution failed: tls12 override not found in rustls-native-ossl/Cargo.toml"; return 1; }

    echo "Updating lockfile…"
    cargo update || return 1
    echo "Building workspace against upstream main…"
    cargo build --workspace --all-targets --features rustls-native-ossl/rustls-0-24 || return 1
    echo "Running clippy against upstream main…"
    if ! cargo clippy --all-targets --features rustls-native-ossl/rustls-0-24 -- -D warnings; then
        echo -e "${YELLOW}WARNING: clippy reported issues against upstream main (non-fatal for canary)${NC}"
    fi
    echo "Running tests against upstream main…"
    cargo test --workspace --all-targets --features rustls-native-ossl/rustls-0-24 || return 1
}

# ── Dispatch table ───────────────────────────────────────────────────────────
dispatch_job() {
    case "$1" in
        build)          run_job build          job_build ;;
        fmt)            run_job fmt            job_fmt ;;
        lint-workflows) run_job lint-workflows job_lint_workflows ;;
        clippy)         run_job clippy         job_clippy ;;
        doc)            run_job doc            job_doc ;;
        test)           run_job test           job_test ;;
        canary)         run_job canary         job_canary ;;
        *)
            echo "Unknown job: $1" >&2
            echo "Run '$0 --list' for available jobs." >&2
            exit 1
            ;;
    esac
}

# ── Summary ──────────────────────────────────────────────────────────────────
print_summary() {
    local total_start="$1"
    local total_end; total_end=$(date +%s)

    echo
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}CI Summary${NC}"
    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

    local display_jobs=("${ALL_JOBS[@]}")
    local all_jobs_str=" ${ALL_JOBS[*]} "
    local job
    for job in "${REQUESTED_JOBS[@]}"; do
        [[ "$all_jobs_str" == *" $job "* ]] || display_jobs+=("$job")
    done

    for job in "${display_jobs[@]}"; do
        local status="${JOB_STATUS[$job]:-}"
        [[ -z "$status" ]] && continue
        local secs="${JOB_SECS[$job]:-0}"
        if [[ "$status" == "PASS" ]]; then
            printf "  ${GREEN}%-20s PASS${NC}  (%ds)\n" "$job" "$secs"
        elif [[ "$status" == "FAIL" ]]; then
            printf "  ${RED}%-20s FAIL${NC}  (%ds)\n" "$job" "$secs"
        else
            printf "  ${YELLOW}%-20s SKIP${NC}  (dep failed)\n" "$job"
        fi
    done

    echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "Total time: $((total_end - total_start))s"

    if [[ ${#FAILED_JOBS[@]} -gt 0 ]]; then
        echo -e "${RED}${BOLD}FAILED: ${FAILED_JOBS[*]}${NC}"
        return 1
    else
        echo -e "${GREEN}${BOLD}All jobs passed.${NC}"
        return 0
    fi
}

# ── Help ─────────────────────────────────────────────────────────────────────
print_help() {
    cat <<EOF
Usage: $(basename "$0") [--no-color] [--valgrind] <job> [job ...]

Run CI jobs locally, mirroring .github/workflows/ci.yml.

Special targets:
  all          Run every job in order

Available jobs:
$(printf '  %s\n' "${ALL_JOBS[@]}")

Extra jobs (not included in 'all'):
  canary       Build and test against upstream rustls main (requires network)

Options:
  --list         Print available job names and exit
  --no-color     Disable ANSI colour output (also: NO_COLOR=1)
  --no-deps      Skip prerequisite checks and auto-runs.  Useful inside
                 GitHub Actions where the workflow enforces ordering via 'needs:'.
  --valgrind     Run Rust test binaries under Valgrind.
                 Uses CARGO_TARGET_<TRIPLE>_RUNNER=valgrind.
                 Valgrind must be installed; exits with an error otherwise.

Environment:
  CARGO_TARGET_DIR   Redirect Cargo build output to an isolated directory.

Examples:
  $(basename "$0") all
  $(basename "$0") build test
  $(basename "$0") --no-color all
  $(basename "$0") --valgrind test
  CARGO_TARGET_DIR=/tmp/native-ossl-target $(basename "$0") all
EOF
}

# ── Entry point ──────────────────────────────────────────────────────────────
if [[ $# -eq 0 ]]; then
    print_help
    exit 0
fi

if [[ "${1:-}" == "--list" ]]; then
    printf '%s\n' all "${ALL_JOBS[@]}" canary
    exit 0
fi

REQUESTED_JOBS=()
for arg in "$@"; do
    if [[ "$arg" == "all" ]]; then
        REQUESTED_JOBS+=("${ALL_JOBS[@]}")
    else
        REQUESTED_JOBS+=("$arg")
    fi
done

T0=$(date +%s)

for job in "${REQUESTED_JOBS[@]}"; do
    dispatch_job "$job"
done

print_summary "$T0"
