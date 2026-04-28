#!/bin/bash
# copr-chain-build.sh — submit native-ossl packages to COPR in dependency order.
#
# Build plan (three sequential stages):
#
#   Stage 1 — no native-ossl deps:
#     rust-native-ossl-sys
#
#   Stage 2 (after 1) — needs rust-native-ossl-sys-devel:
#     rust-native-ossl
#
#   Stage 3 (after 2, parallel) — needs rust-native-ossl-devel:
#     rust-ring-native-ossl
#     rust-rustls-native-ossl
#
# Usage:
#   copr-chain-build.sh [OPTIONS] COPR_PROJECT
#
# Options:
#   -d, --srpm-dir DIR     Directory containing *.src.rpm files
#                          (default: directory of this script)
#   -r, --chroot CHROOT    Add a chroot to build in (may be repeated;
#                          default: whatever the project has enabled)
#   -n, --dry-run          Print copr-cli commands without running them
#   -w, --wait             Wait for the final stage and report status
#   -h, --help             Show this help
#
# Examples:
#   copr-chain-build.sh @mygroup/native-ossl
#   copr-chain-build.sh --chroot fedora-42-x86_64 --wait myuser/native-ossl-staging
#   copr-chain-build.sh --srpm-dir /tmp/srpms --dry-run @mygroup/native-ossl

set -euo pipefail

die()  { echo "ERROR: $*" >&2; exit 1; }
info() { echo "[$(date '+%H:%M:%S')] $*"; }
warn() { echo "WARN:  $*" >&2; }

usage() {
    sed -n '/^# Usage:/,/^[^#]/{ /^#/{ s/^# \{0,2\}//; p }; /^[^#]/q }' "$0"
    exit 0
}

extract_build_id() {
    local output="$1"
    local id
    id=$(echo "$output" | grep -oP '(?<=Created builds: )\d+' | tail -1)
    [[ -n "$id" ]] || die "Could not parse build ID from copr-cli output:\n$output"
    echo "$id"
}

find_srpm() {
    local name="$1" dir="$2"
    local found
    # shellcheck disable=SC2012
    found=$(ls -1 "$dir"/"$name"-[0-9]*.src.rpm 2>/dev/null | sort -V | tail -1)
    echo "$found"
}

submit() {
    local label="$1" srpm="$2"
    shift 2

    [[ -f "$srpm" ]] || die "SRPM not found: $srpm"

    local cmd=(copr-cli build --nowait "${CHROOT_ARGS[@]}" "$@" "$COPR_PROJECT" "$srpm")

    info "Submitting $label" >&2
    info "  $(basename "$srpm")" >&2
    if [[ "$DRY_RUN" == 1 ]]; then
        echo "  [dry-run] ${cmd[*]}" >&2
        echo "9999999"
        return
    fi

    local out
    out=$("${cmd[@]}" 2>&1) || die "copr-cli failed for $label:\n$out"
    echo "$out" | grep -v '^$' | sed 's/^/  /' >&2
    extract_build_id "$out"
}

# ── argument parsing ──────────────────────────────────────────────────────────

SRPM_DIR="$(cd "$(dirname "$0")" && pwd)"
CHROOT_ARGS=()
DRY_RUN=0
WAIT=0
COPR_PROJECT=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        -d|--srpm-dir)   SRPM_DIR="$2"; shift 2 ;;
        -r|--chroot)     CHROOT_ARGS+=(-r "$2"); shift 2 ;;
        -n|--dry-run)    DRY_RUN=1; shift ;;
        -w|--wait)       WAIT=1; shift ;;
        -h|--help)       usage ;;
        -*)              die "Unknown option: $1" ;;
        *)               COPR_PROJECT="$1"; shift ;;
    esac
done

[[ -n "$COPR_PROJECT" ]] || die "COPR_PROJECT is required.  Run with --help for usage."
[[ -d "$SRPM_DIR" ]]     || die "SRPM directory not found: $SRPM_DIR"

# ── locate SRPMs ──────────────────────────────────────────────────────────────

ALL_PKGS=(
    rust-native-ossl-sys
    rust-native-ossl
    rust-ring-native-ossl
    rust-rustls-native-ossl
)

declare -A SRPM_PATH
for pkg in "${ALL_PKGS[@]}"; do
    path=$(find_srpm "$pkg" "$SRPM_DIR")
    if [[ -z "$path" ]]; then
        warn "SRPM not found for $pkg in $SRPM_DIR — will skip"
    else
        SRPM_PATH[$pkg]="$path"
        info "Found: $(basename "$path")"
    fi
done
echo ""

# ── stage 1: native-ossl-sys (no native-ossl deps) ───────────────────────────

[[ -v SRPM_PATH[rust-native-ossl-sys] ]] \
    || die "rust-native-ossl-sys SRPM not found in $SRPM_DIR"

info "=== Stage 1 — rust-native-ossl-sys ===" >&2
A1=$(submit "rust-native-ossl-sys" "${SRPM_PATH[rust-native-ossl-sys]}")
info "  → build ID $A1" >&2
echo ""

# ── stage 2: native-ossl (needs rust-native-ossl-sys-devel) ──────────────────

[[ -v SRPM_PATH[rust-native-ossl] ]] \
    || die "rust-native-ossl SRPM not found in $SRPM_DIR"

info "=== Stage 2 — rust-native-ossl (after stage 1) ===" >&2
A2=$(submit "rust-native-ossl" "${SRPM_PATH[rust-native-ossl]}" --after-build-id "$A1")
info "  → build ID $A2" >&2
echo ""

# ── stage 3: ring-native-ossl + rustls-native-ossl (parallel, after stage 2) ─
# Both crates depend on rust-native-ossl-devel but not on each other, so they
# are submitted simultaneously with the same --after-build-id constraint.

[[ -v SRPM_PATH[rust-ring-native-ossl] ]] \
    || die "rust-ring-native-ossl SRPM not found in $SRPM_DIR"
[[ -v SRPM_PATH[rust-rustls-native-ossl] ]] \
    || die "rust-rustls-native-ossl SRPM not found in $SRPM_DIR"

info "=== Stage 3 — ring-native-ossl + rustls-native-ossl (parallel, after stage 2) ===" >&2
A3R=$(submit "rust-ring-native-ossl"   "${SRPM_PATH[rust-ring-native-ossl]}"   --after-build-id "$A2")
info "  → ring build ID $A3R" >&2
A3T=$(submit "rust-rustls-native-ossl" "${SRPM_PATH[rust-rustls-native-ossl]}" --after-build-id "$A2")
info "  → rustls build ID $A3T" >&2
echo ""

# ── summary ───────────────────────────────────────────────────────────────────

info "=== Submitted 4 builds to $COPR_PROJECT ==="
info "  S1 (native-ossl-sys):    $A1"
info "  S2 (native-ossl):        $A2"
info "  S3 (ring-native-ossl):   $A3R"
info "  S3 (rustls-native-ossl): $A3T"
echo ""
info "COPR will start stage 2 after stage 1 succeeds, then stage 3 after stage 2."
info "Monitor at: https://copr.fedorainfracloud.org/coprs/${COPR_PROJECT}/builds/"
echo ""

if [[ "$WAIT" == 1 ]]; then
    info "Waiting for Stage 3 builds ($A3R and $A3T)..."
    if [[ "$DRY_RUN" == 1 ]]; then
        info "[dry-run] would run: copr-cli watch-build $A3R $A3T"
    else
        rc=0
        copr-cli watch-build "$A3R" || rc=$?
        copr-cli watch-build "$A3T" || rc=$?
        if [[ $rc -eq 0 ]]; then
            info "All builds SUCCEEDED."
        else
            die "One or more stage 3 builds FAILED.  Check the COPR web UI."
        fi
    fi
fi
