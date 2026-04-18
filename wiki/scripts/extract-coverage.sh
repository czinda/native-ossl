#!/usr/bin/env bash
# Analyze native-ossl source to build coverage lists.
#
# Outputs (in wiki/openssl-origin/coverage/):
#   bound.list          every OpenSSL symbol in native-ossl-sys allowlist
#   used.list           every distinct sys::SYMBOL call in native-ossl/src/
#   version-gated.list  sys:: calls that appear inside #[cfg(ossl*|ossl_*)] blocks

set -euo pipefail
export LANG=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WIKI_DIR="$(dirname "$SCRIPT_DIR")"
REPO_ROOT="$(dirname "$WIKI_DIR")"
COVERAGE_DIR="$WIKI_DIR/openssl-origin/coverage"

mkdir -p "$COVERAGE_DIR"

BUILD_RS="$REPO_ROOT/native-ossl-sys/build.rs"
SRC_DIR="$REPO_ROOT/native-ossl/src"

[[ -f "$BUILD_RS" ]] || { echo "ERROR: $BUILD_RS not found"; exit 1; }
[[ -d "$SRC_DIR"  ]] || { echo "ERROR: $SRC_DIR not found"; exit 1; }

echo "=== Extracting native-ossl coverage ==="

# ── Bound functions: everything in build.rs allowlist_function / allowlist_item ──
# The build.rs uses two patterns:
#   for sym in ["A", "B", ...] { b = b.allowlist_function(sym); }   ← loop arrays
#   b = b.allowlist_item("LITERAL");                                 ← single calls
# allowlist_type entries are struct types, not callable — skip them.
{
    # Extract string literals from for-loop arrays
    awk '
        /for sym in \[/ { p=1; next }
        p && /\]/ { p=0; next }
        p {
            gsub(/[[:space:],;"{}]/, "")
            if (length > 0) print
        }
    ' "$BUILD_RS" | grep -E '^[A-Za-z]'

    # Extract literals from single .allowlist_function("X") / .allowlist_item("X") calls
    grep -oP '\.(allowlist_function|allowlist_item)\("\K[A-Za-z][A-Za-z0-9_]+(?=")' "$BUILD_RS"
} | sort -u > "$COVERAGE_DIR/bound.list"
echo "  bound in native-ossl-sys: $(wc -l < "$COVERAGE_DIR/bound.list") symbols"

# ── Used functions: all sys::NAME calls across native-ossl/src/ ───────────────
# Match `sys::IDENTIFIER` where IDENTIFIER starts with an uppercase letter
# (OpenSSL public API convention) to avoid catching Rust type aliases.
grep -rh 'sys::' "$SRC_DIR"/ 2>/dev/null \
    | grep -oP 'sys::\K[A-Z][A-Za-z0-9_]+' \
    | sort -u \
    > "$COVERAGE_DIR/used.list"
echo "  called in native-ossl:    $(wc -l < "$COVERAGE_DIR/used.list") distinct symbols"

# ── Version-gated: sys:: calls inside cfg-gated blocks ───────────────────────
# Collect cfg flags the codebase uses.
cfg_flags=(ossl307 ossl310 ossl320 ossl350 ossl_v400 ossl_slhdsa ossl_mldsa ossl_mlkem)

# We do a two-pass approach: grab lines that contain both a cfg flag and sys::
# in close proximity (within 5 lines using awk).  Simpler: just grep for any
# line that has sys:: inside a file that also has the cfg flag — good enough
# for the purpose of flagging gated symbols.

for flag in "${cfg_flags[@]}"; do
    # Files that reference this cfg flag at all
    mapfile -t flagged_files < <(
        grep -rl "cfg($flag)" "$SRC_DIR"/ 2>/dev/null || true
    )
    for f in "${flagged_files[@]}"; do
        # Extract sys:: calls from lines that follow #[cfg(...ossl...)]
        awk -v flag="$flag" '
            /cfg\('"$flag"'\)/ { in_block=1; next }
            in_block && /sys::/ {
                while (match($0, /sys::[A-Z][A-Za-z0-9_]+/)) {
                    print substr($0, RSTART+5, RLENGTH-5)
                    $0 = substr($0, RSTART+RLENGTH)
                }
                in_block=0
            }
            /^[[:space:]]*[^#]/ { in_block=0 }
        ' "$f"
    done
done | sort -u > "$COVERAGE_DIR/version-gated.list"
echo "  version-gated symbols:    $(wc -l < "$COVERAGE_DIR/version-gated.list")"

# ── Bound but not used (API exposed but not wrapped) ─────────────────────────
comm -23 \
    <(grep -E '^[A-Z]' "$COVERAGE_DIR/bound.list" | sort) \
    <(sort "$COVERAGE_DIR/used.list") \
    > "$COVERAGE_DIR/bound-not-used.list"
echo "  bound but not wrapped:    $(wc -l < "$COVERAGE_DIR/bound-not-used.list") symbols"

echo "Done. Coverage data in $COVERAGE_DIR/"
