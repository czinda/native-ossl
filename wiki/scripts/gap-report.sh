#!/usr/bin/env bash
# Generate a markdown gap report comparing OpenSSL public API vs native-ossl coverage.
# Output: wiki/openssl-origin/gap-report.md
#
# Run fetch-openssl-apis.sh and extract-coverage.sh first.

set -euo pipefail
export LANG=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WIKI_DIR="$(dirname "$SCRIPT_DIR")"
REPO_ROOT="$(dirname "$WIKI_DIR")"
ORIGIN_DIR="$WIKI_DIR/openssl-origin"
APIS_DIR="$ORIGIN_DIR/apis"
COVERAGE_DIR="$ORIGIN_DIR/coverage"
REPORT="$ORIGIN_DIR/gap-report.md"
DATE=$(date +%Y-%m-%d)

# ── Validate inputs ────────────────────────────────────────────────────────────
for f in "$APIS_DIR/all-functions.list" "$COVERAGE_DIR/bound.list" "$COVERAGE_DIR/used.list"; do
    [[ -f "$f" ]] || { echo "ERROR: $f not found — run fetch-openssl-apis.sh and extract-coverage.sh first"; exit 1; }
done

OSSL_VERSION=$(cat "$ORIGIN_DIR/openssl-version.txt" 2>/dev/null || echo "unknown")
NATIVE_VERSION=$(grep '^version' "$REPO_ROOT/native-ossl/Cargo.toml" 2>/dev/null \
    | head -1 | grep -oP '"[^"]+"' | tr -d '"' || echo "unknown")

TOTAL_OSSL=$(wc -l < "$APIS_DIR/all-functions.list")
TOTAL_BOUND=$(wc -l < "$COVERAGE_DIR/bound.list")
TOTAL_USED=$(wc -l < "$COVERAGE_DIR/used.list")
TOTAL_UNBOUND=$(comm -23 <(sort "$APIS_DIR/all-functions.list") <(sort "$COVERAGE_DIR/bound.list") | grep -c .)
TOTAL_NOT_WRAPPED=$(wc -l < "$COVERAGE_DIR/bound-not-used.list")

# ── Subsystem metadata ─────────────────────────────────────────────────────────
# name:display_name  (order determines report order)
declare -a SUBSYSTEMS=(
    "evp-digest:EVP Digest (hash)"
    "evp-cipher:EVP Cipher (symmetric)"
    "evp-mac:EVP MAC (HMAC/CMAC)"
    "evp-kdf:EVP KDF"
    "evp-rand:EVP RAND"
    "evp-pkey:EVP PKEY (asymmetric)"
    "evp-signature:EVP SIGNATURE (vtable)"
    "bio:BIO (I/O)"
    "x509-main:X.509 Certificates"
    "x509-crl:X.509 CRL"
    "x509-store:X.509 Store / Verify"
    "ocsp:OCSP"
    "pkcs12:PKCS#12"
    "asn1:ASN.1 / OBJ"
    "ssl:TLS/SSL"
    "rand:RAND (legacy)"
    "bignum:BigNum"
    "err:Error handling"
    "ossl-param:OSSL_PARAM"
    "ossl-lib-ctx:Library Context / Providers"
    "pem:PEM encoding"
    "pkcs:PKCS#7 / PKCS#8"
    "stack:OPENSSL_STACK"
    "crypto-util:CRYPTO / OPENSSL utilities"
)

# ── Helper: subsystem stats ────────────────────────────────────────────────────
# Prints: ossl_n bound_n used_n unbound_n bnw_n
# Uses wc -l (always exits 0) instead of grep -c (exits 1 on zero matches).
subsys_stats() {
    local list="$1"
    local ossl_n bound_n used_n unbound_n bnw_n
    ossl_n=$(wc -l < "$list")
    bound_n=$(comm -12 <(sort "$list") <(sort "$COVERAGE_DIR/bound.list") | wc -l)
    used_n=$(comm -12 <(sort "$list") <(sort "$COVERAGE_DIR/used.list") | wc -l)
    unbound_n=$(comm -23 <(sort "$list") <(sort "$COVERAGE_DIR/bound.list") | wc -l)
    bnw_n=$(comm -23 \
        <(comm -12 <(sort "$list") <(sort "$COVERAGE_DIR/bound.list")) \
        <(sort "$COVERAGE_DIR/used.list") | wc -l)
    # Strip leading whitespace that wc -l may produce on some systems
    echo "${ossl_n// /} ${bound_n// /} ${used_n// /} ${unbound_n// /} ${bnw_n// /}"
}

# ── Write report ───────────────────────────────────────────────────────────────
{
cat <<HEADER
# OpenSSL ↔ native-ossl API Gap Report

**Generated:** $DATE
**OpenSSL:** $OSSL_VERSION
**native-ossl:** $NATIVE_VERSION

## Summary

| Metric | Count |
|--------|------:|
| OpenSSL public API functions (non-deprecated) | $TOTAL_OSSL |
| Bound in native-ossl-sys (FFI allowlist) | $TOTAL_BOUND |
| Called in native-ossl Rust wrappers | $TOTAL_USED |
| **Unbound** (not in FFI allowlist at all) | **$TOTAL_UNBOUND** |
| **Bound but not wrapped** (sys exposed, no Rust API) | **$TOTAL_NOT_WRAPPED** |

HEADER

# Summary table
echo "## Subsystem Coverage"
echo ""
echo "| Subsystem | OpenSSL | Bound | Used | Unbound | Bound·not·wrapped |"
echo "|-----------|--------:|------:|-----:|--------:|------------------:|"

for entry in "${SUBSYSTEMS[@]}"; do
    key="${entry%%:*}"
    display="${entry#*:}"
    list="$APIS_DIR/${key}.list"
    [[ -f "$list" ]] || continue
    read -r ossl_n bound_n used_n unbound_n bnw_n < <(subsys_stats "$list")
    [[ $ossl_n -gt 0 ]] || continue
    printf "| %-30s | %7d | %5d | %4d | %7d | %17d |\n" \
        "$display" "$ossl_n" "$bound_n" "$used_n" "$unbound_n" "$bnw_n"
done

echo ""

# Detail sections
echo "## Subsystem Details"
echo ""
echo "> Each section lists: functions **bound-but-not-wrapped** (Rust API gap),"
echo "> followed by a collapsed list of **unbound** OpenSSL functions (FFI gap)."
echo ""

for entry in "${SUBSYSTEMS[@]}"; do
    key="${entry%%:*}"
    display="${entry#*:}"
    list="$APIS_DIR/${key}.list"
    [[ -f "$list" ]] || continue
    ossl_n=$(wc -l < "$list")
    [[ $ossl_n -gt 0 ]] || continue

    read -r _ bound_n used_n unbound_n bnw_n < <(subsys_stats "$list")

    echo "### $display"
    echo ""
    echo "OpenSSL: $ossl_n &ensp;|&ensp; Bound: $bound_n &ensp;|&ensp; Used: $used_n"
    echo ""

    # Bound-but-not-wrapped — high priority gap
    if [[ $bnw_n -gt 0 ]]; then
        mapfile -t bnw_list < <(
            comm -23 \
                <(comm -12 <(sort "$list") <(sort "$COVERAGE_DIR/bound.list")) \
                <(sort "$COVERAGE_DIR/used.list")
        )
        echo "**Bound in sys but not yet wrapped ($bnw_n functions):**"
        echo ""
        for fn in "${bnw_list[@]}"; do
            echo "- \`$fn\`"
        done
        echo ""
    fi

    # Unbound — lower priority but useful to know
    if [[ $unbound_n -gt 0 ]]; then
        mapfile -t unbound_list < <(
            comm -23 <(sort "$list") <(sort "$COVERAGE_DIR/bound.list")
        )
        echo "<details>"
        echo "<summary>Unbound OpenSSL functions ($unbound_n) — click to expand</summary>"
        echo ""
        for fn in "${unbound_list[@]}"; do
            echo "- \`$fn\`"
        done
        echo ""
        echo "</details>"
        echo ""
    else
        echo "_All OpenSSL functions in this subsystem are bound._"
        echo ""
    fi
done

echo "---"
echo ""
echo "_Generated by \`wiki/scripts/gap-report.sh\` · ${DATE}_"

} > "$REPORT"

echo "Gap report written to $REPORT"
printf "Total: %d OpenSSL APIs, %d bound (%d%%,) %d wrapped (%d%%)\n" \
    "$TOTAL_OSSL" \
    "$TOTAL_BOUND" "$(( TOTAL_BOUND * 100 / TOTAL_OSSL ))" \
    "$TOTAL_USED"  "$(( TOTAL_USED  * 100 / TOTAL_OSSL ))"
