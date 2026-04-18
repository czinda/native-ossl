#!/usr/bin/env bash
# Extract OpenSSL public API function lists into wiki/openssl-origin/apis/.
#
# Sources tried in order:
#   1. $OPENSSL_SOURCE_DIR or $NATIVE_OSSL_OPENSSL_SOURCES  (build tree)
#   2. Shallow git clone cached in wiki/openssl-origin/src/
#   3. nm -D on the system libcrypto/libssl (USE_GIT=0 skips step 2)
#
# Output: one .list file per subsystem, plus all-functions.list

set -euo pipefail
export LANG=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WIKI_DIR="$(dirname "$SCRIPT_DIR")"
ORIGIN_DIR="$WIKI_DIR/openssl-origin"
APIS_DIR="$ORIGIN_DIR/apis"
SRC_CACHE="$ORIGIN_DIR/src"

mkdir -p "$APIS_DIR"

ALL="$APIS_DIR/all-functions.list"

# ── Source: OpenSSL .num files ─────────────────────────────────────────────────

extract_from_num_files() {
    local src_root="$1"
    local count=0
    for numfile in "$src_root/util/libcrypto.num" "$src_root/util/libssl.num"; do
        [[ -f "$numfile" ]] || continue
        # Format: NAME  ORDINAL  VERSION  FLAGS
        # FLAGS = EXIST[:DEPRECATEDIN_X_Y_Z]:FUNCTION:...
        # Skip NOEXIST and deprecated entries.
        awk '
            /^#/ || /^[[:space:]]*$/ { next }
            $4 ~ /^EXIST/ && $4 !~ /DEPRECATEDIN/ { print $1 }
        ' "$numfile"
        count=$((count + 1))
    done
    if [[ $count -eq 0 ]]; then
        echo "  WARNING: no .num files found under $src_root/util/" >&2
        return 1
    fi
}

try_from_source_dir() {
    local src="${OPENSSL_SOURCE_DIR:-${NATIVE_OSSL_OPENSSL_SOURCES:-}}"
    [[ -n "$src" ]] || return 1
    [[ -d "$src/util" ]] || { echo "  WARNING: $src has no util/ directory" >&2; return 1; }
    echo "Using OpenSSL source tree at $src"
    extract_from_num_files "$src" | sort -u > "$ALL"
    # Capture version from the source tree if possible
    if [[ -f "$src/VERSION.dat" ]]; then
        awk -F= '/^MAJOR|^MINOR|^PATCH/ {v=v $2 "."} END {sub(/\.$/, "", v); print v}' \
            "$src/VERSION.dat" > "$ORIGIN_DIR/openssl-version.txt"
    fi
}

try_from_git() {
    [[ "${USE_GIT:-1}" == "1" ]] || return 1
    command -v git &>/dev/null || { echo "  git not found, skipping clone" >&2; return 1; }
    local branch="${OPENSSL_BRANCH:-openssl-3.5}"
    local remote="${OPENSSL_GIT:-https://github.com/openssl/openssl.git}"
    if [[ -d "$SRC_CACHE/.git" ]]; then
        echo "Updating cached OpenSSL clone ($branch)..."
        git -C "$SRC_CACHE" fetch --quiet origin
        git -C "$SRC_CACHE" checkout --quiet "origin/$branch" -- \
            util/libcrypto.num util/libssl.num VERSION.dat 2>/dev/null || \
        git -C "$SRC_CACHE" checkout --quiet "$branch" -- \
            util/libcrypto.num util/libssl.num VERSION.dat 2>/dev/null || true
    else
        echo "Cloning OpenSSL ($branch) — this is a sparse/shallow clone..."
        git clone --depth=1 --filter=blob:none --sparse \
            --branch "$branch" "$remote" "$SRC_CACHE"
        git -C "$SRC_CACHE" sparse-checkout set util/
    fi
    extract_from_num_files "$SRC_CACHE" | sort -u > "$ALL"
    if [[ -f "$SRC_CACHE/VERSION.dat" ]]; then
        awk -F= '/^MAJOR|^MINOR|^PATCH/ {v=v $2 "."} END {sub(/\.$/, "", v); print v}' \
            "$SRC_CACHE/VERSION.dat" > "$ORIGIN_DIR/openssl-version.txt"
    fi
}

try_from_nm() {
    echo "Falling back to nm -D on system OpenSSL libraries..."
    # Locate libcrypto and libssl via ldconfig or pkg-config
    local libcrypto="" libssl=""
    if command -v ldconfig &>/dev/null; then
        libcrypto=$(ldconfig -p 2>/dev/null | awk '/libcrypto\.so\.[0-9]/{print $NF; exit}')
        libssl=$(ldconfig -p 2>/dev/null | awk '/libssl\.so\.[0-9]/{print $NF; exit}')
    fi
    if [[ -z "$libcrypto" ]] && command -v pkg-config &>/dev/null; then
        local libdir
        libdir=$(pkg-config --variable=libdir openssl 2>/dev/null || true)
        if [[ -n "$libdir" ]]; then
            libcrypto=$(find "$libdir" -name 'libcrypto.so.*' 2>/dev/null | head -1)
            libssl=$(find "$libdir" -name 'libssl.so.*' 2>/dev/null | head -1)
        fi
    fi
    [[ -n "$libcrypto" ]] || { echo "ERROR: cannot locate libcrypto.so" >&2; exit 1; }
    for lib in "$libcrypto" ${libssl:+"$libssl"}; do
        nm --dynamic --defined-only "$lib" 2>/dev/null \
            | awk '$2 == "T" || $2 == "W" { print $3 }' \
            | grep -E '^[A-Za-z]' || true
    done | sort -u > "$ALL"
}

# Record system OpenSSL version regardless of source
record_system_version() {
    if command -v openssl &>/dev/null; then
        openssl version 2>/dev/null | awk '{print $2}' > "$ORIGIN_DIR/openssl-version.txt"
    fi
}

echo "=== Fetching OpenSSL public API list ==="
if ! try_from_source_dir 2>&1; then
    if ! try_from_git 2>&1; then
        try_from_nm
    fi
fi
record_system_version
OSSL_VERSION=$(cat "$ORIGIN_DIR/openssl-version.txt" 2>/dev/null || echo "unknown")
echo "OpenSSL: $OSSL_VERSION — $(wc -l < "$ALL") public functions"

# ── Group by subsystem ─────────────────────────────────────────────────────────

groupby() {
    local name="$1"; shift
    local file="$APIS_DIR/${name}.list"
    grep -E "$@" "$ALL" > "$file" 2>/dev/null || true
    local n
    n=$(wc -l < "$file")
    [[ $n -gt 0 ]] && printf "  %-24s %d\n" "$name" "$n"
}

echo "Grouping into subsystem lists..."

# Digest: EVP_MD_* and the core EVP_Digest* streaming functions (not DigestSign/Verify)
groupby "evp-digest"    '^(EVP_MD_|EVP_MD_CTX_|EVP_DigestInit|EVP_DigestUpdate|EVP_DigestFinal|EVP_Digest$)'

# Cipher: EVP_CIPHER_* and Encrypt/Decrypt Init/Update/Final
groupby "evp-cipher"    '^(EVP_CIPHER_|EVP_CIPHER_CTX_|EVP_Encrypt|EVP_Decrypt|EVP_CipherInit)'

# MAC: EVP_MAC_*
groupby "evp-mac"       '^EVP_MAC'

# KDF: EVP_KDF_*
groupby "evp-kdf"       '^EVP_KDF'

# RAND (EVP layer): EVP_RAND_*
groupby "evp-rand"      '^EVP_RAND'

# PKEY: EVP_PKEY_*, DigestSign*, DigestVerify* (pkey-level sign/verify with digest)
groupby "evp-pkey"      '^(EVP_PKEY|EVP_DigestSign|EVP_DigestVerify)'

# SIGNATURE vtable (provider API)
groupby "evp-signature" '^EVP_SIGNATURE'

# BIO
groupby "bio"           '^BIO_'

# X.509 CRL — more specific, checked before x509-main
groupby "x509-crl"      '^(X509_CRL_|d2i_X509_CRL|i2d_X509_CRL|PEM_(read|write)_bio_X509_CRL)'

# X.509 STORE
groupby "x509-store"    '^X509_STORE'

# X.509 main (certs, names, extensions, verification)
groupby "x509-main"     '^(X509_|d2i_X509[^_]|i2d_X509[^_]|PEM_(read|write)_bio_X509[^_C]|X509V3_)'

# OCSP
groupby "ocsp"          '^OCSP_'

# PKCS#12
groupby "pkcs12"        '^PKCS12_'

# ASN.1 and OBJ
groupby "asn1"          '^(ASN1_|OBJ_)'

# TLS/SSL
groupby "ssl"           '^(SSL_|SSL_CTX_|SSL_SESSION_|TLS_|DTLS_)'

# Legacy RAND (non-EVP)
groupby "rand"          '^RAND_'

# BigNum
groupby "bignum"        '^BN_'

# Error handling
groupby "err"           '^(ERR_|OSSL_ERR_)'

# OSSL_PARAM and OSSL_PARAM_BLD
groupby "ossl-param"    '^OSSL_PARAM'

# Library context and providers
groupby "ossl-lib-ctx"  '^(OSSL_LIB_CTX|OSSL_PROVIDER)'

# PEM encoding (catch-all for remaining PEM_* functions)
groupby "pem"           '^PEM_'

# PKCS#7 and PKCS#8
groupby "pkcs"          '^PKCS[0-9]'

# OPENSSL_sk / STACK
groupby "stack"         '^(OPENSSL_sk_|sk_)'

# CRYPTO_* and OPENSSL_* utilities
groupby "crypto-util"   '^(CRYPTO_|OPENSSL_)'

echo "Done. Subsystem lists in $APIS_DIR/"
