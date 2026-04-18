#!/usr/bin/env bash
# Master update: fetch OpenSSL APIs → extract coverage → generate gap report.
# After running, ingest the report via Claude Code:
#   /wiki-ingest wiki/openssl-origin/gap-report.md --wiki wiki/content

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WIKI_DIR="$(dirname "$SCRIPT_DIR")"

echo "╔══════════════════════════════════════════════════════╗"
echo "║         native-ossl API coverage update              ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

echo "── Step 1: Fetch OpenSSL API lists ──────────────────────"
bash "$SCRIPT_DIR/fetch-openssl-apis.sh"
echo ""

echo "── Step 2: Extract native-ossl coverage ─────────────────"
bash "$SCRIPT_DIR/extract-coverage.sh"
echo ""

echo "── Step 3: Generate gap report ──────────────────────────"
bash "$SCRIPT_DIR/gap-report.sh"
echo ""

REPORT="$WIKI_DIR/openssl-origin/gap-report.md"

echo "════════════════════════════════════════════════════════"
echo "Update complete."
echo ""
echo "Gap report: $REPORT"
echo ""
echo "To ingest into the wiki, run in Claude Code:"
echo ""
echo "  /wiki-ingest wiki/openssl-origin/gap-report.md --wiki wiki/content"
echo ""
echo "To query the wiki afterwards:"
echo ""
echo "  /wiki-query \"what SSL_CTX functions are missing?\" --wiki wiki/content"
echo "════════════════════════════════════════════════════════"
