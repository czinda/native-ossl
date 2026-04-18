# native-ossl API Coverage Wiki

This wiki tracks OpenSSL public API coverage in the native-ossl Rust crate.

## Directory Structure

```
wiki/
├── README.md                  this file
├── scripts/                   automation scripts
│   ├── fetch-openssl-apis.sh  extract OpenSSL public API lists
│   ├── extract-coverage.sh    analyze native-ossl bound/used functions
│   ├── gap-report.sh          generate markdown gap analysis
│   └── update-wiki.sh         run all three, then prompt for wiki-ingest
├── openssl-origin/            generated data (not committed)
│   ├── openssl-version.txt    version string of the OpenSSL used
│   ├── apis/                  per-subsystem OpenSSL function lists
│   ├── coverage/              bound.list, used.list from native-ossl
│   └── gap-report.md          latest gap analysis (ingest into content/)
└── content/                   LLM-maintained wiki (wiki-ingest/wiki-query)
    ├── index.md
    ├── log.md
    └── sources/
```

## Workflow

### First-time setup

```bash
# Pull OpenSSL API data and analyze native-ossl coverage
bash wiki/scripts/update-wiki.sh
```

The script fetches the OpenSSL API list (via git clone or `nm -D` fallback),
extracts what native-ossl-sys binds and what native-ossl wraps, and writes
`wiki/openssl-origin/gap-report.md`.

### Ingest the gap report into the wiki

In Claude Code, run:

```
/wiki-ingest wiki/openssl-origin/gap-report.md --wiki wiki/content
```

### Query the wiki

```
/wiki-query "what EVP_PKEY functions are missing from native-ossl?" --wiki wiki/content
```

### Refresh after upstream changes

Re-run `bash wiki/scripts/update-wiki.sh` whenever:
- A new OpenSSL release adds APIs
- native-ossl gains new wrappers
- You want to re-ingest updated gap data

## OpenSSL Source Options

`fetch-openssl-apis.sh` finds OpenSSL APIs in this order:

1. `OPENSSL_SOURCE_DIR` env var (OpenSSL build tree) — fastest, already used by
   the `fips-provider` feature
2. `NATIVE_OSSL_OPENSSL_SOURCES` env var — same semantics
3. Shallow git clone of the configured branch (default: `openssl-3.5`) cached in
   `wiki/openssl-origin/src/`
4. `nm -D` on the system `libcrypto.so` / `libssl.so` — always available

Set `USE_GIT=0` to skip the git clone and go straight to `nm`.
Set `OPENSSL_BRANCH=openssl-3.4` to track a different branch.
