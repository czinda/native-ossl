# openssl-origin/

Generated data — **not committed to git** (see `.gitignore`).

| Path | Contents |
|------|----------|
| `openssl-version.txt` | Version string of the OpenSSL used for extraction |
| `apis/all-functions.list` | All non-deprecated public OpenSSL functions |
| `apis/<subsystem>.list` | Per-subsystem function lists |
| `coverage/bound.list` | Functions in native-ossl-sys allowlist |
| `coverage/used.list` | Functions called via `sys::` in native-ossl |
| `coverage/bound-not-used.list` | Bound but not yet wrapped |
| `coverage/version-gated.list` | `sys::` calls inside `#[cfg(ossl*)]` blocks |
| `gap-report.md` | Latest gap analysis (ingest this into wiki/content/) |
| `src/` | Sparse OpenSSL git clone (only `util/` fetched) |

Regenerate everything with:

```bash
bash wiki/scripts/update-wiki.sh
```
