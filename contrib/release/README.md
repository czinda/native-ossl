# release.py — native-ossl release automation

Automates changelog generation, version bumping, tagging, and publishing the
native-ossl crates to crates.io in the correct dependency order.

The release process is split into two explicit phases so that the changelog
commit can be reviewed via a pull request before anything is pushed to crates.io.

## Quick start

```
# ── Phase 1: prepare (on release branch) ────────────────────────────────────

# Preview changelog generation and version changes (no files written):
./contrib/release/release.py

# Preview a version bump to 0.2.0:
./contrib/release/release.py 0.2.0

# Commit changelogs and tag (current version, no bump):
./contrib/release/release.py --do-run

# Bump version, commit, and tag:
./contrib/release/release.py --do-run 0.2.0

# Then push and open a PR (script prints the exact commands):
#   git push origin <branch> --tags
#   <open PR, wait for merge>
#   git checkout main && git pull

# ── Phase 2: publish (from merged main) ─────────────────────────────────────

# Publish all crates to crates.io in dependency order:
./contrib/release/release.py --do-run --no-publish   # dry-run of publish step
./contrib/release/release.py --do-run                # actually publish
```

## How it works

### Phase 1 — prepare

1. Reads the current workspace version from `Cargo.toml`.
2. If a new version is supplied, bumps `[workspace.package] version` and all
   inter-crate dependency specs.
3. Generates changelog entries from git history for each publishable crate using
   a keyword- and size-based scoring heuristic.
4. Updates `CHANGELOG.md` in each crate directory (renames `[Unreleased]` →
   `[VERSION] — today` and prepends a fresh `[Unreleased]` section).
5. Runs `cargo check --workspace` to verify the version bump is self-consistent.
6. Runs `./contrib/ci/local-ci.sh all` to ensure CI is green (skip with `--skip-ci`).
7. Runs `cargo publish --dry-run` for each crate to catch packaging errors early.
8. Commits the changelog and version changes with `release: vVERSION`.
9. Creates a signed annotated tag `vVERSION` (unsigned with `--no-sign`).

### Phase 2 — publish

Reads `contrib/release/publish-order` and publishes each crate to crates.io in
that order, waiting 30 seconds between publishes (configurable with `--delay`)
for the index to propagate.  Skips crates already published at that version.

## Options

```
./contrib/release/release.py [VERSION] [OPTIONS]

VERSION   Version to release (default: current workspace version).

--do-run          Execute the release: write files, commit, tag, and publish
--no-publish      With --do-run: commit and tag, but skip cargo publish
--skip-ci         Skip running contrib/ci/local-ci.sh (CI assumed green)
--no-sign         Create an unsigned annotated tag instead of a signed one
--delay SECS      Seconds to wait between cargo publish calls (default: 30)
```

## Commit scoring

The changelog generator scores each commit by keyword, conventional-commit
type, and change size (files + lines).  Commits scoring below the threshold
are silently excluded.  High-value keywords: `security`, `feat`, `fix`,
`implement`, `breaking`.  Penalty keywords: `clippy`, `fmt`, `whitespace`,
`typo`, `readme`, `chore`.

## publish-order

`contrib/release/publish-order` lists workspace-relative crate paths, one per
line, in dependency order.  `native-ossl-sys` is listed first because
`native-ossl` declares it as a dependency.

```
native-ossl-sys
native-ossl
```

Comments (lines starting with `#`) and blank lines are ignored.

## First release checklist

- [ ] Create `CHANGELOG.md` in `native-ossl-sys/` and `native-ossl/` with an
      `## [Unreleased]` section.
- [ ] Verify crates.io metadata in each `Cargo.toml`: `description`, `license`,
      `repository`, `keywords`, `categories`.
- [ ] Run `cargo publish --dry-run -p native-ossl-sys` and
      `cargo publish --dry-run -p native-ossl` to catch packaging errors.
- [ ] Create an API token on crates.io and run `cargo login`.
- [ ] Run the full release: `./contrib/release/release.py --do-run 0.1.0`.
