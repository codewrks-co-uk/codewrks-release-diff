# CODEWRKS Release Diff (`@codewrks/release-diff`)

> Published by **CODEWRKS Technologies** — [codewrks.co.uk](https://codewrks.co.uk) · [GitHub Organisation](https://github.com/codewrks-co-uk)

Zero-dependency, offline-first Node.js CLI and ESM library for reproducible `.tar` and `.tar.gz` release verification, SHA-256 integrity checks, untrusted archive security inspection, and forbidden/secret-file detection.

## Features

- **Zero Runtime Dependencies & Pure In-Memory Inspection:** Uses only Node.js `>=20.0.0` built-in modules (`node:fs`, `node:path`, `node:zlib`, `node:crypto`, `node:util`). Parses USTAR, PAX (`x`/`g`), and GNU LongLink (`L`/`K`) archives directly in memory — **untrusted archive entries are never extracted onto the host filesystem**.
- **Reproducible Build Verification:** Compares baseline and candidate `.tar` / `.tar.gz` releases across SHA-256 file digests, POSIX permission modes (`0644` vs `0755`), entry types, and link targets.
- **Configurable Exclusions & Redaction Policies:** Normalises expected per-build random tokens or timestamps via regex `redactions` rules, distinguishing genuine drift (`modified`) from verified `redactedMatches`.
- **Untrusted Archive Security:** Detects `..` path traversal, absolute paths, Windows backslash paths, duplicate TAR entry shadowing, escaping symlinks/hardlinks, and device/FIFO nodes, alongside configurable decompression-bomb and resource limits (`maxCompressedBytes`, `maxUncompressedBytes`, `maxEntries`, `maxSingleEntryBytes`, `maxCompressionRatio`).
- **Forbidden-File & Redacted Secret Detection:** Flags `.git/**`, `.env*` (while allowing `.env.example`, `.env.sample`, `.env.template`), `*.map`, `.DS_Store`, `*.tsbuildinfo`, keystores/private keys (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa`, `id_ed25519`), and embedded credentials/tokens without echoing raw secret values into terminal or JSON logs.
- **Deterministic Output & CI Exit Codes:** Emits timestamp-free, canonically sorted human-readable or JSON reports (`0` pass, `1` diff/security/hygiene failure, `2` usage/config/malformed-archive/limit error).

## Installation (via GitHub Release)

> **Registry Note:** `@codewrks/release-diff` (`v0.1.0`) is currently distributed directly via GitHub Releases while npm organisation publication is pending. Install from the tagged GitHub release or run directly from a local clone:

### Option 1 — Install as a devDependency from GitHub (`v0.1.0` tag)

```bash
npm install --save-dev github:codewrks-co-uk/codewrks-release-diff#v0.1.0
npx --no-install release-diff --version
```

### Option 2 — Clone and run directly (zero dependencies to install)

```bash
git clone --branch v0.1.0 --depth 1 https://github.com/codewrks-co-uk/codewrks-release-diff.git
node ./codewrks-release-diff/bin/release-diff.mjs --version
```

## Quickstart

```bash
# Compare two release tarballs for reproducibility, permissions, security, and hygiene
npx --no-install release-diff compare ./dist/release-run1.tar.gz ./dist/release-run2.tar.gz

# Emit deterministic JSON report with a configuration file
npx --no-install release-diff compare run1.tar.gz run2.tar.gz --config release-diff.config.json --format json

# Inspect a single release archive and verify its .sha256 sidecar checksum
npx --no-install release-diff inspect release.tar.gz --sha256-file release.tar.gz.sha256

# Generate a starter release-diff.config.json
npx --no-install release-diff init
```

## CLI Command Reference

- `release-diff compare <baseline.tar[.gz]> <candidate.tar[.gz]> [options]` — Compare baseline and candidate archives for reproducibility, permission drift, security, and candidate hygiene.
- `release-diff inspect <archive.tar[.gz]> [options]` — Inspect a single archive for SHA-256 integrity, archive security, forbidden files, and secret leaks.
- `release-diff init [--out release-diff.config.json] [--force]` — Create a starter `release-diff.config.json`.
- `release-diff --help` / `release-diff --version`

### Options

| Flag | Description |
| :--- | :--- |
| `--config <path>` | Path to `release-diff.config.json` |
| `--format <text\|json>` | Output format (`text` default, or `json`) |
| `--sha256 <hex>` | Expected 64-char SHA-256 hex digest (archive in `inspect`, candidate in `compare`) |
| `--sha256-file <path>` | Path to `.sha256` sidecar file |
| `--baseline-sha256 <hex>` | Expected SHA-256 digest for baseline archive in `compare` |
| `--ignore-permissions` | Ignore POSIX file permission mode differences |
| `--no-scan-secrets` | Disable credential/secret scanning |
| `--exclude <glob>` | Exclude matching paths from comparison (repeatable) |
| `--forbid <glob>` | Additional forbidden file glob (repeatable) |
| `--allow <glob>` | Explicitly allow file glob overriding forbidden rules (repeatable) |
| `--max-compressed-bytes <n>` | Maximum compressed archive size in bytes (default: `268435456`) |
| `--max-uncompressed-bytes <n>` | Maximum uncompressed TAR size in bytes (default: `1073741824`) |
| `--max-entries <n>` | Maximum entry count per archive (default: `50000`) |
| `--max-entry-bytes <n>` | Maximum single entry size in bytes (default: `268435456`) |
| `--max-compression-ratio <n>` | Maximum GZIP expansion ratio (default: `100`) |

### Exit Codes

- `0` — Verification passed (reproducible build / clean inspection, 0 security/forbidden/secret violations, SHA-256 matched).
- `1` — Verification failed (added/removed/modified files, permission mismatch, forbidden file, secret detected, unsafe path/link, or SHA-256 mismatch).
- `2` — Invalid CLI usage, malformed config/archive, or archive resource limit exceeded.

## Configuration Reference (`release-diff.config.json`)

```json
{
  "ignorePermissions": false,
  "ignoreDirectories": true,
  "scanSecrets": true,
  "useDefaultForbiddenFiles": true,
  "limits": {
    "maxCompressedBytes": 268435456,
    "maxUncompressedBytes": 1073741824,
    "maxEntries": 50000,
    "maxSingleEntryBytes": 268435456,
    "maxCompressionRatio": 100
  },
  "exclude": ["docs/INTERNAL_*.md"],
  "forbiddenFiles": ["**/*.sql", "tests/**"],
  "allowFiles": [".env.example"],
  "redactions": [
    {
      "path": "build-manifest.json",
      "pattern": "\"buildId\":\\s*\"[a-f0-9-]+\"",
      "replacement": "\"buildId\":\"<REDACTED>\"",
      "reason": "Expected per-build random manifest identifier"
    }
  ]
}
```

## GitHub Actions Integration

```yaml
name: Verify Reproducible Release
on: [push, pull_request]
jobs:
  reproducibility:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: git clone --branch v0.1.0 --depth 1 https://github.com/codewrks-co-uk/codewrks-release-diff.git .release-diff
      - run: ./scripts/build-release.sh --out /tmp/run1.tar.gz
      - run: ./scripts/build-release.sh --out /tmp/run2.tar.gz
      - run: node ./.release-diff/bin/release-diff.mjs compare /tmp/run1.tar.gz /tmp/run2.tar.gz --config release-diff.config.json
```

## Programmatic ESM API

```js
import {
  loadReleaseDiffConfig,
  inspectArchive,
  compareArchives,
} from "@codewrks/release-diff";

const policy = loadReleaseDiffConfig();
const inspection = inspectArchive("./dist/package-0.1.0.tgz", policy);
console.log(inspection.passed, inspection.archive);
```

## Known Limitations

- Supports `.tar` and `.tar.gz` / `.tgz` archives (USTAR, PAX, GNU LongLink); `.zip` and `.tar.zst` archives are out of scope for `0.1.0`.
- Parses archives in bounded memory up to `maxUncompressedBytes` (default `1 GiB`); multi-gigabyte VM or container disk images are outside the intended release-package scope.
- Text content inspection for secret scanning and regex redactions applies to UTF-8/ASCII text entries up to `maxInspectTextBytes` (`2 MiB` default).
- In `compare` mode, untrusted-archive security checks run against both baseline and candidate archives, while forbidden-file and secret hygiene checks evaluate the candidate archive (use `inspect` to audit any standalone archive).
- Secret scanning uses deterministic pattern rules and filename heuristics; it complements rather than replaces dedicated Git history secret scanners.

## Issues & Security

- **Bug Reports & Feature Requests:** [GitHub Issues](https://github.com/codewrks-co-uk/codewrks-release-diff/issues)
- **Security Vulnerabilities:** Report privately via [`SECURITY.md`](./SECURITY.md) (`info@codewrks.co.uk`).

## Licence & Attribution

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](./LICENSE), [`NOTICE`](./NOTICE), and [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md).

- **Publisher:** `CODEWRKS Technologies` (`https://codewrks.co.uk` | `info@codewrks.co.uk`)
- **Licensor / Maintainer:** `Luke Mawdsley trading as CODEWRKS Technologies`
