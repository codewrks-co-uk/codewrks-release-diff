# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-22

### Added
- Initial clean-room implementation of `@codewrks/release-diff` under `Apache-2.0`.
- Pure Node.js in-memory USTAR, PAX (`x`/`g`), and GNU LongLink (`L`/`K`) `.tar` and `.tar.gz` parser with configurable resource and decompression-bomb limits.
- Untrusted archive security scanner detecting path traversal, absolute paths, duplicate entry shadowing, unsafe symlinks/hardlinks, and device/FIFO nodes without touching the host filesystem.
- Forbidden-file and redacted secret/credential detector (filename + content rules).
- Reproducible build comparison engine supporting SHA-256 content comparison, POSIX permission comparison, exclusions, and regex redaction policies for expected per-build manifests.
- Deterministic terminal and JSON reporters with CI exit codes (`0`, `1`, `2`).
