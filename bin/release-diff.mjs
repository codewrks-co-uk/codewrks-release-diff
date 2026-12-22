#!/usr/bin/env node
/**
 * @codewrks/release-diff — Offline CLI for reproducible TAR/TAR.GZ verification.
 *
 * Copyright 2026 Luke Mawdsley trading as CODEWRKS Technologies
 * SPDX-License-Identifier: Apache-2.0
 */

import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  compareArchives,
  DEFAULT_LIMITS,
  formatJsonOutput,
  formatTextOutput,
  InputError,
  inspectArchive,
  loadReleaseDiffConfig,
  resolveExpectedSha256,
} from "../src/index.mjs";

const PKG_VERSION = "0.1.0";

function printHelp() {
  process.stdout.write(`@codewrks/release-diff v${PKG_VERSION}
Offline-first reproducible TAR/TAR.GZ release verifier, SHA-256 checker, and archive security/secret scanner.

Usage:
  release-diff compare <baseline.tar[.gz]> <candidate.tar[.gz]> [options]
  release-diff inspect <archive.tar[.gz]> [options]
  release-diff init [options]

Options:
  --config <path>                 Path to release-diff.config.json
  --format <text|json>            Report format (default: text)
  --sha256 <hex>                  Expected archive SHA-256 (for inspect, or candidate in compare)
  --sha256-file <path>            Path to .sha256 sidecar file
  --baseline-sha256 <hex>         Expected SHA-256 for baseline archive in compare
  --ignore-permissions            Ignore POSIX permission mode differences
  --no-scan-secrets               Disable secret/credential detection
  --exclude <glob>                Exclude matching paths (repeatable)
  --forbid <glob>                 Additional forbidden file glob (repeatable)
  --allow <glob>                  Explicitly allow file glob overriding forbidden rules (repeatable)
  --max-compressed-bytes <n>      Override maxCompressedBytes limit
  --max-uncompressed-bytes <n>    Override maxUncompressedBytes limit
  --max-entries <n>               Override maxEntries limit
  --max-entry-bytes <n>           Override maxSingleEntryBytes limit
  --max-compression-ratio <n>     Override maxCompressionRatio limit
  --out <path>                    Target config path for init (default: ./release-diff.config.json)
  --force                         Overwrite existing config file during init
  -h, --help                      Show help
  -v, --version                   Show version

Exit codes:
  0  Archive(s) passed reproducibility, SHA-256, security, and hygiene checks
  1  Diff detected or security / forbidden-file / secret / SHA-256 check failed
  2  Invalid usage, malformed configuration/archive, or resource limit exceeded
`);
}

function parsePositiveNumberFlag(name, raw) {
  if (raw === undefined) return undefined;
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) {
    throw new InputError(`Invalid numeric value '${raw}' for --${name}.`);
  }
  return num;
}

function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      config: { type: "string" },
      format: { type: "string", default: "text" },
      sha256: { type: "string" },
      "sha256-file": { type: "string" },
      "baseline-sha256": { type: "string" },
      "ignore-permissions": { type: "boolean", default: false },
      "no-scan-secrets": { type: "boolean", default: false },
      exclude: { type: "string", multiple: true },
      forbid: { type: "string", multiple: true },
      allow: { type: "string", multiple: true },
      "max-compressed-bytes": { type: "string" },
      "max-uncompressed-bytes": { type: "string" },
      "max-entries": { type: "string" },
      "max-entry-bytes": { type: "string" },
      "max-compression-ratio": { type: "string" },
      out: { type: "string" },
      force: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
      version: { type: "boolean", short: "v", default: false },
    },
  });

  if (values.version) {
    process.stdout.write(`${PKG_VERSION}\n`);
    process.exit(0);
  }
  if (values.help || positionals.length === 0) {
    printHelp();
    process.exit(0);
  }

  const command = positionals[0];
  if (!["compare", "inspect", "init"].includes(command)) {
    throw new InputError(`Unknown command '${command}'. Expected: compare, inspect, init.`);
  }

  if (command === "init") {
    const target = path.resolve(values.out || "release-diff.config.json");
    if (fs.existsSync(target) && !values.force) {
      throw new InputError(`Config already exists at ${target}. Pass --force to overwrite.`);
    }
    const starter = {
      ignorePermissions: false,
      ignoreDirectories: true,
      scanSecrets: true,
      useDefaultForbiddenFiles: true,
      limits: {
        maxCompressedBytes: DEFAULT_LIMITS.maxCompressedBytes,
        maxUncompressedBytes: DEFAULT_LIMITS.maxUncompressedBytes,
        maxEntries: DEFAULT_LIMITS.maxEntries,
        maxSingleEntryBytes: DEFAULT_LIMITS.maxSingleEntryBytes,
        maxCompressionRatio: DEFAULT_LIMITS.maxCompressionRatio,
      },
      exclude: [],
      forbiddenFiles: [],
      allowFiles: [],
      redactions: [],
    };
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, `${JSON.stringify(starter, null, 2)}\n`, "utf8");
    process.stdout.write(`Created ${target}\n`);
    process.exit(0);
  }

  if (values.format !== "text" && values.format !== "json") {
    throw new InputError(`Unsupported --format '${values.format}'. Expected 'text' or 'json'.`);
  }

  const limitOverrides = {};
  const mapFlags = [
    ["max-compressed-bytes", "maxCompressedBytes"],
    ["max-uncompressed-bytes", "maxUncompressedBytes"],
    ["max-entries", "maxEntries"],
    ["max-entry-bytes", "maxSingleEntryBytes"],
    ["max-compression-ratio", "maxCompressionRatio"],
  ];
  for (const [flag, key] of mapFlags) {
    const num = parsePositiveNumberFlag(flag, values[flag]);
    if (num !== undefined) limitOverrides[key] = num;
  }

  const policy = loadReleaseDiffConfig({
    configPath: values.config,
    overrides: {
      limits: limitOverrides,
      ignorePermissions: values["ignore-permissions"] ? true : undefined,
      scanSecrets: values["no-scan-secrets"] ? false : undefined,
      exclude: values.exclude,
      forbiddenFiles: values.forbid,
      allowFiles: values.allow,
    },
  });

  let report;
  if (command === "inspect") {
    const archivePath = positionals[1];
    if (!archivePath) {
      throw new InputError("Missing <archive.tar[.gz]> argument for inspect.");
    }
    const expectedSha256 = resolveExpectedSha256({
      sha256: values.sha256,
      sha256File: values["sha256-file"],
    });
    report = inspectArchive(archivePath, policy, { expectedSha256 });
  } else {
    const baselinePath = positionals[1];
    const candidatePath = positionals[2];
    if (!baselinePath || !candidatePath) {
      throw new InputError("Usage: release-diff compare <baseline.tar[.gz]> <candidate.tar[.gz]>");
    }
    const baselineExpectedSha256 = resolveExpectedSha256({ sha256: values["baseline-sha256"] });
    const candidateExpectedSha256 = resolveExpectedSha256({
      sha256: values.sha256,
      sha256File: values["sha256-file"],
    });
    report = compareArchives(baselinePath, candidatePath, policy, {
      baselineExpectedSha256,
      candidateExpectedSha256,
    });
  }

  process.stdout.write(
    values.format === "json" ? formatJsonOutput(report) : formatTextOutput(report)
  );
  process.exit(report.passed ? 0 : 1);
}

try {
  main();
} catch (err) {
  if (err instanceof InputError || err?.code === "ERR_PARSE_ARGS_UNKNOWN_OPTION") {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(2);
  }
  process.stderr.write(`Unexpected error: ${err?.message || err}\n`);
  process.exit(2);
}
