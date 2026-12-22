/**
 * @codewrks/release-diff — Configuration loader, redaction compiler & SHA-256 sidecar verifier.
 *
 * Copyright 2026 Luke Mawdsley trading as CODEWRKS Technologies
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  compileGlobList,
  DEFAULT_ALLOWED_GLOBS,
  DEFAULT_FORBIDDEN_GLOBS,
  globToRegExp,
} from "./hygiene.mjs";
import { DEFAULT_LIMITS, InputError } from "./tar.mjs";

export function loadReleaseDiffConfig({ configPath, overrides = {} } = {}) {
  let fileConfig = {};
  if (configPath) {
    const resolved = path.resolve(configPath);
    if (!fs.existsSync(resolved)) {
      throw new InputError(`Config file not found: ${resolved}`);
    }
    try {
      fileConfig = JSON.parse(fs.readFileSync(resolved, "utf8"));
    } catch (err) {
      throw new InputError(`Malformed JSON in config ${resolved}: ${err.message}`);
    }
    if (!fileConfig || typeof fileConfig !== "object" || Array.isArray(fileConfig)) {
      throw new InputError(`Config ${resolved} must be a JSON object.`);
    }
  }

  const limits = {
    ...DEFAULT_LIMITS,
    ...(fileConfig.limits || {}),
    ...(overrides.limits || {}),
  };
  for (const [k, v] of Object.entries(limits)) {
    if (typeof v !== "number" || !Number.isFinite(v) || v <= 0) {
      throw new InputError(`Invalid numeric limit '${k}': expected positive number.`);
    }
  }

  const useDefaults =
    fileConfig.useDefaultForbiddenFiles !== undefined
      ? Boolean(fileConfig.useDefaultForbiddenFiles)
      : true;

  const forbiddenGlobs = [
    ...(useDefaults ? DEFAULT_FORBIDDEN_GLOBS : []),
    ...(Array.isArray(fileConfig.forbiddenFiles) ? fileConfig.forbiddenFiles : []),
    ...(Array.isArray(overrides.forbiddenFiles) ? overrides.forbiddenFiles : []),
  ];

  const allowGlobs = [
    ...(useDefaults ? DEFAULT_ALLOWED_GLOBS : []),
    ...(Array.isArray(fileConfig.allowFiles) ? fileConfig.allowFiles : []),
    ...(Array.isArray(overrides.allowFiles) ? overrides.allowFiles : []),
  ];

  const excludeGlobs = [
    ...(Array.isArray(fileConfig.exclude) ? fileConfig.exclude : []),
    ...(Array.isArray(overrides.exclude) ? overrides.exclude : []),
  ];

  const rawRedactions = Array.isArray(fileConfig.redactions) ? fileConfig.redactions : [];
  const compiledRedactions = rawRedactions.map((rule, idx) => {
    if (!rule || typeof rule !== "object") {
      throw new InputError(`Redaction rule at index ${idx} must be an object.`);
    }
    if (!rule.path || typeof rule.path !== "string") {
      throw new InputError(`Redaction rule at index ${idx} is missing a 'path' glob.`);
    }
    if (!rule.pattern || typeof rule.pattern !== "string") {
      throw new InputError(`Redaction rule for '${rule.path}' is missing a regex 'pattern'.`);
    }
    let rx;
    try {
      rx = new RegExp(rule.pattern, rule.flags || "g");
    } catch (err) {
      throw new InputError(`Invalid regex in redaction rule for '${rule.path}': ${err.message}`);
    }
    return {
      pathGlob: rule.path,
      pathRx: globToRegExp(rule.path),
      pattern: rule.pattern,
      regex: rx,
      replacement: typeof rule.replacement === "string" ? rule.replacement : "<REDACTED>",
      reason: rule.reason || null,
    };
  });

  return {
    configPath: configPath ? path.resolve(configPath) : null,
    limits,
    ignorePermissions:
      overrides.ignorePermissions !== undefined
        ? Boolean(overrides.ignorePermissions)
        : Boolean(fileConfig.ignorePermissions),
    ignoreDirectories:
      overrides.ignoreDirectories !== undefined
        ? Boolean(overrides.ignoreDirectories)
        : fileConfig.ignoreDirectories !== undefined
          ? Boolean(fileConfig.ignoreDirectories)
          : true,
    scanSecrets:
      overrides.scanSecrets !== undefined
        ? Boolean(overrides.scanSecrets)
        : fileConfig.scanSecrets !== undefined
          ? Boolean(fileConfig.scanSecrets)
          : true,
    excludeGlobs,
    forbiddenGlobs,
    allowGlobs,
    compiledExclude: compileGlobList(excludeGlobs),
    compiledForbiddenFiles: compileGlobList(forbiddenGlobs),
    compiledAllowFiles: compileGlobList(allowGlobs),
    redactions: compiledRedactions,
  };
}

/**
 * Parse a 64-char SHA-256 hex digest from either a raw hex string or a .sha256 sidecar file.
 */
export function resolveExpectedSha256({ sha256, sha256File } = {}) {
  if (sha256) {
    const clean = sha256.trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(clean)) {
      throw new InputError(`Invalid SHA-256 hex digest '${sha256}'. Expected 64 hex characters.`);
    }
    return clean;
  }
  if (sha256File) {
    const resolved = path.resolve(sha256File);
    if (!fs.existsSync(resolved)) {
      throw new InputError(`SHA-256 sidecar file not found: ${resolved}`);
    }
    const text = fs.readFileSync(resolved, "utf8").trim();
    const match = text.match(/^([a-fA-F0-9]{64})(?:\s+.*)?$/m);
    if (!match) {
      throw new InputError(`Malformed SHA-256 sidecar file: ${resolved}`);
    }
    return match[1].toLowerCase();
  }
  return null;
}

export function verifySha256Digest(actualHex, expectedHex) {
  if (!expectedHex) return null;
  const a = Buffer.from(actualHex.toLowerCase(), "ascii");
  const b = Buffer.from(expectedHex.toLowerCase(), "ascii");
  const matches = a.length === b.length && crypto.timingSafeEqual(a, b);
  return {
    expected: expectedHex.toLowerCase(),
    actual: actualHex.toLowerCase(),
    matches,
  };
}
