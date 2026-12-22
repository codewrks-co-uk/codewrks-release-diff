/**
 * @codewrks/release-diff — Reproducible build comparison & archive inspection engine.
 *
 * Copyright 2026 Luke Mawdsley trading as CODEWRKS Technologies
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from "node:crypto";
import { matchesAnyGlob, scanArchiveHygiene } from "./hygiene.mjs";
import { verifySha256Digest } from "./policy.mjs";
import { auditArchiveSecurity, normalizeEntryPath } from "./security.mjs";
import { readArchiveFile } from "./tar.mjs";

function applyRedactions(normPath, textContent, redactions) {
  if (typeof textContent !== "string" || redactions.length === 0) {
    return { applied: false, normalizedSha256: null, appliedRules: [] };
  }
  let current = textContent;
  const appliedRules = [];
  for (const rule of redactions) {
    if (rule.pathRx.test(normPath)) {
      const updated = current.replace(rule.regex, rule.replacement);
      if (updated !== current) {
        current = updated;
        appliedRules.push(rule.pathGlob);
      }
    }
  }
  if (appliedRules.length === 0) {
    return { applied: false, normalizedSha256: null, appliedRules: [] };
  }
  const normalizedSha256 = crypto.createHash("sha256").update(current, "utf8").digest("hex");
  return { applied: true, normalizedSha256, appliedRules };
}

function indexEntriesForDiff(entries, policy) {
  const map = new Map();
  let excludedCount = 0;

  for (const entry of entries) {
    const norm = normalizeEntryPath(entry.rawPath);
    if (!norm || norm === ".") continue;
    if (policy.ignoreDirectories && entry.type === "directory") continue;
    if (matchesAnyGlob(norm, policy.compiledExclude)) {
      excludedCount += 1;
      continue;
    }
    map.set(norm, {
      path: norm,
      type: entry.type,
      mode: entry.mode,
      size: entry.size,
      sha256: entry.sha256,
      linkTarget: entry.linkTarget,
      textContent: entry.textContent,
    });
  }
  return { map, excludedCount };
}

/**
 * Inspect a single archive for SHA-256 integrity, untrusted archive security,
 * forbidden files, and leaked credentials/secrets.
 */
export function inspectArchive(archivePath, policy, { expectedSha256 = null } = {}) {
  const parsed = readArchiveFile(archivePath, policy.limits);
  const shaCheck = verifySha256Digest(parsed.archiveSha256, expectedSha256);
  const securityIssues = auditArchiveSecurity(parsed.entries);
  const hygiene = scanArchiveHygiene(parsed.entries, policy);

  const manifest = parsed.entries
    .map((e) => ({
      path: normalizeEntryPath(e.rawPath) || e.rawPath,
      type: e.type,
      mode: e.mode,
      size: e.size,
      sha256: e.sha256,
      linkTarget: e.linkTarget,
    }))
    .sort((a, b) => a.path.localeCompare(b.path));

  const passed =
    securityIssues.length === 0 &&
    hygiene.forbiddenFindings.length === 0 &&
    hygiene.secretFindings.length === 0 &&
    (shaCheck ? shaCheck.matches : true);

  return {
    mode: "inspect",
    passed,
    archive: {
      format: parsed.format,
      compressedBytes: parsed.compressedBytes,
      uncompressedBytes: parsed.uncompressedBytes,
      sha256: parsed.archiveSha256,
      entryCount: parsed.entries.length,
    },
    sha256Verification: shaCheck,
    securityIssues,
    forbiddenFiles: hygiene.forbiddenFindings,
    secretFindings: hygiene.secretFindings,
    entries: manifest,
  };
}

/**
 * Compare a baseline archive against a candidate archive for build reproducibility,
 * permission consistency, security safety, and forbidden/secret hygiene.
 */
export function compareArchives(
  baselinePath,
  candidatePath,
  policy,
  { baselineExpectedSha256 = null, candidateExpectedSha256 = null } = {}
) {
  const baseParsed = readArchiveFile(baselinePath, policy.limits);
  const candParsed = readArchiveFile(candidatePath, policy.limits);

  const baseShaCheck = verifySha256Digest(baseParsed.archiveSha256, baselineExpectedSha256);
  const candShaCheck = verifySha256Digest(candParsed.archiveSha256, candidateExpectedSha256);

  const baseSecurity = auditArchiveSecurity(baseParsed.entries);
  const candSecurity = auditArchiveSecurity(candParsed.entries);
  const candHygiene = scanArchiveHygiene(candParsed.entries, policy);

  const baseIndexed = indexEntriesForDiff(baseParsed.entries, policy);
  const candIndexed = indexEntriesForDiff(candParsed.entries, policy);

  const allPaths = new Set([...baseIndexed.map.keys(), ...candIndexed.map.keys()]);
  const sortedPaths = [...allPaths].sort((a, b) => a.localeCompare(b));

  const added = [];
  const removed = [];
  const modified = [];
  const redactedMatches = [];
  let unchangedCount = 0;

  for (const p of sortedPaths) {
    const b = baseIndexed.map.get(p);
    const c = candIndexed.map.get(p);

    if (!b && c) {
      added.push({ path: p, type: c.type, mode: c.mode, size: c.size, sha256: c.sha256 });
      continue;
    }
    if (b && !c) {
      removed.push({ path: p, type: b.type, mode: b.mode, size: b.size, sha256: b.sha256 });
      continue;
    }

    const reasons = [];
    if (b.type !== c.type) {
      reasons.push("type");
    }
    if (!policy.ignorePermissions && b.mode !== c.mode) {
      reasons.push("permissions");
    }
    if (b.type === "symlink" || b.type === "hardlink") {
      if (b.linkTarget !== c.linkTarget) {
        reasons.push("link-target");
      }
    }

    let matchedViaRedaction = false;
    if (b.type === "file" && c.type === "file" && b.sha256 !== c.sha256) {
      const redB = applyRedactions(p, b.textContent, policy.redactions);
      const redC = applyRedactions(p, c.textContent, policy.redactions);
      if (
        (redB.applied || redC.applied) &&
        (redB.normalizedSha256 || b.sha256) === (redC.normalizedSha256 || c.sha256)
      ) {
        matchedViaRedaction = true;
      } else {
        reasons.push("content");
      }
    }

    if (reasons.length > 0) {
      modified.push({
        path: p,
        reasons,
        baseline: { type: b.type, mode: b.mode, size: b.size, sha256: b.sha256, linkTarget: b.linkTarget },
        candidate: { type: c.type, mode: c.mode, size: c.size, sha256: c.sha256, linkTarget: c.linkTarget },
      });
    } else if (matchedViaRedaction) {
      redactedMatches.push({
        path: p,
        baselineSha256: b.sha256,
        candidateSha256: c.sha256,
      });
    } else {
      unchangedCount += 1;
    }
  }

  const securityIssues = [
    ...baseSecurity.map((i) => ({ archive: "baseline", ...i })),
    ...candSecurity.map((i) => ({ archive: "candidate", ...i })),
  ];

  const shaChecksPass =
    (baseShaCheck ? baseShaCheck.matches : true) &&
    (candShaCheck ? candShaCheck.matches : true);

  const passed =
    added.length === 0 &&
    removed.length === 0 &&
    modified.length === 0 &&
    securityIssues.length === 0 &&
    candHygiene.forbiddenFindings.length === 0 &&
    candHygiene.secretFindings.length === 0 &&
    shaChecksPass;

  return {
    mode: "compare",
    passed,
    archivesIdenticalBytes: baseParsed.archiveSha256 === candParsed.archiveSha256,
    baseline: {
      format: baseParsed.format,
      compressedBytes: baseParsed.compressedBytes,
      uncompressedBytes: baseParsed.uncompressedBytes,
      sha256: baseParsed.archiveSha256,
      entryCount: baseParsed.entries.length,
      excludedCount: baseIndexed.excludedCount,
      sha256Verification: baseShaCheck,
    },
    candidate: {
      format: candParsed.format,
      compressedBytes: candParsed.compressedBytes,
      uncompressedBytes: candParsed.uncompressedBytes,
      sha256: candParsed.archiveSha256,
      entryCount: candParsed.entries.length,
      excludedCount: candIndexed.excludedCount,
      sha256Verification: candShaCheck,
    },
    counts: {
      unchanged: unchangedCount,
      redactedMatches: redactedMatches.length,
      added: added.length,
      removed: removed.length,
      modified: modified.length,
      securityIssues: securityIssues.length,
      forbiddenFiles: candHygiene.forbiddenFindings.length,
      secretFindings: candHygiene.secretFindings.length,
    },
    added,
    removed,
    modified,
    redactedMatches,
    securityIssues,
    forbiddenFiles: candHygiene.forbiddenFindings,
    secretFindings: candHygiene.secretFindings,
  };
}
