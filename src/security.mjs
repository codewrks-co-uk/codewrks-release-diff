/**
 * @codewrks/release-diff — Untrusted archive path-traversal & link safety analyzer.
 *
 * Copyright 2026 Luke Mawdsley trading as CODEWRKS Technologies
 * SPDX-License-Identifier: Apache-2.0
 */

import path from "node:path";

/**
 * Normalize an archive entry path while preserving security diagnostics.
 * Strips leading './' and trailing '/' (for directories), without resolving '..' silently.
 */
export function normalizeEntryPath(rawPath) {
  let cleaned = String(rawPath || "").replace(/^\.\/+/, "");
  if (cleaned.length > 1) {
    cleaned = cleaned.replace(/\/+$/, "");
  }
  return cleaned;
}

function hasUnsafePathSegments(rawPath) {
  if (!rawPath || typeof rawPath !== "string") {
    return { unsafe: true, code: "EMPTY_PATH", reason: "Archive entry has an empty path." };
  }
  if (rawPath.includes("\0")) {
    return { unsafe: true, code: "NUL_BYTE_PATH", reason: "Entry path contains NUL byte." };
  }
  if (rawPath.startsWith("/") || /^[A-Za-z]:[\\/]/.test(rawPath) || rawPath.startsWith("\\\\")) {
    return {
      unsafe: true,
      code: "ABSOLUTE_PATH",
      reason: `Entry path '${rawPath}' is absolute.`,
    };
  }
  if (rawPath.includes("\\")) {
    return {
      unsafe: true,
      code: "BACKSLASH_PATH",
      reason: `Entry path '${rawPath}' contains Windows backslash separator.`,
    };
  }
  const segments = rawPath.split("/");
  if (segments.includes("..")) {
    return {
      unsafe: true,
      code: "PATH_TRAVERSAL",
      reason: `Entry path '${rawPath}' contains '..' parent traversal segment.`,
    };
  }
  return { unsafe: false, code: null, reason: null };
}

function validateRelativeLinkTarget(entryNormPath, linkTarget, kind) {
  if (!linkTarget || typeof linkTarget !== "string") {
    return {
      unsafe: true,
      code: `EMPTY_${kind}_TARGET`,
      reason: `${kind} '${entryNormPath}' has an empty link target.`,
    };
  }
  if (linkTarget.includes("\0") || linkTarget.includes("\\")) {
    return {
      unsafe: true,
      code: `UNSAFE_${kind}`,
      reason: `${kind} '${entryNormPath}' target contains NUL byte or backslash.`,
    };
  }
  if (linkTarget.startsWith("/") || /^[A-Za-z]:/.test(linkTarget)) {
    return {
      unsafe: true,
      code: `UNSAFE_${kind}`,
      reason: `${kind} '${entryNormPath}' points to absolute path '${linkTarget}'.`,
    };
  }

  const baseDir = kind === "HARDLINK" ? "" : path.posix.dirname(entryNormPath);
  const joined = baseDir && baseDir !== "." ? `${baseDir}/${linkTarget}` : linkTarget;
  const segments = joined.split("/");
  const stack = [];
  for (const seg of segments) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (stack.length === 0) {
        return {
          unsafe: true,
          code: `UNSAFE_${kind}`,
          reason: `${kind} '${entryNormPath}' -> '${linkTarget}' escapes the archive root.`,
        };
      }
      stack.pop();
    } else {
      stack.push(seg);
    }
  }
  return { unsafe: false, resolvedTarget: stack.join("/") };
}

/**
 * Audit parsed archive entries for path traversal, duplicate shadowing, unsafe
 * symlinks/hardlinks, and special device/FIFO entries.
 */
export function auditArchiveSecurity(entries) {
  const issues = [];
  const seenFiles = new Set();

  for (const entry of entries) {
    const pathCheck = hasUnsafePathSegments(entry.rawPath);
    const norm = normalizeEntryPath(entry.rawPath);

    if (pathCheck.unsafe) {
      issues.push({
        code: pathCheck.code,
        path: entry.rawPath,
        reason: pathCheck.reason,
      });
      continue;
    }

    if (!norm || norm === ".") {
      continue;
    }

    if (entry.type !== "directory") {
      if (seenFiles.has(norm)) {
        issues.push({
          code: "DUPLICATE_ENTRY",
          path: norm,
          reason: `Duplicate archive entry '${norm}' detected (potential TAR shadowing).`,
        });
      }
      seenFiles.add(norm);
    }

    if (entry.type === "symlink") {
      const linkCheck = validateRelativeLinkTarget(norm, entry.linkTarget, "SYMLINK");
      if (linkCheck.unsafe) {
        issues.push({
          code: linkCheck.code,
          path: norm,
          reason: linkCheck.reason,
        });
      }
    } else if (entry.type === "hardlink") {
      const linkCheck = validateRelativeLinkTarget(norm, entry.linkTarget, "HARDLINK");
      if (linkCheck.unsafe) {
        issues.push({
          code: linkCheck.code,
          path: norm,
          reason: linkCheck.reason,
        });
      } else if (!seenFiles.has(linkCheck.resolvedTarget)) {
        issues.push({
          code: "UNSAFE_HARDLINK",
          path: norm,
          reason: `HARDLINK '${norm}' references missing or forward target '${entry.linkTarget}'.`,
        });
      }
    } else if (entry.type === "chardev" || entry.type === "blockdev" || entry.type === "fifo") {
      issues.push({
        code: "UNSAFE_SPECIAL_ENTRY",
        path: norm,
        reason: `Special filesystem node '${entry.type}' is not permitted in release archives.`,
      });
    }
  }

  return issues.sort((a, b) => a.path.localeCompare(b.path) || a.code.localeCompare(b.code));
}
