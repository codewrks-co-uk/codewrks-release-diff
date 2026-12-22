/**
 * @codewrks/release-diff — Deterministic terminal and JSON reporters.
 *
 * Copyright 2026 Luke Mawdsley trading as CODEWRKS Technologies
 * SPDX-License-Identifier: Apache-2.0
 */

export function formatJsonOutput(report) {
  return `${JSON.stringify(
    {
      schemaVersion: "1.0.0",
      tool: "@codewrks/release-diff",
      ...report,
    },
    null,
    2
  )}\n`;
}

export function formatTextOutput(report) {
  const lines = [];
  if (report.mode === "inspect") {
    lines.push("CODEWRKS Release Diff — Archive Inspection");
    lines.push(
      `Format: ${report.archive.format} | Compressed: ${report.archive.compressedBytes} B | Uncompressed: ${report.archive.uncompressedBytes} B | Entries: ${report.archive.entryCount}`
    );
    lines.push(`Archive SHA-256: ${report.archive.sha256}`);

    if (report.sha256Verification) {
      lines.push(
        report.sha256Verification.matches
          ? "SHA-256 Verification: PASS"
          : `SHA-256 Verification: FAIL (expected ${report.sha256Verification.expected})`
      );
    }

    if (report.securityIssues.length > 0) {
      lines.push("");
      lines.push(`Security Violations (${report.securityIssues.length}):`);
      for (const s of report.securityIssues) {
        lines.push(`  [${s.code}] ${s.path} — ${s.reason}`);
      }
    }
    if (report.forbiddenFiles.length > 0) {
      lines.push("");
      lines.push(`Forbidden Files (${report.forbiddenFiles.length}):`);
      for (const f of report.forbiddenFiles) {
        lines.push(`  [FORBIDDEN] ${f.path} (${f.matchedPattern})`);
      }
    }
    if (report.secretFindings.length > 0) {
      lines.push("");
      lines.push(`Credential / Secret Detections (${report.secretFindings.length}):`);
      for (const sec of report.secretFindings) {
        const loc = sec.line ? `${sec.path}:${sec.line}` : sec.path;
        lines.push(`  [${sec.ruleId}] ${loc} — ${sec.reason} (value redacted)`);
      }
    }

    lines.push("");
    lines.push(report.passed ? "RESULT: PASS" : "RESULT: FAIL");
    return `${lines.join("\n")}\n`;
  }

  lines.push("CODEWRKS Release Diff — Reproducible Build Comparison");
  lines.push(`Baseline SHA-256:  ${report.baseline.sha256} (${report.baseline.entryCount} entries)`);
  lines.push(`Candidate SHA-256: ${report.candidate.sha256} (${report.candidate.entryCount} entries)`);
  lines.push(
    `Unchanged: ${report.counts.unchanged} | Redacted-Match: ${report.counts.redactedMatches} | Added: ${report.counts.added} | Removed: ${report.counts.removed} | Modified: ${report.counts.modified}`
  );
  lines.push(
    `Security: ${report.counts.securityIssues} | Forbidden: ${report.counts.forbiddenFiles} | Secrets: ${report.counts.secretFindings}`
  );

  if (report.added.length > 0) {
    lines.push("");
    lines.push("Added Files:");
    for (const a of report.added) {
      lines.push(`  + ${a.path} (mode=${a.mode}, size=${a.size})`);
    }
  }
  if (report.removed.length > 0) {
    lines.push("");
    lines.push("Removed Files:");
    for (const r of report.removed) {
      lines.push(`  - ${r.path} (mode=${r.mode}, size=${r.size})`);
    }
  }
  if (report.modified.length > 0) {
    lines.push("");
    lines.push("Modified Files:");
    for (const m of report.modified) {
      lines.push(
        `  ~ ${m.path} [${m.reasons.join(", ")}] (mode ${m.baseline.mode}->${m.candidate.mode}, size ${m.baseline.size}->${m.candidate.size})`
      );
    }
  }
  if (report.redactedMatches.length > 0) {
    lines.push("");
    lines.push(`Matched After Configured Redaction (${report.redactedMatches.length}):`);
    for (const rm of report.redactedMatches) {
      lines.push(`  = ${rm.path}`);
    }
  }
  if (report.securityIssues.length > 0) {
    lines.push("");
    lines.push("Security Violations:");
    for (const s of report.securityIssues) {
      lines.push(`  [${s.archive}:${s.code}] ${s.path} — ${s.reason}`);
    }
  }
  if (report.forbiddenFiles.length > 0) {
    lines.push("");
    lines.push("Candidate Forbidden Files:");
    for (const f of report.forbiddenFiles) {
      lines.push(`  [FORBIDDEN] ${f.path} (${f.matchedPattern})`);
    }
  }
  if (report.secretFindings.length > 0) {
    lines.push("");
    lines.push("Candidate Credential / Secret Detections:");
    for (const sec of report.secretFindings) {
      const loc = sec.line ? `${sec.path}:${sec.line}` : sec.path;
      lines.push(`  [${sec.ruleId}] ${loc} — ${sec.reason} (value redacted)`);
    }
  }

  lines.push("");
  lines.push(report.passed ? "RESULT: PASS" : "RESULT: FAIL");
  return `${lines.join("\n")}\n`;
}
