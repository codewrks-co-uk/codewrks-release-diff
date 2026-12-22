import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { compareArchives, inspectArchive } from "../src/diff.mjs";
import { loadReleaseDiffConfig } from "../src/policy.mjs";
import { createArchiveBuffer } from "../src/tar.mjs";

function writeTempArchive(dir, name, entries) {
  const buf = createArchiveBuffer(entries, { gzip: true });
  const fp = path.join(dir, name);
  fs.writeFileSync(fp, buf);
  return fp;
}

describe("Reproducible build comparison, permissions, redaction & SHA-256 verification", () => {
  it("passes identical builds and detects added, removed, content-modified, and permission-modified files", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-rd-diff-"));
    const base = writeTempArchive(dir, "base.tar.gz", [
      { path: "bin/run.sh", mode: 0o755, content: "echo ok\n" },
      { path: "lib/a.js", mode: 0o644, content: "export const a = 1;\n" },
      { path: "lib/removed.js", mode: 0o644, content: "gone\n" },
    ]);
    const same = writeTempArchive(dir, "same.tar.gz", [
      { path: "bin/run.sh", mode: 0o755, content: "echo ok\n" },
      { path: "lib/a.js", mode: 0o644, content: "export const a = 1;\n" },
      { path: "lib/removed.js", mode: 0o644, content: "gone\n" },
    ]);
    const drifted = writeTempArchive(dir, "drifted.tar.gz", [
      { path: "bin/run.sh", mode: 0o644, content: "echo ok\n" },
      { path: "lib/a.js", mode: 0o644, content: "export const a = 2;\n" },
      { path: "lib/added.js", mode: 0o644, content: "new\n" },
    ]);

    const policy = loadReleaseDiffConfig();
    const okRes = compareArchives(base, same, policy);
    assert.equal(okRes.passed, true);
    assert.equal(okRes.counts.unchanged, 3);

    const driftRes = compareArchives(base, drifted, policy);
    assert.equal(driftRes.passed, false);
    assert.equal(driftRes.counts.added, 1);
    assert.equal(driftRes.counts.removed, 1);
    assert.equal(driftRes.counts.modified, 2);
    const permMod = driftRes.modified.find((m) => m.path === "bin/run.sh");
    assert.deepEqual(permMod.reasons, ["permissions"]);

    const ignorePermPolicy = loadReleaseDiffConfig({ overrides: { ignorePermissions: true } });
    const permIgnored = compareArchives(base, drifted, ignorePermPolicy);
    assert.equal(permIgnored.modified.some((m) => m.path === "bin/run.sh"), false);
  });

  it("supports redaction policies and exclusions, plus SHA-256 verification", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-rd-red-"));
    const run1 = writeTempArchive(dir, "run1.tar.gz", [
      { path: "server.js", content: "console.log('app');\n" },
      { path: "manifest.json", content: '{"buildId":"11111111-aaaa","version":"1.0.0"}\n' },
      { path: "notes/local.txt", content: "run1-only\n" },
    ]);
    const run2 = writeTempArchive(dir, "run2.tar.gz", [
      { path: "server.js", content: "console.log('app');\n" },
      { path: "manifest.json", content: '{"buildId":"22222222-bbbb","version":"1.0.0"}\n' },
    ]);

    const cfgPath = path.join(dir, "release-diff.config.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        exclude: ["notes/**"],
        redactions: [
          {
            path: "manifest.json",
            pattern: '"buildId":"[0-9a-f-]+"',
            replacement: '"buildId":"<REDACTED>"',
          },
        ],
      })
    );

    const policy = loadReleaseDiffConfig({ configPath: cfgPath });
    const cmp = compareArchives(run1, run2, policy);
    assert.equal(cmp.passed, true);
    assert.equal(cmp.counts.redactedMatches, 1);
    assert.equal(cmp.redactedMatches[0].path, "manifest.json");

    const inspected = inspectArchive(run2, policy);
    assert.equal(inspected.passed, true);

    const wrongSha = inspectArchive(run2, policy, { expectedSha256: "0".repeat(64) });
    assert.equal(wrongSha.passed, false);
    assert.equal(wrongSha.sha256Verification.matches, false);
  });
});
