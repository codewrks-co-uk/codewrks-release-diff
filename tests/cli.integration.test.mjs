import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as api from "../src/index.mjs";

const CLI = path.resolve(import.meta.dirname, "../bin/release-diff.mjs");

function runCli(args) {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    return {
      status: err.status ?? 1,
      stdout: err.stdout || "",
      stderr: err.stderr || "",
    };
  }
}

describe("CLI integration, deterministic output, sidecar checksums & exit codes", () => {
  it("exports programmatic ESM API", () => {
    for (const fn of [
      "createArchiveBuffer",
      "parseArchiveBuffer",
      "auditArchiveSecurity",
      "scanArchiveHygiene",
      "loadReleaseDiffConfig",
      "compareArchives",
      "inspectArchive",
      "formatJsonOutput",
      "formatTextOutput",
    ]) {
      assert.equal(typeof api[fn], "function", `Missing export ${fn}`);
    }
  });

  it("verifies CLI compare, inspect, init, deterministic JSON, and exit codes 0/1/2", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-rd-cli-"));
    const bufA = api.createArchiveBuffer([{ path: "app/index.mjs", mode: 0o644, content: "export default 1;\n" }], {
      gzip: true,
    });
    const bufB = api.createArchiveBuffer([{ path: "app/index.mjs", mode: 0o644, content: "export default 2;\n" }], {
      gzip: true,
    });

    const pathA1 = path.join(dir, "a1.tar.gz");
    const pathA2 = path.join(dir, "a2.tar.gz");
    const pathB = path.join(dir, "b.tar.gz");
    fs.writeFileSync(pathA1, bufA);
    fs.writeFileSync(pathA2, bufA);
    fs.writeFileSync(pathB, bufB);

    const shaHex = crypto.createHash("sha256").update(bufA).digest("hex");
    const sidecar = path.join(dir, "a1.tar.gz.sha256");
    fs.writeFileSync(sidecar, `${shaHex}  a1.tar.gz\n`);

    const insOk = runCli(["inspect", pathA1, "--sha256-file", sidecar, "--format", "json"]);
    assert.equal(insOk.status, 0);
    const insOk2 = runCli(["inspect", pathA1, "--sha256-file", sidecar, "--format", "json"]);
    assert.equal(insOk.stdout, insOk2.stdout, "JSON output must be byte-for-byte deterministic");

    const cmpOk = runCli(["compare", pathA1, pathA2]);
    assert.equal(cmpOk.status, 0);

    const cmpFail = runCli(["compare", pathA1, pathB]);
    assert.equal(cmpFail.status, 1);

    const cfgOut = path.join(dir, "release-diff.config.json");
    assert.equal(runCli(["init", "--out", cfgOut]).status, 0);
    assert.equal(runCli(["init", "--out", cfgOut]).status, 2);
    assert.equal(runCli(["init", "--out", cfgOut, "--force"]).status, 0);

    assert.equal(runCli(["inspect", path.join(dir, "missing.tar.gz")]).status, 2);

    // Malformed archive and resource-limit CLI failures exit safely with code 2 (no crash)
    const corruptGz = path.join(dir, "corrupt.tar.gz");
    fs.writeFileSync(corruptGz, Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]));
    const corruptRes = runCli(["inspect", corruptGz]);
    assert.equal(corruptRes.status, 2);
    assert.match(corruptRes.stderr, /Error: Failed to decompress GZIP archive/);

    const limitRes = runCli(["inspect", pathA1, "--max-compressed-bytes", "10"]);
    assert.equal(limitRes.status, 2);
    assert.match(limitRes.stderr, /Error: .*exceeds maxCompressedBytes/);
  });
});
