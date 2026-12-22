import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { scanArchiveHygiene } from "../src/hygiene.mjs";
import { loadReleaseDiffConfig } from "../src/policy.mjs";
import { createArchiveBuffer, parseArchiveBuffer } from "../src/tar.mjs";

describe("Forbidden-file and redacted secret detection", () => {
  it("flags forbidden files while allowing .env.example, and detects secrets without echoing raw values", () => {
    const syntheticGhToken = `ghp_${"X".repeat(36)}`;
    const syntheticAwsKey = `AKIA${"9".repeat(16)}`;
    const syntheticPemHeader = `-----BEGIN ${"RSA "}PRIVATE KEY-----`;

    const parsed = parseArchiveBuffer(
      createArchiveBuffer([
        { path: ".env.example", content: "API_URL=https://example.com\n" },
        { path: ".env.production", content: "DB_PASS=placeholder\n" },
        { path: ".git/HEAD", content: "ref: refs/heads/main\n" },
        { path: "dist/bundle.js.map", content: "{}" },
        { path: "certs/server.key", content: `${syntheticPemHeader}\nbody\n` },
        { path: "config/runtime.js", content: `const t = "${syntheticGhToken}";\nconst k = "${syntheticAwsKey}";\n` },
      ])
    );

    const policy = loadReleaseDiffConfig();
    const { forbiddenFindings, secretFindings } = scanArchiveHygiene(parsed.entries, policy);

    const forbiddenPaths = forbiddenFindings.map((f) => f.path);
    assert.deepEqual(forbiddenPaths, [".env.production", ".git/HEAD", "dist/bundle.js.map"]);
    assert.equal(forbiddenPaths.includes(".env.example"), false);

    const ruleIds = secretFindings.map((s) => s.ruleId);
    assert.ok(ruleIds.includes("PRIVATE_KEY_FILE"));
    assert.ok(ruleIds.includes("PEM_PRIVATE_KEY"));
    assert.ok(ruleIds.includes("GITHUB_TOKEN"));
    assert.ok(ruleIds.includes("AWS_ACCESS_KEY_ID"));

    const serialized = JSON.stringify(secretFindings);
    assert.equal(serialized.includes(syntheticGhToken), false, "Must never echo raw GitHub token");
    assert.equal(serialized.includes(syntheticAwsKey), false, "Must never echo raw AWS key");
  });
});
