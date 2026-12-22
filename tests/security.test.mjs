import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { auditArchiveSecurity } from "../src/security.mjs";
import { createArchiveBuffer, parseArchiveBuffer } from "../src/tar.mjs";

describe("Untrusted archive security & traversal/link defense", () => {
  it("detects path traversal, absolute paths, backslashes, duplicate shadowing, unsafe symlinks/hardlinks, and FIFOs", () => {
    const archive = parseArchiveBuffer(
      createArchiveBuffer([
        { path: "../etc/passwd", content: "x" },
        { path: "/etc/shadow", content: "x" },
        { path: "win\\back.txt", content: "x" },
        { path: "app/index.js", content: "v1" },
        { path: "./app/index.js", content: "v2-shadow" },
        { path: "app/safe-link", type: "symlink", linkTarget: "./index.js" },
        { path: "app/escape-link", type: "symlink", linkTarget: "../../outside" },
        { path: "app/abs-link", type: "symlink", linkTarget: "/etc/hosts" },
        { path: "app/bad-hardlink", type: "hardlink", linkTarget: "nonexistent.js" },
        { path: "app/pipe", type: "fifo" },
      ])
    );

    const issues = auditArchiveSecurity(archive.entries);
    const codes = issues.map((i) => i.code);

    assert.ok(codes.includes("PATH_TRAVERSAL"));
    assert.ok(codes.includes("ABSOLUTE_PATH"));
    assert.ok(codes.includes("BACKSLASH_PATH"));
    assert.ok(codes.includes("DUPLICATE_ENTRY"));
    assert.ok(codes.includes("UNSAFE_SYMLINK"));
    assert.ok(codes.includes("UNSAFE_HARDLINK"));
    assert.ok(codes.includes("UNSAFE_SPECIAL_ENTRY"));
    assert.equal(
      issues.some((i) => i.path === "app/safe-link"),
      false,
      "Safe internal relative symlink should not be flagged"
    );
  });
});
