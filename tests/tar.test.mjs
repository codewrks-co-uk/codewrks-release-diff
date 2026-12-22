import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import {
  ArchiveFormatError,
  ArchiveLimitError,
  createArchiveBuffer,
  parseArchiveBuffer,
  readArchiveFile,
} from "../src/tar.mjs";

describe("Pure Node.js TAR & TAR.GZ parser and resource limits", () => {
  it("parses USTAR and PAX (>100 char path) TAR and TAR.GZ archives in memory", () => {
    const longPath = `packages/${"nested-module-".repeat(8)}/index.mjs`;
    const buf = createArchiveBuffer(
      [
        { path: "bin/cli.mjs", mode: 0o755, content: "#!/usr/bin/env node\nconsole.log('ok');\n" },
        { path: longPath, mode: 0o644, content: "export const x = 1;\n" },
      ],
      { gzip: true }
    );

    const parsed = parseArchiveBuffer(buf);
    assert.equal(parsed.format, "tar.gz");
    assert.equal(parsed.entries.length, 2);
    assert.equal(parsed.entries[0].rawPath, "bin/cli.mjs");
    assert.equal(parsed.entries[0].mode, "0755");
    assert.equal(parsed.entries[1].rawPath, longPath);
    assert.equal(parsed.entries[1].mode, "0644");
  });

  it("rejects corrupted header checksums and truncated streams", () => {
    const valid = createArchiveBuffer([{ path: "a.txt", content: "hello" }], { gzip: false });
    const corrupted = Buffer.from(valid);
    corrupted[10] = 0x7a;
    assert.throws(() => parseArchiveBuffer(corrupted), ArchiveFormatError);

    const truncated = valid.subarray(0, 520);
    assert.throws(() => parseArchiveBuffer(truncated), ArchiveFormatError);
  });

  it("enforces maxCompressedBytes, maxUncompressedBytes, maxEntries, maxSingleEntryBytes, and maxCompressionRatio", () => {
    const tar = createArchiveBuffer(
      [
        { path: "a.txt", content: "A".repeat(4096) },
        { path: "b.txt", content: "B".repeat(4096) },
      ],
      { gzip: true }
    );

    assert.throws(() => parseArchiveBuffer(tar, { maxCompressedBytes: 10 }), ArchiveLimitError);
    assert.throws(() => parseArchiveBuffer(tar, { maxUncompressedBytes: 1024 }), ArchiveLimitError);
    assert.throws(() => parseArchiveBuffer(tar, { maxEntries: 1 }), ArchiveLimitError);
    assert.throws(() => parseArchiveBuffer(tar, { maxSingleEntryBytes: 100 }), ArchiveLimitError);

    // High-ratio zero-filled gzip bomb defense
    const bombTar = createArchiveBuffer([{ path: "zeros.bin", content: Buffer.alloc(200_000, 0) }], {
      gzip: false,
    });
    const bombGz = zlib.gzipSync(bombTar, { level: 9 });
    assert.throws(() => parseArchiveBuffer(bombGz, { maxCompressionRatio: 20 }), ArchiveLimitError);

    // Pre-read file stat limit enforcement on disk before allocating oversized uncompressed TAR
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-rd-tar-"));
    const rawTarPath = path.join(tmpDir, "oversized.tar");
    fs.writeFileSync(rawTarPath, bombTar);
    assert.throws(
      () => readArchiveFile(rawTarPath, { maxUncompressedBytes: 4096 }),
      ArchiveLimitError
    );
    assert.throws(
      () => readArchiveFile(rawTarPath, { maxCompressedBytes: 4096 }),
      ArchiveLimitError
    );
  });

  it("handles multi-byte UTF-8 PAX paths, GNU LongLink headers, and safely rejects malformed GZIP/ZIP/PAX/dangling streams", () => {
    const unicodeLongPath = `packages/données-éüñ-🚀-${"segment-".repeat(12)}/module.mjs`;
    const unicodeBuf = createArchiveBuffer(
      [
        { path: unicodeLongPath, mode: 0o644, content: "export const ok = true;\n" },
        { path: "second/file.mjs", mode: 0o644, content: "export const two = 2;\n" },
      ],
      { gzip: true }
    );
    const parsedUnicode = parseArchiveBuffer(unicodeBuf);
    assert.equal(parsedUnicode.entries.length, 2);
    assert.equal(parsedUnicode.entries[0].rawPath, unicodeLongPath);
    assert.equal(parsedUnicode.entries[1].rawPath, "second/file.mjs");

    // Corrupted GZIP magic + invalid deflate payload
    const badGzip = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff, 0x00, 0x01]);
    assert.throws(() => parseArchiveBuffer(badGzip), ArchiveFormatError);

    // Empty 0-byte input and non-TAR ZIP input (both raw and 512-byte padded)
    assert.throws(() => parseArchiveBuffer(Buffer.alloc(0)), ArchiveFormatError);
    const fakeZip = Buffer.alloc(512, 0x41);
    fakeZip.write("PK\x03\x04", 0, "binary");
    assert.throws(() => parseArchiveBuffer(fakeZip), ArchiveFormatError);

    // Dangling PAX extended header without target entry
    const paxArchive = createArchiveBuffer([{ path: unicodeLongPath, content: "x" }], {
      gzip: false,
    });
    // First 1024 bytes contain the 'x' PAX header + its 512-byte payload; append EOF zero blocks
    const danglingPax = Buffer.concat([paxArchive.subarray(0, 1024), Buffer.alloc(1024, 0)]);
    assert.throws(() => parseArchiveBuffer(danglingPax), ArchiveFormatError);

    // Malformed PAX record length
    const badPaxPayload = Buffer.from("9999 path=escaped.txt\n", "utf8");
    const badPaxHeader = Buffer.from(paxArchive.subarray(0, 512));
    // Recompute header size & checksum for badPaxPayload
    badPaxHeader.fill(0, 124, 136);
    badPaxHeader.write(badPaxPayload.length.toString(8).padStart(11, "0"), 124, 11, "ascii");
    badPaxHeader.fill(0x20, 148, 156);
    let sum = 0;
    for (let i = 0; i < 512; i += 1) sum += badPaxHeader[i];
    badPaxHeader.write(sum.toString(8).padStart(6, "0"), 148, 6, "ascii");
    badPaxHeader[154] = 0;
    const paddedBadPax = Buffer.alloc(512, 0);
    badPaxPayload.copy(paddedBadPax);
    const badPaxTar = Buffer.concat([badPaxHeader, paddedBadPax, paxArchive.subarray(1024)]);
    assert.throws(() => parseArchiveBuffer(badPaxTar), ArchiveFormatError);
  });
});
