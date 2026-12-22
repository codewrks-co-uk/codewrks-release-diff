/**
 * @codewrks/release-diff — Pure Node.js bounded in-memory TAR & TAR.GZ parser.
 * Never extracts untrusted entries to the host filesystem.
 *
 * Copyright 2026 Luke Mawdsley trading as CODEWRKS Technologies
 * SPDX-License-Identifier: Apache-2.0
 */

import crypto from "node:crypto";
import fs from "node:fs";
import zlib from "node:zlib";

export class InputError extends Error {
  constructor(message) {
    super(message);
    this.name = "InputError";
  }
}

export class ArchiveFormatError extends InputError {
  constructor(message) {
    super(message);
    this.name = "ArchiveFormatError";
  }
}

export class ArchiveLimitError extends InputError {
  constructor(message) {
    super(message);
    this.name = "ArchiveLimitError";
  }
}

export const DEFAULT_LIMITS = Object.freeze({
  maxCompressedBytes: 256 * 1024 * 1024,
  maxUncompressedBytes: 1024 * 1024 * 1024,
  maxEntries: 50_000,
  maxSingleEntryBytes: 256 * 1024 * 1024,
  maxCompressionRatio: 100,
  maxInspectTextBytes: 2 * 1024 * 1024,
});

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function readNullTerminated(buf, start, length) {
  const slice = buf.subarray(start, start + length);
  const zeroIdx = slice.indexOf(0);
  const end = zeroIdx === -1 ? slice.length : zeroIdx;
  return slice.subarray(0, end).toString("utf8");
}

function parseTarNumber(buf, start, length) {
  const slice = buf.subarray(start, start + length);
  if (slice.every((b) => b === 0)) return 0;

  // GNU base-256 big-endian positive integer representation (high bit set)
  if ((slice[0] & 0x80) !== 0) {
    let val = 0n;
    for (let i = 0; i < length; i += 1) {
      const byte = i === 0 ? slice[i] & 0x7f : slice[i];
      val = (val << 8n) | BigInt(byte);
    }
    if (val > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new ArchiveLimitError("TAR numeric field exceeds safe integer bounds.");
    }
    return Number(val);
  }

  const str = readNullTerminated(buf, start, length).trim();
  if (!str) return 0;
  if (!/^[0-7]+$/.test(str)) {
    throw new ArchiveFormatError(`Invalid octal number '${str}' in TAR header.`);
  }
  return Number.parseInt(str, 8);
}

function isZeroBlock(block) {
  for (let i = 0; i < block.length; i += 1) {
    if (block[i] !== 0) return false;
  }
  return true;
}

function verifyHeaderChecksum(block) {
  const stored = parseTarNumber(block, 148, 8);
  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < 512; i += 1) {
    const b = i >= 148 && i < 156 ? 0x20 : block[i];
    unsignedSum += b;
    signedSum += b > 127 ? b - 256 : b;
  }
  if (stored !== unsignedSum && stored !== signedSum) {
    throw new ArchiveFormatError(
      `TAR header checksum mismatch (expected ${stored}, computed ${unsignedSum}).`
    );
  }
}

function parsePaxRecords(buf) {
  const attrs = {};
  let pos = 0;
  while (pos < buf.length) {
    const spaceIdx = buf.indexOf(0x20, pos);
    if (spaceIdx === -1) {
      throw new ArchiveFormatError("Malformed PAX extended header: missing length delimiter.");
    }
    const lenStr = buf.subarray(pos, spaceIdx).toString("ascii");
    if (!/^\d+$/.test(lenStr)) {
      throw new ArchiveFormatError("Malformed PAX extended header length.");
    }
    const recordLen = Number.parseInt(lenStr, 10);
    const prefixBytes = spaceIdx - pos + 1;
    if (!Number.isSafeInteger(recordLen) || recordLen <= prefixBytes || pos + recordLen > buf.length) {
      throw new ArchiveFormatError("Malformed PAX extended header length.");
    }
    let body = buf.subarray(spaceIdx + 1, pos + recordLen).toString("utf8");
    if (body.endsWith("\n")) {
      body = body.slice(0, -1);
    }
    const eqIdx = body.indexOf("=");
    if (eqIdx <= 0) {
      throw new ArchiveFormatError("Malformed PAX extended header key-value record.");
    }
    attrs[body.slice(0, eqIdx)] = body.slice(eqIdx + 1);
    pos += recordLen;
  }
  return attrs;
}

function mapTypeFlag(flag) {
  switch (flag) {
    case "0":
    case "\0":
    case "":
      return "file";
    case "1":
      return "hardlink";
    case "2":
      return "symlink";
    case "3":
      return "chardev";
    case "4":
      return "blockdev";
    case "5":
      return "directory";
    case "6":
      return "fifo";
    default:
      return "other";
  }
}

function isLikelyText(buf) {
  const checkLen = Math.min(buf.length, 4096);
  for (let i = 0; i < checkLen; i += 1) {
    if (buf[i] === 0) return false;
  }
  return true;
}

/**
 * Parse a .tar or .tar.gz buffer safely in memory with strict resource limits.
 *
 * @param {Buffer} rawBuffer
 * @param {Partial<typeof DEFAULT_LIMITS>} [customLimits]
 */
export function parseArchiveBuffer(rawBuffer, customLimits = {}) {
  if (!Buffer.isBuffer(rawBuffer)) {
    throw new InputError("Expected Buffer input to parseArchiveBuffer.");
  }
  const limits = { ...DEFAULT_LIMITS, ...customLimits };

  if (rawBuffer.length > limits.maxCompressedBytes) {
    throw new ArchiveLimitError(
      `Archive size (${rawBuffer.length} bytes) exceeds maxCompressedBytes (${limits.maxCompressedBytes}).`
    );
  }

  const archiveSha256 = sha256Hex(rawBuffer);
  const isGzip = rawBuffer.length >= 2 && rawBuffer[0] === 0x1f && rawBuffer[1] === 0x8b;

  let tarBuf;
  if (isGzip) {
    try {
      tarBuf = zlib.gunzipSync(rawBuffer, {
        maxOutputLength: limits.maxUncompressedBytes,
      });
    } catch (err) {
      if (err?.code === "ERR_BUFFER_TOO_LARGE") {
        throw new ArchiveLimitError(
          `Decompressed archive exceeds maxUncompressedBytes (${limits.maxUncompressedBytes}).`
        );
      }
      throw new ArchiveFormatError(`Failed to decompress GZIP archive: ${err.message}`);
    }
    if (rawBuffer.length > 0 && tarBuf.length / rawBuffer.length > limits.maxCompressionRatio) {
      throw new ArchiveLimitError(
        `Compression ratio (${(tarBuf.length / rawBuffer.length).toFixed(1)}x) exceeds maxCompressionRatio (${limits.maxCompressionRatio}x).`
      );
    }
  } else {
    if (rawBuffer.length > limits.maxUncompressedBytes) {
      throw new ArchiveLimitError(
        `TAR size (${rawBuffer.length} bytes) exceeds maxUncompressedBytes (${limits.maxUncompressedBytes}).`
      );
    }
    tarBuf = rawBuffer;
  }

  if (tarBuf.length === 0 || tarBuf.length % 512 !== 0) {
    throw new ArchiveFormatError(
      `Invalid TAR stream length (${tarBuf.length} bytes; expected non-zero multiple of 512).`
    );
  }

  const entries = [];
  let globalPax = {};
  let nextPax = {};
  let nextGnuLongPath = null;
  let nextGnuLongLink = null;
  let metadataHeadersSeen = 0;
  const maxMetadataHeaders = Math.max(limits.maxEntries * 4, 16);
  let offset = 0;

  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    offset += 512;

    if (isZeroBlock(header)) {
      break;
    }

    verifyHeaderChecksum(header);

    const nameField = readNullTerminated(header, 0, 100);
    const modeNum = parseTarNumber(header, 100, 8) & 0o7777;
    let size = parseTarNumber(header, 124, 12);
    const typeFlagChar = header[156] === 0 ? "\0" : String.fromCharCode(header[156]);
    const linkNameField = readNullTerminated(header, 157, 100);
    const magic = readNullTerminated(header, 257, 6);
    const prefix = magic.startsWith("ustar") ? readNullTerminated(header, 345, 155) : "";

    const isPerEntryMeta = typeFlagChar === "x" || typeFlagChar === "L" || typeFlagChar === "K";
    const isMetaHeader = isPerEntryMeta || typeFlagChar === "g";
    const mergedPax = isMetaHeader ? {} : { ...globalPax, ...nextPax };
    if (!isMetaHeader && mergedPax.size !== undefined) {
      const rawPaxSize = String(mergedPax.size);
      if (!/^\d+$/.test(rawPaxSize)) {
        throw new ArchiveFormatError("Invalid PAX size attribute.");
      }
      const paxSize = Number.parseInt(rawPaxSize, 10);
      if (!Number.isSafeInteger(paxSize) || paxSize < 0) {
        throw new ArchiveFormatError("Invalid PAX size attribute.");
      }
      size = paxSize;
    }

    if (size < 0 || size > limits.maxSingleEntryBytes) {
      throw new ArchiveLimitError(
        `Entry size (${size} bytes) exceeds maxSingleEntryBytes (${limits.maxSingleEntryBytes}).`
      );
    }
    if (offset + size > tarBuf.length) {
      throw new ArchiveFormatError("Truncated TAR archive: entry payload extends past end of archive.");
    }

    const payload = tarBuf.subarray(offset, offset + size);
    const paddedSize = Math.ceil(size / 512) * 512;
    offset += paddedSize;

    if (isMetaHeader) {
      metadataHeadersSeen += 1;
      if (metadataHeadersSeen > maxMetadataHeaders) {
        throw new ArchiveLimitError(
          `Archive extended metadata header count exceeds limit (${maxMetadataHeaders}).`
        );
      }
      if (typeFlagChar === "x") {
        nextPax = { ...nextPax, ...parsePaxRecords(payload) };
        continue;
      }
      if (typeFlagChar === "g") {
        globalPax = { ...globalPax, ...parsePaxRecords(payload) };
        continue;
      }
      if (typeFlagChar === "L") {
        nextGnuLongPath = payload.toString("utf8").replace(/\0+$/, "");
        continue;
      }
      if (typeFlagChar === "K") {
        nextGnuLongLink = payload.toString("utf8").replace(/\0+$/, "");
        continue;
      }
    }

    const combinedUstarPath = prefix ? `${prefix}/${nameField}` : nameField;
    const rawPath = nextGnuLongPath ?? mergedPax.path ?? combinedUstarPath;
    const linkTarget = nextGnuLongLink ?? mergedPax.linkpath ?? linkNameField;

    nextPax = {};
    nextGnuLongPath = null;
    nextGnuLongLink = null;

    if (entries.length + 1 > limits.maxEntries) {
      throw new ArchiveLimitError(
        `Archive entry count exceeds maxEntries (${limits.maxEntries}).`
      );
    }

    const type = mapTypeFlag(typeFlagChar);
    const modeOctal = modeNum.toString(8).padStart(4, "0");
    const contentSha256 = type === "file" ? sha256Hex(payload) : null;
    const textContent =
      type === "file" && size <= limits.maxInspectTextBytes && isLikelyText(payload)
        ? payload.toString("utf8")
        : null;

    entries.push({
      rawPath,
      type,
      typeFlag: typeFlagChar === "\0" ? "0" : typeFlagChar,
      mode: modeOctal,
      modeNumeric: modeNum,
      size,
      sha256: contentSha256,
      linkTarget: linkTarget || null,
      textContent,
    });
  }

  if (nextGnuLongPath !== null || nextGnuLongLink !== null || Object.keys(nextPax).length > 0) {
    throw new ArchiveFormatError(
      "Truncated TAR archive: dangling PAX or GNU extended header without target entry."
    );
  }

  return {
    format: isGzip ? "tar.gz" : "tar",
    compressedBytes: rawBuffer.length,
    uncompressedBytes: tarBuf.length,
    archiveSha256,
    entries,
  };
}

/**
 * Read and parse an archive file from disk safely in memory.
 */
export function readArchiveFile(filePath, customLimits = {}) {
  if (!fs.existsSync(filePath)) {
    throw new InputError(`Archive not found: ${filePath}`);
  }
  const st = fs.statSync(filePath);
  if (!st.isFile()) {
    throw new InputError(`Archive path is not a regular file: ${filePath}`);
  }
  const limits = { ...DEFAULT_LIMITS, ...customLimits };
  if (st.size > limits.maxCompressedBytes) {
    throw new ArchiveLimitError(
      `Archive '${filePath}' (${st.size} bytes) exceeds maxCompressedBytes (${limits.maxCompressedBytes}).`
    );
  }
  if (st.size > limits.maxUncompressedBytes) {
    const fd = fs.openSync(filePath, "r");
    try {
      const magic = Buffer.alloc(2);
      const bytesRead = fs.readSync(fd, magic, 0, 2, 0);
      const isGzip = bytesRead === 2 && magic[0] === 0x1f && magic[1] === 0x8b;
      if (!isGzip) {
        throw new ArchiveLimitError(
          `TAR size (${st.size} bytes) exceeds maxUncompressedBytes (${limits.maxUncompressedBytes}).`
        );
      }
    } finally {
      fs.closeSync(fd);
    }
  }
  const buf = fs.readFileSync(filePath);
  return parseArchiveBuffer(buf, limits);
}

function writeOctal(buf, offset, length, value) {
  const oct = value.toString(8).padStart(length - 1, "0");
  buf.write(oct, offset, length - 1, "ascii");
  buf[offset + length - 1] = 0;
}

function buildUstarHeader({ name, mode = 0o644, size = 0, typeFlag = "0", linkTarget = "", mtime = 0 }) {
  const header = Buffer.alloc(512, 0);
  header.write(name.slice(0, 100), 0, "utf8");
  writeOctal(header, 100, 8, mode & 0o7777);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, mtime);
  header.fill(0x20, 148, 156);
  header.write(typeFlag, 156, 1, "ascii");
  if (linkTarget) {
    header.write(linkTarget.slice(0, 100), 157, "utf8");
  }
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");

  let sum = 0;
  for (let i = 0; i < 512; i += 1) sum += header[i];
  const chk = sum.toString(8).padStart(6, "0");
  header.write(chk, 148, 6, "ascii");
  header[154] = 0;
  header[155] = 0x20;
  return header;
}

function formatPaxRecord(key, value) {
  const body = ` ${key}=${value}\n`;
  let len = Buffer.byteLength(body, "utf8") + 1;
  while (true) {
    const candidate = `${len}${body}`;
    const actual = Buffer.byteLength(candidate, "utf8");
    if (actual === len) return candidate;
    len = actual;
  }
}

/**
 * Deterministic in-memory TAR / TAR.GZ builder (for tests & programmatic usage).
 */
export function createArchiveBuffer(items, { gzip = false } = {}) {
  const chunks = [];
  for (const item of items) {
    const typeFlag =
      item.type === "directory"
        ? "5"
        : item.type === "symlink"
          ? "2"
          : item.type === "hardlink"
            ? "1"
            : item.type === "fifo"
              ? "6"
              : item.typeFlag || "0";
    const data =
      typeFlag === "0"
        ? Buffer.isBuffer(item.content)
          ? item.content
          : Buffer.from(item.content || "", "utf8")
        : Buffer.alloc(0);

    const needsPax =
      Buffer.byteLength(item.path, "utf8") > 100 ||
      (item.linkTarget && Buffer.byteLength(item.linkTarget, "utf8") > 100);

    if (needsPax) {
      let paxStr = formatPaxRecord("path", item.path);
      if (item.linkTarget) {
        paxStr += formatPaxRecord("linkpath", item.linkTarget);
      }
      const paxBuf = Buffer.from(paxStr, "utf8");
      chunks.push(
        buildUstarHeader({
          name: "PaxHeader/entry",
          mode: 0o644,
          size: paxBuf.length,
          typeFlag: "x",
        })
      );
      chunks.push(paxBuf);
      const paxPad = (512 - (paxBuf.length % 512)) % 512;
      if (paxPad > 0) chunks.push(Buffer.alloc(paxPad, 0));
    }

    chunks.push(
      buildUstarHeader({
        name: item.path.slice(0, 100),
        mode: item.mode ?? (typeFlag === "5" ? 0o755 : 0o644),
        size: data.length,
        typeFlag,
        linkTarget: item.linkTarget || "",
      })
    );

    if (data.length > 0) {
      chunks.push(data);
      const pad = (512 - (data.length % 512)) % 512;
      if (pad > 0) chunks.push(Buffer.alloc(pad, 0));
    }
  }

  chunks.push(Buffer.alloc(1024, 0));
  const tar = Buffer.concat(chunks);
  if (!gzip) return tar;
  return zlib.gzipSync(tar, { level: 9, mtime: 0 });
}
