/**
 * @codewrks/release-diff — Public programmatic ESM API.
 *
 * Copyright 2026 Luke Mawdsley trading as CODEWRKS Technologies
 * SPDX-License-Identifier: Apache-2.0
 */

export {
  ArchiveFormatError,
  ArchiveLimitError,
  createArchiveBuffer,
  DEFAULT_LIMITS,
  InputError,
  parseArchiveBuffer,
  readArchiveFile,
} from "./tar.mjs";
export { auditArchiveSecurity, normalizeEntryPath } from "./security.mjs";
export {
  compileGlobList,
  DEFAULT_ALLOWED_GLOBS,
  DEFAULT_FORBIDDEN_GLOBS,
  globToRegExp,
  scanArchiveHygiene,
} from "./hygiene.mjs";
export { loadReleaseDiffConfig, resolveExpectedSha256, verifySha256Digest } from "./policy.mjs";
export { compareArchives, inspectArchive } from "./diff.mjs";
export { formatJsonOutput, formatTextOutput } from "./reporter.mjs";
