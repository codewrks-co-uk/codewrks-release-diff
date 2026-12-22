/**
 * @codewrks/release-diff — Forbidden-file & redacted credential/secret detector.
 *
 * Copyright 2026 Luke Mawdsley trading as CODEWRKS Technologies
 * SPDX-License-Identifier: Apache-2.0
 */

import { normalizeEntryPath } from "./security.mjs";

export const DEFAULT_FORBIDDEN_GLOBS = Object.freeze([
  ".git",
  ".git/**",
  "**/.git",
  "**/.git/**",
  ".env",
  "**/.env",
  ".env.*",
  "**/.env.*",
  "**/*.map",
  "**/.DS_Store",
  ".DS_Store",
  "**/Thumbs.db",
  "Thumbs.db",
  "**/*.tsbuildinfo",
  "*.tsbuildinfo",
]);

export const DEFAULT_ALLOWED_GLOBS = Object.freeze([
  ".env.example",
  "**/.env.example",
  ".env.sample",
  "**/.env.sample",
  ".env.template",
  "**/.env.template",
]);

const SECRET_FILE_GLOBS = [
  { id: "PRIVATE_KEY_FILE", glob: "**/*.pem", reason: "PEM certificate or key file in archive" },
  { id: "PRIVATE_KEY_FILE", glob: "*.pem", reason: "PEM certificate or key file in archive" },
  { id: "PRIVATE_KEY_FILE", glob: "**/*.key", reason: "Private key file (*.key) in archive" },
  { id: "PRIVATE_KEY_FILE", glob: "*.key", reason: "Private key file (*.key) in archive" },
  { id: "PKCS12_KEYSTORE", glob: "**/*.p12", reason: "PKCS#12 keystore in archive" },
  { id: "PKCS12_KEYSTORE", glob: "*.p12", reason: "PKCS#12 keystore in archive" },
  { id: "PKCS12_KEYSTORE", glob: "**/*.pfx", reason: "PFX keystore in archive" },
  { id: "PKCS12_KEYSTORE", glob: "*.pfx", reason: "PFX keystore in archive" },
  { id: "SSH_PRIVATE_KEY", glob: "**/id_rsa", reason: "SSH RSA private key filename" },
  { id: "SSH_PRIVATE_KEY", glob: "id_rsa", reason: "SSH RSA private key filename" },
  { id: "SSH_PRIVATE_KEY", glob: "**/id_ed25519", reason: "SSH Ed25519 private key filename" },
  { id: "SSH_PRIVATE_KEY", glob: "id_ed25519", reason: "SSH Ed25519 private key filename" },
  { id: "NETRC_CREDENTIALS", glob: "**/.netrc", reason: ".netrc credentials file" },
  { id: "NETRC_CREDENTIALS", glob: ".netrc", reason: ".netrc credentials file" },
  { id: "CREDENTIALS_JSON", glob: "**/credentials.json", reason: "credentials.json file in archive" },
  { id: "CREDENTIALS_JSON", glob: "credentials.json", reason: "credentials.json file in archive" },
  {
    id: "SERVICE_ACCOUNT_KEY",
    glob: "**/service-account*.json",
    reason: "Cloud service-account key filename in archive",
  },
  {
    id: "SERVICE_ACCOUNT_KEY",
    glob: "service-account*.json",
    reason: "Cloud service-account key filename in archive",
  },
];

const SECRET_CONTENT_RULES = [
  {
    id: "PEM_PRIVATE_KEY",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----/,
    reason: "Embedded PEM private key header",
  },
  {
    id: "GITHUB_TOKEN",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/,
    reason: "Embedded GitHub authentication token",
  },
  {
    id: "AWS_ACCESS_KEY_ID",
    regex: /\bAKIA[0-9A-Z]{16}\b/,
    reason: "Embedded AWS access key ID",
  },
  {
    id: "STRIPE_LIVE_KEY",
    regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b/,
    reason: "Embedded Stripe live API key",
  },
  {
    id: "SLACK_TOKEN",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/,
    reason: "Embedded Slack token",
  },
  {
    id: "NPM_AUTH_TOKEN",
    regex: /_authToken\s*=\s*[^\s"']+/,
    reason: "Embedded npm registry _authToken",
  },
];

/**
 * Compile a glob pattern (*, **, ?) into an anchored RegExp.
 */
export function globToRegExp(glob) {
  let out = "^";
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i];
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        if (glob[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
          continue;
        }
        out += ".*";
        i += 2;
        continue;
      }
      out += "[^/]*";
      i += 1;
      continue;
    }
    if (ch === "?") {
      out += "[^/]";
      i += 1;
      continue;
    }
    if ("+.^$|()[]{}".includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
    i += 1;
  }
  out += "$";
  return new RegExp(out);
}

export function matchesAnyGlob(targetPath, compiledGlobs) {
  for (const item of compiledGlobs) {
    if (item.rx.test(targetPath)) return item.glob;
  }
  return null;
}

export function compileGlobList(globs) {
  return (globs || []).map((glob) => ({ glob, rx: globToRegExp(glob) }));
}

const COMPILED_SECRET_FILE_RULES = SECRET_FILE_GLOBS.map((r) => ({
  ...r,
  rx: globToRegExp(r.glob),
}));

/**
 * Scan archive entries for forbidden files and secrets/credentials.
 * Never echoes raw secret values into findings.
 */
export function scanArchiveHygiene(entries, policy) {
  const forbiddenFindings = [];
  const secretFindings = [];

  for (const entry of entries) {
    const norm = normalizeEntryPath(entry.rawPath);
    if (!norm || norm === ".") continue;
    if (matchesAnyGlob(norm, policy.compiledExclude)) continue;

    const explicitlyAllowed = Boolean(matchesAnyGlob(norm, policy.compiledAllowFiles));

    if (!explicitlyAllowed) {
      const matchedForbidden = matchesAnyGlob(norm, policy.compiledForbiddenFiles);
      if (matchedForbidden) {
        forbiddenFindings.push({
          path: norm,
          matchedPattern: matchedForbidden,
          reason: `Matched forbidden file rule '${matchedForbidden}'`,
        });
      }
    }

    if (!policy.scanSecrets) continue;

    if (!explicitlyAllowed) {
      for (const rule of COMPILED_SECRET_FILE_RULES) {
        if (rule.rx.test(norm)) {
          secretFindings.push({
            ruleId: rule.id,
            kind: "filename",
            path: norm,
            line: null,
            reason: rule.reason,
          });
          break;
        }
      }
    }

    if (entry.type === "file" && typeof entry.textContent === "string") {
      const lines = entry.textContent.split(/\r?\n/);
      for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
        const line = lines[lineIdx];
        for (const rule of SECRET_CONTENT_RULES) {
          if (rule.regex.test(line)) {
            secretFindings.push({
              ruleId: rule.id,
              kind: "content",
              path: norm,
              line: lineIdx + 1,
              reason: rule.reason,
            });
          }
        }
      }
    }
  }

  forbiddenFindings.sort((a, b) => a.path.localeCompare(b.path));
  secretFindings.sort(
    (a, b) => a.path.localeCompare(b.path) || (a.line || 0) - (b.line || 0) || a.ruleId.localeCompare(b.ruleId)
  );

  return {
    forbiddenFindings,
    secretFindings,
  };
}
