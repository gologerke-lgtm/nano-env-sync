const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const SECRET_PATTERNS = [
  { name: "GitHub Token", regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g },
  { name: "AWS Access Key", regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "Private Key Block", regex: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: "Generic API Secret", regex: /(?:api[_-]?key|secret|token|password)\s*[:=]\s*['"]?[A-Za-z0-9_\-./+=]{16,}['"]?/gi },
  { name: "JWT Token", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g }
];

function parseEnv(content) {
  const out = {};
  for (const rawLine of String(content).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

function diffEnv(envContent, exampleContent) {
  const actual = parseEnv(envContent);
  const example = parseEnv(exampleContent);
  const actualKeys = Object.keys(actual);
  const exampleKeys = Object.keys(example);

  return {
    missingInEnv: exampleKeys.filter((k) => !(k in actual)),
    extraInEnv: actualKeys.filter((k) => !(k in example)),
    emptyInEnv: actualKeys.filter((k) => actual[k] === ""),
    syncedCount: exampleKeys.filter((k) => k in actual && actual[k] !== "").length
  };
}

function encryptEnv(plainText, passphrase) {
  if (!passphrase || passphrase.length < 6) {
    throw new Error("Passphrase must be at least 6 characters");
  }
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(passphrase, salt, 32);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plainText), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return JSON.stringify(
    {
      version: 1,
      alg: "aes-256-gcm",
      salt: salt.toString("hex"),
      iv: iv.toString("hex"),
      tag: tag.toString("hex"),
      data: encrypted.toString("base64")
    },
    null,
    2
  );
}

function decryptEnv(vaultJson, passphrase) {
  const payload = typeof vaultJson === "string" ? JSON.parse(vaultJson) : vaultJson;
  const salt = Buffer.from(payload.salt, "hex");
  const iv = Buffer.from(payload.iv, "hex");
  const tag = Buffer.from(payload.tag, "hex");
  const data = Buffer.from(payload.data, "base64");
  const key = crypto.scryptSync(passphrase, salt, 32);

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
}

function scanDirectory(targetDir) {
  const findings = [];
  const skipDirs = new Set([".git", "node_modules", ".gradle", "build", "dist", ".venv"]);

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (entry.name === ".env" || entry.name.endsWith(".jks") || entry.name.endsWith(".keystore")) {
        findings.push({
          file: path.relative(targetDir, full),
          line: 0,
          rule: "Sensitive File Present",
          preview: entry.name
        });
        continue;
      }
      if (!/\.(js|ts|json|md|py|sh|yml|yaml|txt|example)$/i.test(entry.name)) continue;
      const content = fs.readFileSync(full, "utf8");
      const lines = content.split(/\r?\n/);
      lines.forEach((lineText, idx) => {
        for (const rule of SECRET_PATTERNS) {
          rule.regex.lastIndex = 0;
          const match = rule.regex.exec(lineText);
          if (match) {
            findings.push({
              file: path.relative(targetDir, full),
              line: idx + 1,
              rule: rule.name,
              preview: match[0].slice(0, 12) + "..."
            });
            break;
          }
        }
      });
    }
  }

  walk(targetDir);
  return findings;
}

module.exports = { parseEnv, diffEnv, encryptEnv, decryptEnv, scanDirectory };
