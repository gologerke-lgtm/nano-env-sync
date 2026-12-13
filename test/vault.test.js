const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { parseEnv, diffEnv, encryptEnv, decryptEnv, scanDirectory } = require("../src/vault");

test("encryptEnv and decryptEnv perform authenticated AES-256-GCM roundtrip", () => {
  const raw = "DB_PASS=super_secret_99\nAPI_KEY=ghp_1234567890abcdefghij";
  const vault = encryptEnv(raw, "strong-passphrase");
  assert.equal(decryptEnv(vault, "strong-passphrase"), raw);
  assert.throws(() => decryptEnv(vault, "wrong-passphrase"));
});

test("diffEnv detects missing, extra, and empty keys", () => {
  const res = diffEnv("PORT=3000\nEXTRA=1\nEMPTY=", "PORT=8080\nJWT_SECRET=changeme\nEMPTY=val");
  assert.deepEqual(res.missingInEnv, ["JWT_SECRET"]);
  assert.deepEqual(res.extraInEnv, ["EXTRA"]);
  assert.deepEqual(res.emptyInEnv, ["EMPTY"]);
});

test("scanDirectory catches exposed tokens and sensitive files", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "envscan-"));
  try {
    fs.writeFileSync(path.join(tmp, "config.js"), 'const token = "ghp_1234567890abcdefghijklmno";\n');
    fs.writeFileSync(path.join(tmp, ".env"), "SECRET=123\n");
    const findings = scanDirectory(tmp);
    assert.equal(findings.length, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
