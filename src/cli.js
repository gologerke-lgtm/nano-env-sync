#!/usr/bin/env node
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { diffEnv, encryptEnv, decryptEnv, scanDirectory } = require("./vault");

const args = process.argv.slice(2);
const cmd = args[0] || "serve";
const port = Number(process.env.PORT || 4700);

const UI_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NanoEnvSync — Secret Scanner & AES-256 Vault</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --accent: #10b981; --warn: #f59e0b; --text: #f8fafc; --muted: #94a3b8; }
    * { box-sizing: border-box; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    body { margin: 0; background: var(--bg); color: var(--text); padding: 20px; max-width: 960px; margin-inline: auto; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; }
    h1 { margin: 0; font-size: 1.25rem; color: var(--accent); }
    .card { background: var(--card); border: 1px solid #334155; border-radius: 12px; padding: 14px; margin-bottom: 14px; }
    .label { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; margin-bottom: 8px; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
    input, textarea, button { padding: 9px 12px; border-radius: 8px; border: 1px solid #334155; background: #020617; color: var(--text); font-size: 0.84rem; }
    input { flex: 1; min-width: 200px; }
    textarea { width: 100%; min-height: 90px; }
    button { background: var(--accent); color: #022c22; font-weight: 700; border: none; cursor: pointer; }
    button.sec { background: #334155; color: var(--text); }
    pre { margin: 8px 0 0; background: #020617; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.8rem; color: #e2e8f0; }
  </style>
</head>
<body>
  <header>
    <h1>NanoEnvSync</h1>
    <span style="font-size:0.8rem;color:var(--muted);">AES-256-GCM Vault & Leak Scanner</span>
  </header>

  <div class="card">
    <div class="label">1. Repository Secret Leak Scanner</div>
    <div class="row">
      <input id="scanPath" value="." placeholder="Directory path to scan" />
      <button onclick="runScan()">Scan Directory</button>
    </div>
    <pre id="scanOut">Click "Scan Directory" to audit files for exposed keys or .env files...</pre>
  </div>

  <div class="card">
    <div class="label">2. AES-256-GCM .env Encrypt / Decrypt Vault</div>
    <textarea id="envBox" placeholder="API_KEY=sk_live_1234567890abcdef&#10;JWT_SECRET=super_secret_token">PORT=4700&#10;API_KEY=demo_secret_key_987654</textarea>
    <div class="row" style="margin-top:8px;">
      <input id="passInput" type="password" value="master-pass-2026" placeholder="Master passphrase" />
      <button onclick="doEncrypt()">Encrypt to Vault</button>
      <button class="sec" onclick="doDecrypt()">Decrypt Vault</button>
    </div>
    <pre id="vaultOut">Encrypted JSON vault payload will appear here...</pre>
  </div>

  <script>
    async function runScan() {
      const target = document.getElementById("scanPath").value.trim() || ".";
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target })
      }).then(r => r.json());
      document.getElementById("scanOut").textContent = JSON.stringify(res, null, 2);
    }

    async function doEncrypt() {
      const text = document.getElementById("envBox").value;
      const passphrase = document.getElementById("passInput").value;
      const res = await fetch("/api/encrypt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, passphrase })
      }).then(r => r.json());
      document.getElementById("vaultOut").textContent = res.vault || JSON.stringify(res, null, 2);
    }

    async function doDecrypt() {
      const vault = document.getElementById("vaultOut").textContent;
      const passphrase = document.getElementById("passInput").value;
      const res = await fetch("/api/decrypt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ vault, passphrase })
      }).then(r => r.json());
      if (res.plain) document.getElementById("envBox").value = res.plain;
      else alert(res.error || "Decryption failed");
    }
  </script>
</body>
</html>`;

if (cmd === "scan") {
  const target = path.resolve(args[1] || ".");
  const findings = scanDirectory(target);
  console.log(JSON.stringify({ target, findingsCount: findings.length, findings }, null, 2));
  process.exit(findings.length > 0 ? 1 : 0);
}

if (cmd === "encrypt") {
  const inFile = path.resolve(args[1] || ".env");
  const pass = args[2] || process.env.VAULT_PASS;
  const out = encryptEnv(fs.readFileSync(inFile, "utf8"), pass);
  fs.writeFileSync(`${inFile}.vault`, out);
  console.log(`Encrypted ${inFile} -> ${inFile}.vault`);
  process.exit(0);
}

if (cmd === "decrypt") {
  const inFile = path.resolve(args[1] || ".env.vault");
  const pass = args[2] || process.env.VAULT_PASS;
  const plain = decryptEnv(fs.readFileSync(inFile, "utf8"), pass);
  console.log(plain);
  process.exit(0);
}

if (cmd === "diff") {
  const envFile = path.resolve(args[1] || ".env");
  const exFile = path.resolve(args[2] || ".env.example");
  console.log(JSON.stringify(diffEnv(fs.readFileSync(envFile, "utf8"), fs.readFileSync(exFile, "utf8")), null, 2));
  process.exit(0);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  if (req.method === "GET" && url.pathname === "/") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(UI_HTML);
  }
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");

  try {
    if (req.method === "POST" && url.pathname === "/api/scan") {
      const target = path.resolve(body.target || ".");
      const findings = scanDirectory(target);
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ target, findingsCount: findings.length, findings }));
    }
    if (req.method === "POST" && url.pathname === "/api/encrypt") {
      const vault = encryptEnv(body.text || "", body.passphrase || "");
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ vault }));
    }
    if (req.method === "POST" && url.pathname === "/api/decrypt") {
      const plain = decryptEnv(body.vault || "{}", body.passphrase || "");
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ plain }));
    }
  } catch (err) {
    res.writeHead(400, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ error: err.message }));
  }

  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(port, () => console.log(`NanoEnvSync running on http://localhost:${port}`));
