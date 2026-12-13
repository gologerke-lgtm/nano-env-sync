# nano-env-sync

Zero-dependency Node.js **.env Secret Leak Scanner, AES-256-GCM Encrypted Vault & Diff CLI + Web Dashboard**.

## CLI Usage

```bash
# Scan a directory for exposed tokens, private keys & unignored .env/.jks files
node src/cli.js scan .

# Encrypt .env to .env.vault using AES-256-GCM + scrypt
node src/cli.js encrypt .env my-master-passphrase

# Decrypt .env.vault to stdout
node src/cli.js decrypt .env.vault my-master-passphrase

# Diff .env against .env.example
node src/cli.js diff .env .env.example

# Start interactive web UI on http://localhost:4700
npm start
```

## Run Tests

```bash
npm test
```
