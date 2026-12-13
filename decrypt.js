#!/usr/bin/env node
'use strict';
// Usage: node decrypt.js cyberwatch_report.enc   (key is read from instance/secret.key)
const fs = require('fs');
const path = require('path');
const { fernetDecrypt } = require('./src/security');

if (process.argv.length < 3) {
  console.log('Usage: node decrypt.js <encrypted_file>\nKey is read from instance/secret.key');
  process.exit(1);
}
const keyPath = path.join(__dirname, 'instance', 'secret.key');
if (!fs.existsSync(keyPath)) { console.error(`[!] Key file not found: ${keyPath}`); process.exit(1); }
try {
  process.stdout.write(fernetDecrypt(fs.readFileSync(keyPath, 'utf8').trim(), fs.readFileSync(process.argv[2], 'utf8')).toString('utf8'));
} catch (e) { console.error('[!] Decryption failed:', e.message); process.exit(1); }
