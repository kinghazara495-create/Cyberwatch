'use strict';
/** Password hashing (Werkzeug-compatible), CSRF, Fernet encryption. */
const crypto = require('crypto');
const fs = require('fs');

// ---------------------------------------------------------------------------
// Passwords - format identical to Werkzeug 3 so the existing DB keeps working:
//   scrypt:32768:8:1$<salt>$<hex>      (new hashes)
//   pbkdf2:sha256:<iters>$<salt>$<hex> (verify only, older Werkzeug)
// ---------------------------------------------------------------------------
const N = 32768, R = 8, P = 1;

function generatePasswordHash(password) {
  const salt = crypto.randomBytes(12).toString('base64url').slice(0, 16);
  const h = crypto.scryptSync(password, salt, 64, { N, r: R, p: P, maxmem: 132 * N * R * P });
  return `scrypt:${N}:${R}:${P}$${salt}$${h.toString('hex')}`;
}

function checkPasswordHash(stored, password) {
  try {
    const [method, salt, hash] = String(stored).split('$');
    if (!method || !salt || !hash) return false;
    const parts = method.split(':');
    let derived;
    if (parts[0] === 'scrypt') {
      const n = +parts[1], r = +parts[2], p = +parts[3];
      derived = crypto.scryptSync(password, salt, hash.length / 2, { N: n, r, p, maxmem: 132 * n * r * p });
    } else if (parts[0] === 'pbkdf2') {
      derived = crypto.pbkdf2Sync(password, salt, +parts[2], hash.length / 2, parts[1]);
    } else return false;
    const expected = Buffer.from(hash, 'hex');
    return expected.length === derived.length && crypto.timingSafeEqual(expected, derived);
  } catch { return false; }
}

// ---------------------------------------------------------------------------
// CSRF
// ---------------------------------------------------------------------------
function csrfToken(session) {
  if (!session._csrf_token) session._csrf_token = crypto.randomBytes(24).toString('hex');
  return session._csrf_token;
}
function safeEqual(a, b) {
  if (!a || !b) return false;
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// ---------------------------------------------------------------------------
// Fernet (AES-128-CBC + HMAC-SHA256) - wire-compatible with Python's
// cryptography.fernet, so decrypt.py and instance/secret.key still work.
// ---------------------------------------------------------------------------
const b64uDecode = (s) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const b64uEncode = (b) => b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_');

function generateFernetKey() { return b64uEncode(crypto.randomBytes(32)); }

function loadOrCreateKey(file) {
  if (!fs.existsSync(file)) fs.writeFileSync(file, generateFernetKey());
  return fs.readFileSync(file, 'utf8').trim();
}

function fernetEncrypt(keyStr, data) {
  const key = b64uDecode(keyStr);
  if (key.length !== 32) throw new Error('Invalid Fernet key');
  const signKey = key.subarray(0, 16), encKey = key.subarray(16);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-128-cbc', encKey, iv);
  const ct = Buffer.concat([cipher.update(data), cipher.final()]);
  const ts = Buffer.alloc(8); ts.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000)));
  const body = Buffer.concat([Buffer.from([0x80]), ts, iv, ct]);
  const mac = crypto.createHmac('sha256', signKey).update(body).digest();
  return b64uEncode(Buffer.concat([body, mac]));
}

function fernetDecrypt(keyStr, token) {
  const key = b64uDecode(keyStr);
  const raw = b64uDecode(String(token).trim());
  const signKey = key.subarray(0, 16), encKey = key.subarray(16);
  const body = raw.subarray(0, raw.length - 32), mac = raw.subarray(raw.length - 32);
  const calc = crypto.createHmac('sha256', signKey).update(body).digest();
  if (!crypto.timingSafeEqual(mac, calc)) throw new Error('Invalid token (bad signature)');
  const iv = body.subarray(9, 25), ct = body.subarray(25);
  const d = crypto.createDecipheriv('aes-128-cbc', encKey, iv);
  return Buffer.concat([d.update(ct), d.final()]);
}

module.exports = {
  generatePasswordHash, checkPasswordHash, csrfToken, safeEqual,
  loadOrCreateKey, fernetEncrypt, fernetDecrypt,
};
