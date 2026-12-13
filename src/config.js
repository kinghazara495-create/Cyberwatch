'use strict';
const path = require('path');
const crypto = require('crypto');
require('dotenv').config({ quiet: true });

const BASE_DIR = path.resolve(__dirname, '..');
const production = process.env.NODE_ENV === 'production';
const bool = (v, d) => (v === undefined ? d : String(v).toLowerCase() === 'true');
const secret = process.env.SECRET_KEY;
const demoMode = bool(process.env.DEMO_MODE, !production);
const seedDemoData = bool(process.env.SEED_DEMO_DATA, !production);
if (production && (demoMode || seedDemoData)) {
  throw new Error('Production requires DEMO_MODE=false and SEED_DEMO_DATA=false.');
}
if (production && (!secret || secret.length < 32 || /change-me|example|secret/i.test(secret))) {
  throw new Error('Production requires a unique SECRET_KEY of at least 32 characters.');
}

module.exports = {
  BASE_DIR,
  SECRET_KEY: secret || crypto.randomBytes(32).toString('hex'),
  DB_PATH: process.env.DATABASE_PATH || path.join(BASE_DIR, 'database', 'cyberwatch.db'),
  SESSION_HOURS: Math.min(12, Math.max(1, parseInt(process.env.SESSION_HOURS || '4', 10) || 4)),
  SESSION_COOKIE_SECURE: production ? true : bool(process.env.SESSION_COOKIE_SECURE, false),
  APP_NAME: 'CYBERWATCH',
  APP_TAGLINE: 'See Threats. Understand Risks. Stay Protected.',
  APP_VERSION: '3.0.0-SOC',
  COURSE: 'Security Architecture — SOC Operations',
  DEMO_MODE: demoMode,
  SEED_DEMO_DATA: seedDemoData,
  UPLOAD_FOLDER: process.env.UPLOAD_FOLDER || path.join(BASE_DIR, 'uploads'),
  MAX_UPLOAD_MB: Math.min(25, Math.max(1, parseInt(process.env.MAX_UPLOAD_MB || '10', 10) || 10)),
  ALLOWED_EXTENSIONS: new Set(['txt', 'log', 'csv', 'json', 'pcap', 'pcapng', 'xml', 'yaml', 'yml', 'pdf', 'png', 'jpg', 'jpeg', 'gif']),
  INSTANCE_FOLDER: process.env.INSTANCE_FOLDER || path.join(BASE_DIR, 'instance'),
  SECRET_KEY_FILE: path.join(BASE_DIR, 'instance', 'secret.key'),
  HOST: process.env.HOST || (production ? '0.0.0.0' : '127.0.0.1'),
  PORT: Math.min(65535, Math.max(1, parseInt(process.env.PORT || '5000', 10) || 5000)),
  DEBUG: production ? false : bool(process.env.NODE_DEBUG_MODE, false),
  MAX_FAILED_LOGINS: Math.min(10, Math.max(3, parseInt(process.env.MAX_FAILED_LOGINS || '5', 10) || 5)),
  LOCKOUT_MINUTES: Math.min(60, Math.max(5, parseInt(process.env.LOCKOUT_MINUTES || '15', 10) || 15)),
  PRODUCTION: production,
  TRUST_PROXY: process.env.TRUST_PROXY ? (/^\d+$/.test(process.env.TRUST_PROXY) ? Number(process.env.TRUST_PROXY) : process.env.TRUST_PROXY) : false,
};
