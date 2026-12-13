'use strict';
/**
 * SQLite data layer (better-sqlite3).
 * Table + column names mirror the original Flask-SQLAlchemy models, so an
 * existing cyberwatch.db from the Python version can be dropped in unchanged.
 */
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const config = require('./config');

fs.mkdirSync(path.dirname(config.DB_PATH), { recursive: true });
const db = new Database(config.DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ---------------------------------------------------------------------------
// Time helpers  (stored as 'YYYY-MM-DD HH:MM:SS.ffffff' UTC, like SQLAlchemy)
// ---------------------------------------------------------------------------
const pad = (n, w = 2) => String(n).padStart(w, '0');
function fmt(d = new Date()) {
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
         `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.${pad(d.getUTCMilliseconds(), 3)}000`;
}
const now = () => fmt(new Date());
const minutesAgo = (m) => fmt(new Date(Date.now() - m * 60000));
const parseTs = (s) => (s ? new Date(String(s).replace(' ', 'T').replace(/Z$/, '') + 'Z') : new Date());
const iso = (s) => (s ? String(s).replace(' ', 'T') : null);        // Python .isoformat() equivalent
const short = (s) => (s ? String(s).slice(0, 19) : null);           // '%Y-%m-%d %H:%M:%S'

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username VARCHAR(60) NOT NULL UNIQUE,
  email VARCHAR(120) UNIQUE,
  full_name VARCHAR(120),
  pw_hash VARCHAR(255) NOT NULL,
  role VARCHAR(20) DEFAULT 'analyst',
  fails INTEGER DEFAULT 0,
  locked BOOLEAN DEFAULT 0,
  created_at DATETIME,
  last_login DATETIME
);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  severity VARCHAR(10) NOT NULL,
  cvss FLOAT DEFAULT 0.0,
  name VARCHAR(160) NOT NULL,
  src_ip VARCHAR(45) NOT NULL,
  target VARCHAR(80),
  vector VARCHAR(40),
  city VARCHAR(60),
  lat FLOAT,
  lon FLOAT,
  status VARCHAR(40) DEFAULT 'Open',
  created DATETIME,
  resolved_at DATETIME,
  assignee VARCHAR(60),
  done BOOLEAN DEFAULT 0,
  event_count INTEGER DEFAULT 1,
  description TEXT,
  rule_name VARCHAR(80),
  username VARCHAR(80),
  risk FLOAT DEFAULT 0.0,
  risk_label VARCHAR(20) DEFAULT 'Low',
  risk_why TEXT,
  dread_json TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS ix_alerts_src_ip ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS ix_alerts_created ON alerts(created);
CREATE INDEX IF NOT EXISTS ix_alerts_username ON alerts(username);

CREATE TABLE IF NOT EXISTS security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts DATETIME,
  username VARCHAR(80) NOT NULL,
  ip_address VARCHAR(45) NOT NULL,
  event_type VARCHAR(60) NOT NULL,
  description TEXT,
  result VARCHAR(20) NOT NULL,
  severity VARCHAR(10) DEFAULT 'INFO',
  raw_data TEXT,
  proto_port VARCHAR(20),
  signature VARCHAR(120),
  origin VARCHAR(60),
  disposition VARCHAR(20)
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON security_events(ts);
CREATE INDEX IF NOT EXISTS ix_events_username ON security_events(username);
CREATE INDEX IF NOT EXISTS ix_events_ip ON security_events(ip_address);
CREATE INDEX IF NOT EXISTS ix_events_type ON security_events(event_type);

CREATE TABLE IF NOT EXISTS alert_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  event_id INTEGER NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
  created_at DATETIME
);
CREATE INDEX IF NOT EXISTS ix_ae_alert ON alert_events(alert_id);
CREATE INDEX IF NOT EXISTS ix_ae_event ON alert_events(event_id);

CREATE TABLE IF NOT EXISTS ip_blacklist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip VARCHAR(45) NOT NULL UNIQUE,
  "by" VARCHAR(60) DEFAULT 'CyberWatch System',
  ts DATETIME,
  reason TEXT
);
CREATE TABLE IF NOT EXISTS soar_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name VARCHAR(120) NOT NULL,
  action VARCHAR(200),
  enabled BOOLEAN DEFAULT 1
);
CREATE TABLE IF NOT EXISTS detection_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_name VARCHAR(80) NOT NULL UNIQUE,
  display_name VARCHAR(160) NOT NULL,
  description TEXT,
  event_type VARCHAR(60) NOT NULL,
  threshold INTEGER NOT NULL DEFAULT 5,
  time_window_minutes INTEGER NOT NULL DEFAULT 5,
  severity VARCHAR(10) NOT NULL DEFAULT 'MEDIUM',
  enabled BOOLEAN DEFAULT 1,
  created_at DATETIME
);
CREATE TABLE IF NOT EXISTS uploaded_files (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  filename VARCHAR(255) NOT NULL,
  original_filename VARCHAR(255) NOT NULL,
  file_path VARCHAR(512) NOT NULL,
  file_size INTEGER DEFAULT 0,
  uploaded_by VARCHAR(80),
  uploaded_at DATETIME
);
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username VARCHAR(80) NOT NULL,
  action VARCHAR(120) NOT NULL,
  details TEXT,
  ip_address VARCHAR(45),
  timestamp DATETIME
);
CREATE INDEX IF NOT EXISTS ix_audit_user ON audit_logs(username);
CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_logs(timestamp);
`);

// Backwards-compatible schema migrations for existing SQLite databases.
try { db.exec('ALTER TABLE users ADD COLUMN locked_until DATETIME'); } catch (e) { if (!/duplicate column/i.test(e.message)) throw e; }
try { db.exec('ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0'); } catch (e) { if (!/duplicate column/i.test(e.message)) throw e; }
db.exec("UPDATE users SET locked_until=datetime('now','+15 minutes') WHERE locked=1 AND locked_until IS NULL");

// ---------------------------------------------------------------------------
// Row -> API dict serialisers (same JSON shape as the Flask to_dict() methods)
// ---------------------------------------------------------------------------
const bool = (v) => Boolean(v);
const safeJson = (s) => { try { return s ? JSON.parse(s) : {}; } catch { return {}; } };

const ser = {
  user: (u) => ({
    id: u.id, username: u.username, email: u.email, full_name: u.full_name, role: u.role,
    fails: u.fails, locked: bool(u.locked), created_at: iso(u.created_at), last_login: iso(u.last_login),
  }),
  alert: (a) => ({
    id: a.id, severity: a.severity, cvss: a.cvss, name: a.name, src_ip: a.src_ip, target: a.target,
    vector: a.vector, city: a.city, lat: a.lat, lon: a.lon, status: a.status,
    created: iso(a.created), resolved_at: iso(a.resolved_at), assignee: a.assignee,
    done: bool(a.done), event_count: a.event_count, description: a.description,
    rule_name: a.rule_name, username: a.username,
    risk: a.risk, risk_label: a.risk_label, risk_why: a.risk_why, dread: safeJson(a.dread_json),
  }),
  event: (e) => ({
    id: e.id, ts: short(e.ts), username: e.username, src_ip: e.ip_address, ip_address: e.ip_address,
    origin: e.origin, proto_port: e.proto_port, signature: e.signature, disposition: e.disposition,
    event_type: e.event_type, description: e.description, result: e.result, severity: e.severity,

  }),
  block: (b) => ({ id: b.id, ip: b.ip, by: b.by, ts: iso(b.ts), reason: b.reason }),
  policy: (p) => ({ id: p.id, name: p.name, action: p.action, enabled: bool(p.enabled) }),
  rule: (r) => ({
    id: r.id, rule_name: r.rule_name, display_name: r.display_name, description: r.description,
    event_type: r.event_type, threshold: r.threshold, time_window_minutes: r.time_window_minutes,
    severity: r.severity, enabled: bool(r.enabled), created_at: iso(r.created_at),
  }),
  file: (f) => ({
    id: f.id, filename: f.filename, original_filename: f.original_filename,
    file_size: f.file_size, uploaded_by: f.uploaded_by, uploaded_at: iso(f.uploaded_at),
  }),
};

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------
const insAudit = db.prepare(
  'INSERT INTO audit_logs (username, action, details, ip_address, timestamp) VALUES (?,?,?,?,?)');
function logAudit(username, action, details = '', ip = '127.0.0.1') {
  try { insAudit.run(username || 'System', action, details, ip, now()); }
  catch (e) { console.error('[!] Audit log error:', e.message); }
}

module.exports = { db, now, minutesAgo, fmt, parseTs, iso, short, ser, logAudit };
