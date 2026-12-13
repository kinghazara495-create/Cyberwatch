'use strict';
/** JSON API (port of the /api/* endpoints in app.py). */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const multer = require('multer');

const config = require('../config');
const { db, now, ser, logAudit } = require('../db');
const { generatePasswordHash, loadOrCreateKey, fernetEncrypt } = require('../security');
const { runThreatDetection, simulateAlert, geoFor, rnd, pick } = require('../detection');
const { alertsCsv } = require('../reports');
const { loginRequired } = require('../auth');

const router = express.Router();
const auth = loginRequired();
const adminOnly = loginRequired(true);
const rows = (sql, ...p) => db.prepare(sql).all(...p);
const row = (sql, ...p) => db.prepare(sql).get(...p);
const count = (sql, ...p) => db.prepare(sql).pluck().get(...p);
const range = (n, fn) => Array.from({ length: n }, fn);

// ---------------------------------------------------------------------------
// Mitigation playbook (in-memory demo state, same as the Flask build)
// ---------------------------------------------------------------------------
const PB_STAGES = ['Detection', 'Analysis', 'Host Isolation', 'Memory Dump', 'Remediation'];
const pb = { stage: 3, log: ['04:12:01 Host FIN-WS-04 isolated', '04:12:05 UFW rule blocked IP', '04:12:12 PCAP forensic dump saved'] };
const playbookState = () => ({
  name: 'Ransomware Containment Playbook #412', stage: Math.min(pb.stage, 5), stages: PB_STAGES, log: [...pb.log],
});
function advancePlaybook() {
  if (pb.stage >= 5) return;
  pb.stage += 1;
  const t = new Date().toTimeString().slice(0, 8);
  pb.log.push(`${t} ${pick(['Memory dump captured', 'Remediation applied, host restored', 'Stage complete'])}`);
}

// ---------------------------------------------------------------------------
// Dashboard / telemetry
// ---------------------------------------------------------------------------
router.get('/dashboard', auth, (req, res) => {
  const sev = {};
  for (const s of ['CRITICAL', 'HIGH', 'MEDIUM']) sev[s] = count('SELECT COUNT(*) FROM alerts WHERE severity=?', s);
  const blocked = rows('SELECT ip FROM ip_blacklist');
  res.json({
    score: 88,
    events24: count('SELECT COUNT(*) FROM security_events'),
    severities: sev,
    mitigated: 124 + blocked.length,
    endpoints: { online: 312, total: 315 },
    alerts: rows('SELECT * FROM alerts ORDER BY created DESC LIMIT 10').map(ser.alert),
    blocked: blocked.map((b) => b.ip),
    radar: Object.fromEntries(['Phishing', 'Exfiltration', 'Malware', 'Brute Force', 'Privilege Escalation'].map((k) => [k, rnd(20, 90)])),
    traffic: range(24, () => rnd(30, 90)),
    syn: range(24, () => rnd(100, 900)),
    drops: range(24, () => rnd(0, 120)),
    anomaly: range(24, () => rnd(5, 95)),
    playbook: playbookState(),
  });
});

router.get('/eps', auth, (req, res) => res.json({ eps: rnd(1380, 1520), breaches: 0 }));

router.get('/events', auth, (req, res) => {
  const q = String(req.query.q || '').toLowerCase();
  const out = rows('SELECT * FROM security_events ORDER BY ts DESC, id DESC LIMIT 200')
    .filter((e) => `${e.ip_address} ${e.event_type} ${e.description || ''}`.toLowerCase().includes(q))
    .map(ser.event);
  res.json(out);
});

router.get('/event/:id(\\d+)', auth, (req, res) => {
  const e = row('SELECT * FROM security_events WHERE id=?', +req.params.id);
  return e ? res.json(ser.event(e)) : res.status(404).json({ error: 'not found' });
});

router.get('/chart-data', auth, (req, res) => {
  const events = rows('SELECT ts, event_type FROM security_events ORDER BY ts ASC');
  const timeline = new Map(), types = new Map();
  for (const e of events) {
    const bucket = e.ts ? `${e.ts.slice(0, 13)}:00` : 'unknown';
    timeline.set(bucket, (timeline.get(bucket) || 0) + 1);
    types.set(e.event_type, (types.get(e.event_type) || 0) + 1);
  }
  const sev = { LOW: 0, MEDIUM: 0, HIGH: 0 };
  for (const a of rows('SELECT severity FROM alerts')) if (a.severity in sev) sev[a.severity]++;
  res.json({
    timeline: { labels: [...timeline.keys()], values: [...timeline.values()] },
    event_types: { labels: [...types.keys()], values: [...types.values()] },
    alert_severities: { labels: ['Low', 'Medium', 'High'], values: [sev.LOW, sev.MEDIUM, sev.HIGH] },
  });
});

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------
router.get('/alerts', auth, (req, res) => {
  const s = req.query.severity;
  const list = s
    ? rows('SELECT * FROM alerts WHERE severity=? ORDER BY created DESC', String(s).toUpperCase())
    : rows('SELECT * FROM alerts ORDER BY created DESC');
  res.json(list.map(ser.alert));
});

router.post('/alerts/:id(\\d+)/done', auth, (req, res) => {
  const a = row('SELECT * FROM alerts WHERE id=?', +req.params.id);
  if (!a) return res.status(404).json({ error: 'not found' });
  const done = a.done ? 0 : 1;
  db.prepare('UPDATE alerts SET done=? WHERE id=?').run(done, a.id);
  res.json({ done: !!done });
});

router.post('/alerts/:id(\\d+)/assign', auth, (req, res) => {
  const a = row('SELECT * FROM alerts WHERE id=?', +req.params.id);
  if (!a) return res.status(404).json({ error: 'not found' });
  const name = String((req.body || {}).user || '').trim();
  let assignee = null;
  if (name) {
    const u = row('SELECT username FROM users WHERE username=?', name);
    if (!u) return res.status(400).json({ error: 'user not found' });
    assignee = u.username;
  }
  db.prepare('UPDATE alerts SET assignee=? WHERE id=?').run(assignee, a.id);
  res.json({ assignee });
});

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

router.post('/block-ip', auth, (req, res) => {
  const ip = String((req.body || {}).ip || '').trim();
  if (!IPV4.test(ip) || ip.split('.').some((o) => +o > 255)) return res.status(400).json({ error: 'bad ip' });
  db.transaction(() => {
    if (!row('SELECT 1 FROM ip_blacklist WHERE ip=?', ip))
      db.prepare('INSERT INTO ip_blacklist (ip, "by", ts, reason) VALUES (?,?,?,?)')
        .run(ip, req.user.username, now(), 'Manual block via CyberWatch SOC');
    db.prepare("UPDATE alerts SET status='Firewall Blocked' WHERE src_ip=?").run(ip);
  })();
  logAudit(req.user.username, 'BLOCK_IP', `Blocked IP ${ip}`, ip);
  advancePlaybook();
  res.json({ ok: true, ip, mitigated: 124 + count('SELECT COUNT(*) FROM ip_blacklist') });
});

router.post('/simulate', auth, (req, res) => res.json({ alerts: [simulateAlert(req.user.username)] }));

router.post('/run-detection', auth, (req, res) => {
  const r = runThreatDetection(req.user.username);
  res.json({ success: true, message: `Scanned ${r.events_scanned} events, created ${r.alerts_created} alerts.`, data: r });
});

router.all('/scan', auth, (req, res) => res.json({ total: 315, online: rnd(280, 315) }));
router.get('/playbook', auth, (req, res) => res.json(playbookState()));

// ---------------------------------------------------------------------------
// IP forensics + Copilot
// ---------------------------------------------------------------------------
/** Small seeded PRNG so a given IP always yields the same "reputation" data. */
function seeded(str) {
  let a = crypto.createHash('md5').update(str).digest().readUInt32LE(0);
  return () => { a |= 0; a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

function lookup(req, res) {
  const ip = decodeURIComponent(req.params.ip || '').trim();
  if (!IPV4.test(ip)) return res.status(400).json({ error: 'invalid ip' });
  const r = seeded(ip);
  const ri = (a, b) => Math.floor(r() * (b - a + 1)) + a;
  const [city, lat, lon] = geoFor(ip);
  res.json({
    ip, city, lat, lon, abuse_score: ri(5, 100), asn: `AS${ri(1000, 65000)}`,
    mitre: ['T1110 Brute Force', 'T1059 Command Interpreter', 'T1041 Exfil Over C2', 'T1566 Phishing'][ri(0, 3)],
    blocked: !!row('SELECT 1 FROM ip_blacklist WHERE ip=?', ip),
    alerts: count('SELECT COUNT(*) FROM alerts WHERE src_ip=?', ip),
    events: count('SELECT COUNT(*) FROM security_events WHERE ip_address=?', ip),
  });
}
router.get('/lookup/:ip', auth, lookup);
router.get('/ip-lookup/:ip(*)', auth, lookup);

router.post('/copilot', auth, (req, res) => {
  const msg = String((req.body || {}).message || '').trim();
  const m = msg.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  if (m) {
    const ip = m[0];
    const n = count('SELECT COUNT(*) FROM alerts WHERE src_ip=?', ip);
    const b = !!row('SELECT 1 FROM ip_blacklist WHERE ip=?', ip);
    return res.json({ reply: `${ip}: ${n} alert(s) in DB, ${b ? 'already blocked' : 'NOT blocked'}. ` +
      (b ? 'No action needed.' : 'Recommend: block at perimeter and review PCAP.') });
  }
  res.json({ reply: `Open alerts: ${count("SELECT COUNT(*) FROM alerts WHERE status='Open'")}, ` +
    `blocked IPs: ${count('SELECT COUNT(*) FROM ip_blacklist')}. Paste an IPv4 address for a forensic summary.` });
});

// ---------------------------------------------------------------------------
// Exports (CSV + Fernet-encrypted)
// ---------------------------------------------------------------------------
router.get('/export', auth, (req, res) => {
  res.type('text/csv').set('Content-Disposition', 'attachment; filename="cyberwatch_soc_report.csv"').send(alertsCsv());
});

router.get('/export-encrypted', auth, (req, res) => {
  const key = loadOrCreateKey(config.SECRET_KEY_FILE);
  const token = fernetEncrypt(key, Buffer.from(alertsCsv(), 'utf8'));
  res.type('application/octet-stream').set('Content-Disposition', 'attachment; filename="cyberwatch_report.enc"').send(token);
});

// ---------------------------------------------------------------------------
// SOAR policies
// ---------------------------------------------------------------------------
router.get('/policies', auth, (req, res) => res.json(rows('SELECT * FROM soar_policies').map(ser.policy)));
router.post('/policies/:id(\\d+)/toggle', adminOnly, (req, res) => {
  const p = row('SELECT * FROM soar_policies WHERE id=?', +req.params.id);
  if (!p) return res.status(404).json({ error: 'not found' });
  const enabled = p.enabled ? 0 : 1;
  db.prepare('UPDATE soar_policies SET enabled=? WHERE id=?').run(enabled, p.id);
  logAudit(req.user.username, 'POLICY_TOGGLE', `${p.name} -> ${enabled ? 'ON' : 'OFF'}`);
  res.json({ enabled: !!enabled });
});

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------
router.get('/users', adminOnly, (req, res) => res.json(rows('SELECT * FROM users ORDER BY username ASC').map(ser.user)));
router.get('/analysts', auth, (req, res) => res.json(rows("SELECT username, role FROM users ORDER BY username ASC"))); 

router.post('/users', adminOnly, (req, res) => {
  const b = req.body || {};
  const username = String(b.username || '').trim();
  const password = String(b.password || '');
  const role = b.role === 'admin' ? 'admin' : 'analyst';
  if (!/^[A-Za-z0-9_.-]{3,60}$/.test(username) || password.length < 12 || password.length > 256) return res.status(400).json({ error: 'valid username and password (12–256 characters) required' });
  if (row('SELECT 1 FROM users WHERE username=?', username)) return res.status(400).json({ error: 'user exists' });
  const info = db.prepare(`INSERT INTO users (username, pw_hash, role, fails, locked, created_at) VALUES (?,?,?,0,0,?)`)
    .run(username, generatePasswordHash(password), role, now());
  logAudit(req.user.username, 'USER_CREATE', `Created user ${username} (${role})`);
  res.json({ ok: true, user: ser.user(row('SELECT * FROM users WHERE id=?', info.lastInsertRowid)) });
});

router.post('/users/:id(\\d+)/unlock', adminOnly, (req, res) => {
  const u = row('SELECT * FROM users WHERE id=?', +req.params.id);
  if (!u) return res.status(404).json({ error: 'not found' });
  db.prepare('UPDATE users SET locked=0, fails=0, locked_until=NULL, session_version=session_version+1 WHERE id=?').run(u.id);
  logAudit(req.user.username, 'USER_UNLOCK', `Unlocked user ${u.username}`);
  res.json({ ok: true });
});

router.post('/users/:id(\\d+)/delete', adminOnly, (req, res) => {
  const u = row('SELECT * FROM users WHERE id=?', +req.params.id);
  if (!u) return res.status(404).json({ error: 'not found' });
  if (u.username === 'admin') return res.status(400).json({ error: 'cannot delete admin' });
  if (u.id === req.user.id) return res.status(400).json({ error: 'cannot delete yourself' });
  db.prepare('DELETE FROM users WHERE id=?').run(u.id);
  logAudit(req.user.username, 'USER_DELETE', `Deleted user ${u.username}`);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// File manager
// ---------------------------------------------------------------------------
const extOf = (n) => (n.includes('.') ? n.split('.').pop().toLowerCase() : '');

/** Port of werkzeug.utils.secure_filename */
function secureFilename(name) {
  let s = String(name).normalize('NFKD').replace(/[^\x00-\x7F]/g, '');
  s = s.replace(/[\\/]/g, ' ').trim().split(/\s+/).join('_').replace(/[^A-Za-z0-9_.-]/g, '').replace(/^[._]+|[._]+$/g, '');
  return s || 'file';
}

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, config.UPLOAD_FOLDER),
    filename: (req, file, cb) => cb(null, `${crypto.randomUUID().replace(/-/g, '')}_${secureFilename(file.originalname)}`),
  }),
  limits: { fileSize: config.MAX_UPLOAD_MB * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => cb(config.ALLOWED_EXTENSIONS.has(extOf(file.originalname)) ? null : new Error('file type not allowed'), true),
});

router.get('/files', auth, (req, res) => res.json(rows('SELECT * FROM uploaded_files ORDER BY uploaded_at DESC').map(ser.file)));

router.post('/files/upload', auth, (req, res) => {
  upload.single('file')(req, res, (err) => {
    if (err) {
      const tooBig = err.code === 'LIMIT_FILE_SIZE';
      return res.status(tooBig ? 413 : 400).json({ error: tooBig ? `file too large (max ${config.MAX_UPLOAD_MB} MB)` : err.message });
    }
    if (!req.file) return res.status(400).json({ error: 'no file part' });
    const f = req.file;
    const original = path.basename(f.originalname);
    const info = db.prepare(`INSERT INTO uploaded_files (filename, original_filename, file_path, file_size, uploaded_by, uploaded_at)
                             VALUES (?,?,?,?,?,?)`).run(f.filename, original, f.path, f.size, req.user.username, now());
    logAudit(req.user.username, 'FILE_UPLOAD', `Uploaded ${original} (${f.size} bytes)`);
    res.json({ ok: true, file: ser.file(row('SELECT * FROM uploaded_files WHERE id=?', info.lastInsertRowid)) });
  });
});

// Always resolve inside UPLOAD_FOLDER from the stored filename (never trust a stored absolute path)
const storedPath = (f) => path.join(config.UPLOAD_FOLDER, path.basename(f.filename));

router.get('/files/:id(\\d+)/download', auth, (req, res) => {
  const f = row('SELECT * FROM uploaded_files WHERE id=?', +req.params.id);
  if (!f || !fs.existsSync(storedPath(f))) return res.status(404).json({ error: 'file not found' });
  res.download(storedPath(f), f.original_filename);
});

router.post('/files/:id(\\d+)/delete', auth, (req, res) => {
  const f = row('SELECT * FROM uploaded_files WHERE id=?', +req.params.id);
  if (!f) return res.status(404).json({ error: 'file not found' });
  try { fs.unlinkSync(storedPath(f)); } catch { /* already gone */ }
  db.prepare('DELETE FROM uploaded_files WHERE id=?').run(f.id);
  logAudit(req.user.username, 'FILE_DELETE', `Deleted ${f.original_filename}`);
  res.json({ ok: true });
});

module.exports = router;
