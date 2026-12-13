'use strict';
/** First-run bootstrap: users, SOAR policies, detection rules, demo data. */
const { db, now, minutesAgo, logAudit } = require('./db');
const { generatePasswordHash, checkPasswordHash } = require('./security');
const { dreadScore, createAlert, GEO, SIGS, rnd, pick } = require('./detection');
const config = require('./config');

function seedUsers() {
  const has = db.prepare('SELECT 1 FROM users WHERE username=?');
  const ins = db.prepare(`INSERT INTO users (username, email, full_name, pw_hash, role, fails, locked, created_at)
                          VALUES (?,?,?,?,?,0,0,?)`);
  if (config.DEMO_MODE) {
    if (!has.get('admin')) ins.run('admin', 'admin@cyberwatch.local', 'SOC Security Lead', generatePasswordHash('Admin@123'), 'admin', now());
    if (!has.get('analyst')) ins.run('analyst', 'analyst@cyberwatch.local', 'SOC Analyst', generatePasswordHash('Analyst@123'), 'analyst', now());
    console.warn('[CYBERWATCH] DEMO_MODE is enabled. Demo credentials are active; do not expose this instance publicly.');
  } else {
    const username = String(process.env.ADMIN_USERNAME || 'admin').trim();
    const password = String(process.env.ADMIN_PASSWORD || '');
    if (!/^[A-Za-z0-9_.-]{3,60}$/.test(username)) throw new Error('ADMIN_USERNAME must be 3–60 safe characters.');
    if (password && (password.length < 14 || /replace|example|change-me/i.test(password))) {
      throw new Error('ADMIN_PASSWORD must be a unique password of at least 14 characters, not the .env.example placeholder.');
    }
    const existing = db.prepare('SELECT * FROM users WHERE username=?').get(username);
    if (!existing) {
      if (!password) throw new Error('Set ADMIN_PASSWORD (14+ characters) to create the first production administrator.');
      ins.run(username, `${username}@localhost`, 'SOC Administrator', generatePasswordHash(password), 'admin', now());
    } else if (password && (checkPasswordHash(existing.pw_hash, 'Admin@123') || checkPasswordHash(existing.pw_hash, 'Analyst@123'))) {
      db.prepare('UPDATE users SET pw_hash=?, fails=0, locked=0, locked_until=NULL WHERE id=?')
        .run(generatePasswordHash(password), existing.id);
    }
    const demoAccounts = db.prepare('SELECT * FROM users WHERE username IN (?,?)').all('admin', 'analyst');
    for (const account of demoAccounts) {
      const isDefault = checkPasswordHash(account.pw_hash, 'Admin@123') || checkPasswordHash(account.pw_hash, 'Analyst@123');
      if (isDefault && account.username !== username) {
        db.prepare('DELETE FROM users WHERE id=?').run(account.id); // remove untouched seeded demo-only account
      } else if (isDefault) {
        throw new Error(`Demo password still active for account '${account.username}'. Set ADMIN_PASSWORD before production startup.`);
      }
    }
  }
}

function seedPolicies() {
  const policies = [
    ['SSH brute-force auto-ban', 'UFW deny after 5 failed logins', 1],
    ['PowerShell C2 isolation', 'Move host to quarantine VLAN', 1],
    ['Tor exit-node blocklist', 'Drop all Tor exit IPs', 1],
    ['SQL injection auto-block', 'Block offending IP at perimeter', 1],
  ];
  const has = db.prepare('SELECT 1 FROM soar_policies WHERE name=?');
  const ins = db.prepare('INSERT INTO soar_policies (name, action, enabled) VALUES (?,?,?)');
  for (const p of policies) if (!has.get(p[0])) ins.run(...p);
}

function seedRules() {
  const rules = [
    ['MULTIPLE_FAILED_LOGINS', 'High Frequency Failed Logins (Brute Force)', '5+ failed logins for same account within 5 min.', 'Failed Login', 5, 5, 'HIGH'],
    ['REPEATED_FAILED_LOGINS', 'Repeated Authentication Failures', '2+ failed logins for same account within 10 min.', 'Failed Login', 2, 10, 'HIGH'],
    ['SUSPICIOUS_IP_BURST', 'Suspicious Client IP Burst', '2+ failed logins from same IP within 5 min.', 'Failed Login', 2, 5, 'HIGH'],
    ['ACCESS_DENIED_BURST', 'Unauthorized Endpoint / Privilege Probe', '3+ access-denied events within 15 min.', 'Access Denied', 3, 15, 'MEDIUM'],
    ['UNUSUAL_IP_LOGIN', 'Unfamiliar Remote Source IP', 'Successful login from an IP not seen before for that user.', 'Successful Login', 1, 60, 'LOW'],
    ['SQL_INJECTION_PROBE', 'Real-Time SQL Injection Exploit Attempt', 'WAF intercepts UNION/OR 1=1/SLEEP payloads.', 'SQL Injection Attempt', 1, 60, 'HIGH'],
    ['PATH_TRAVERSAL_PROBE', 'Directory Traversal / Sensitive File Probe', 'WAF intercepts ../, /etc/passwd, .env probes.', 'Path Traversal Attempt', 1, 60, 'HIGH'],
    ['XSS_PAYLOAD_DETECTED', 'Cross-Site Scripting (XSS) Exploit Attempt', 'WAF intercepts <script>, javascript:, onload handlers.', 'XSS Injection Attempt', 1, 60, 'MEDIUM'],
  ];
  const has = db.prepare('SELECT 1 FROM detection_rules WHERE rule_name=?');
  const ins = db.prepare(`INSERT INTO detection_rules
    (rule_name, display_name, description, event_type, threshold, time_window_minutes, severity, enabled, created_at)
    VALUES (?,?,?,?,?,?,?,1,?)`);
  for (const r of rules) if (!has.get(r[0])) ins.run(...r, now());
}

function seedDemoEvents() {
  const users = ['admin', 'analyst', 'david.kumar', 'sarah.chen', 'mike.ross'];
  const ips = ['203.0.113.45', '198.51.100.24', '192.0.2.17', '10.0.0.5', '172.16.1.22'];
  const types = [
    ['Successful Login', 'Success', 'INFO'], ['Failed Login', 'Failure', 'MEDIUM'],
    ['Access Denied', 'Denied', 'MEDIUM'], ['Account Activity', 'Success', 'INFO'],
    ['SQL Injection Attempt', 'Denied', 'HIGH'], ['Path Traversal Attempt', 'Denied', 'HIGH'],
    ['XSS Injection Attempt', 'Denied', 'MEDIUM'],
  ];
  const ins = db.prepare(`INSERT INTO security_events
    (username, ip_address, event_type, description, result, ts, severity, raw_data) VALUES (?,?,?,?,?,?,?,'{}')`);
  db.transaction(() => {
    for (let i = 0; i < 120; i++) {
      const [etype, res, sev] = pick(types), u = pick(users), ip = pick(ips);
      ins.run(u, ip, etype, `Demo ${etype.toLowerCase()} event for ${u} from ${ip}`, res, minutesAgo(rnd(0, 720)), sev);
    }
  })();
  logAudit('System', 'SEED_DEMO_DATA', 'Seeded demonstration security events');
}

function seedDemoAlerts() {
  const targets = ['DB-CORE-02', 'S3-PROD-BUCKET-01', 'FIN-WS-04', 'WEB-FRONT-01'];
  db.transaction(() => {
    for (let i = 0; i < 8; i++) {
      const [name, severity, cvss, vector] = pick(SIGS);
      const [city, lat, lon] = pick(GEO);
      const src_ip = Array.from({ length: 4 }, () => rnd(11, 220)).join('.');
      const target = pick(targets);
      const [risk, risk_label, risk_why, dread] = dreadScore(vector, rnd(1, 4), target);
      createAlert({
        severity, cvss, name, src_ip, target, vector, city, lat, lon,
        status: pick(['Open', 'Investigating', 'Resolved']),
        description: `Demo ${vector.toLowerCase()} indicator from ${src_ip} targeting ${target}.`,
        event_count: 1, rule_name: 'DEMO_SEED', username: 'system', risk, risk_label, risk_why, dread,
      });
    }
  })();
  logAudit('System', 'SEED_DEMO_ALERTS', 'Seeded demonstration alerts');
}

function bootstrap() {
  seedUsers();
  seedPolicies();
  seedRules();
  if (config.SEED_DEMO_DATA) {
    if (db.prepare('SELECT COUNT(*) c FROM security_events').get().c === 0) seedDemoEvents();
    if (db.prepare('SELECT COUNT(*) c FROM alerts').get().c === 0) seedDemoAlerts();
  }
}

module.exports = { bootstrap };
