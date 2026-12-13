'use strict';
/**
 * Sliding-window threat detection engine + DREAD risk scoring
 * (port of detection_engine.py).
 */
const crypto = require('crypto');
const { db, now, parseTs, ser, logAudit } = require('./db');

// Offline, deterministic geo enrichment
const GEO = [
  ['Lagos', 6.52, 3.38], ['Frankfurt', 50.11, 8.68], ['Moscow', 55.75, 37.62],
  ['Singapore', 1.35, 103.82], ['Sao Paulo', -23.55, -46.63],
  ['New York', 40.71, -74.01], ['London', 51.51, -0.13], ['Tokyo', 35.68, 139.69],
  ['Sydney', -33.87, 151.21], ['Dubai', 25.20, 55.27],
];
const SIGS = [
  ['Suspicious PowerShell Execution', 'CRITICAL', 9.4, 'Malware'],
  ['SSH Brute Force Attack', 'HIGH', 8.2, 'Brute Force'],
  ['Anomalous Data Exfiltration', 'MEDIUM', 6.1, 'Exfiltration'],
  ['Phishing Payload Delivery', 'HIGH', 7.8, 'Phishing'],
  ['Privilege Escalation Attempt', 'CRITICAL', 9.1, 'Privilege Escalation'],
  ['SQL Injection Attempt', 'HIGH', 7.5, 'Injection'],
  ['Path Traversal Attempt', 'HIGH', 7.2, 'Traversal'],
  ['XSS Injection Attempt', 'MEDIUM', 6.4, 'XSS'],
];
const ASSET = { 'DB-CORE-02': 10, 'S3-PROD-BUCKET-01': 9, 'FIN-WS-04': 7, 'WEB-FRONT-01': 6 };
const DREAD = {
  Malware: { D: 9, R: 6, E: 7, Dis: 6 }, 'Brute Force': { D: 6, R: 9, E: 8, Dis: 9 },
  Exfiltration: { D: 9, R: 5, E: 6, Dis: 4 }, Phishing: { D: 7, R: 8, E: 8, Dis: 8 },
  'Privilege Escalation': { D: 9, R: 5, E: 5, Dis: 4 }, Injection: { D: 8, R: 6, E: 7, Dis: 7 },
  Traversal: { D: 7, R: 5, E: 6, Dis: 5 }, XSS: { D: 5, R: 7, E: 6, Dis: 8 },
};

const rnd = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a;
const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];

/** Deterministic city for an IP: md5(ip) as big integer mod len(GEO) (same as the Python build). */
function geoFor(ip) {
  const h = BigInt('0x' + crypto.createHash('md5').update(String(ip)).digest('hex'));
  return GEO[Number(h % BigInt(GEO.length))];
}

/** DREAD risk /10 = (D + R + E + A + Dis) / 5 */
function dreadScore(vector, repeats, target, blocked = false) {
  const b = DREAD[vector] || { D: 5, R: 5, E: 5, Dis: 5 };
  const { D, E, Dis } = b;
  const R = Math.min(10, b.R + Math.max(0, repeats - 1));
  const A = ASSET[target] ?? 5;
  let r = (D + R + E + A + Dis) / 5;
  if (blocked) r *= 0.2;
  r = Math.round(Math.min(10, r) * 10) / 10;
  const label = r >= 8.5 ? 'Critical' : r >= 6.5 ? 'High' : r >= 4 ? 'Medium' : 'Low';
  const why = `DREAD ${r.toFixed(1)}/10 = (D${D} + R${R} + E${E} + A${A} + D${Dis}) / 5` + (blocked ? ' x0.2 (blocked)' : '');
  return [r, label, why, { Damage: D, Reproducibility: R, Exploitability: E, Affected: A, Discoverability: Dis }];
}

// ---------------------------------------------------------------------------
const insAlert = db.prepare(`INSERT INTO alerts
 (severity, cvss, name, src_ip, target, vector, city, lat, lon, status, created, description,
  event_count, rule_name, username, risk, risk_label, risk_why, dread_json, done)
 VALUES (@severity, @cvss, @name, @src_ip, @target, @vector, @city, @lat, @lon, @status, @created, @description,
  @event_count, @rule_name, @username, @risk, @risk_label, @risk_why, @dread_json, 0)`);
const insLink = db.prepare('INSERT INTO alert_events (alert_id, event_id, created_at) VALUES (?,?,?)');
const qExisting = db.prepare(
  "SELECT 1 FROM alerts WHERE rule_name=? AND username=? AND status IN ('Open','Investigating') LIMIT 1");

/** Insert an alert, filling geo/risk defaults. Returns the new alert id. */
function createAlert(a, eventIds = []) {
  const id = Number(insAlert.run({
    status: 'Open', created: now(), event_count: 1, ...a,
    dread_json: JSON.stringify(a.dread),
  }).lastInsertRowid);
  const t = now();
  for (const eid of eventIds) insLink.run(id, eid, t);
  return id;
}

function alreadyExists(ruleName, username, eventIds) {
  if (!eventIds.length) return false;
  return !!qExisting.get(ruleName, username);
}

/** Group events by key function. */
function groupBy(list, keyFn) {
  const m = new Map();
  for (const e of list) { const k = keyFn(e); if (!m.has(k)) m.set(k, []); m.get(k).push(e); }
  return m;
}

/** First window (anchored at each event) holding >= threshold events within `minutes`. */
function findWindow(evs, threshold, minutes) {
  for (let i = 0; i < evs.length; i++) {
    const start = parseTs(evs[i].ts).getTime();
    const window = [];
    for (let j = i; j < evs.length; j++) {
      const diff = (parseTs(evs[j].ts).getTime() - start) / 1000;
      if (diff >= 0 && diff <= minutes * 60) window.push(evs[j]);
    }
    if (window.length >= threshold) return window;
  }
  return null;
}

function runThreatDetection(adminUsername = 'System') {
  const rules = db.prepare('SELECT * FROM detection_rules WHERE enabled = 1').all();
  const events = db.prepare('SELECT * FROM security_events ORDER BY ts ASC, id ASC').all();
  const byName = (n) => rules.find((r) => r.rule_name === n);
  const failed = events.filter((e) => e.event_type === 'Failed Login' || e.result === 'Failure');
  const denied = events.filter((e) => e.event_type === 'Access Denied' || e.result === 'Denied');

  let created = 0;
  const detections = [];

  const record = (rule, key, count, windowLabel, alertId, description) => {
    created++;
    detections.push({
      rule_name: rule.display_name, rule_code: rule.rule_name, username: key, event_count: count,
      time_window: windowLabel, severity: rule.severity, explanation: description, alert_id: alertId,
    });
  };

  const tx = db.transaction(() => {
    // ---- Multiple Failed Logins (brute force, per account) ----
    let rule = byName('MULTIPLE_FAILED_LOGINS');
    if (rule) {
      for (const [user, evs] of groupBy(failed, (e) => e.username)) {
        if (evs.length < rule.threshold) continue;
        const win = findWindow(evs, rule.threshold, rule.time_window_minutes);
        if (!win || alreadyExists(rule.rule_name, user, win.map((e) => e.id))) continue;
        const srcs = [...new Set(win.map((e) => e.ip_address))].sort();
        const [city, lat, lon] = srcs.length ? geoFor(srcs[0]) : ['Unknown', null, null];
        const target = 'FIN-WS-04';
        const [risk, risk_label, risk_why, dread] = dreadScore('Brute Force', win.length, target);
        const description = `Observed ${win.length} failed login attempts for account '${user}' ` +
          `within a ${rule.time_window_minutes}-minute window. Source IP(s): ${srcs.join(', ')}.`;
        const id = createAlert({
          severity: rule.severity, cvss: 8.2, name: 'High Frequency Failed Logins Detected (Brute Force Indicator)',
          src_ip: srcs[0], target, vector: 'Brute Force', city, lat, lon, description,
          event_count: win.length, rule_name: rule.rule_name, username: user,
          risk, risk_label, risk_why, dread,
        }, win.map((e) => e.id));
        record(rule, user, win.length, `${rule.time_window_minutes} mins`, id, description);
      }
    }

    // ---- Suspicious IP Burst (per source IP) ----
    rule = byName('SUSPICIOUS_IP_BURST');
    if (rule) {
      for (const [ip, evs] of groupBy(failed, (e) => e.ip_address)) {
        if (evs.length < rule.threshold) continue;
        const win = findWindow(evs, rule.threshold, rule.time_window_minutes);
        if (!win || alreadyExists(rule.rule_name, ip, win.map((e) => e.id))) continue;
        const [city, lat, lon] = geoFor(ip);
        const target = 'WEB-FRONT-01';
        const [risk, risk_label, risk_why, dread] = dreadScore('Brute Force', win.length, target);
        const users = [...new Set(win.map((e) => e.username))].sort();
        const description = `Client IP '${ip}' encountered ${win.length} failed login attempts ` +
          `within ${rule.time_window_minutes} minutes. Target account(s): ${users.join(', ')}.`;
        const id = createAlert({
          severity: rule.severity, cvss: 7.8, name: `Suspicious Remote IP Activity (${ip})`,
          src_ip: ip, target, vector: 'Brute Force', city, lat, lon, description,
          event_count: win.length, rule_name: rule.rule_name, username: ip,
          risk, risk_label, risk_why, dread,
        }, win.map((e) => e.id));
        record(rule, ip, win.length, `${rule.time_window_minutes} mins`, id, description);
      }
    }

    // ---- Access Denied Burst (per account) ----
    rule = byName('ACCESS_DENIED_BURST');
    if (rule) {
      for (const [user, evs] of groupBy(denied, (e) => e.username)) {
        if (evs.length < rule.threshold) continue;
        const win = findWindow(evs, rule.threshold, rule.time_window_minutes);
        if (!win || alreadyExists(rule.rule_name, user, win.map((e) => e.id))) continue;
        const [city, lat, lon] = geoFor(evs[0].ip_address);
        const target = 'DB-CORE-02';
        const [risk, risk_label, risk_why, dread] = dreadScore('Privilege Escalation', win.length, target);
        const description = `Multiple access-denied occurrences (${win.length} events) for account '${user}' ` +
          `within ${rule.time_window_minutes} minutes.`;
        const id = createAlert({
          severity: rule.severity, cvss: 7.0, name: 'Access Denied Anomaly - Restricted Resource Probe',
          src_ip: evs[0].ip_address, target, vector: 'Privilege Escalation', city, lat, lon, description,
          event_count: win.length, rule_name: rule.rule_name, username: user,
          risk, risk_label, risk_why, dread,
        }, win.map((e) => e.id));
        record(rule, user, win.length, `${rule.time_window_minutes} mins`, id, description);
      }
    }

    // ---- Unusual IP Login ----
    rule = byName('UNUSUAL_IP_LOGIN');
    if (rule) {
      const seen = new Map();
      for (const ev of events) {
        if (!(['Successful Login', 'Account Activity'].includes(ev.event_type) && ev.result === 'Success')) continue;
        const u = ev.username, ip = ev.ip_address;
        if (seen.has(u) && !seen.get(u).has(ip)) {
          if (!alreadyExists(rule.rule_name, u, [ev.id])) {
            const [city, lat, lon] = geoFor(ip);
            const prior = [...seen.get(u)].sort().slice(0, 3);
            const target = 'WEB-FRONT-01';
            const [risk, risk_label, risk_why, dread] = dreadScore('Brute Force', 1, target);
            const description = `Successful authentication for user '${u}' from unfamiliar IP (${ip}). ` +
              `Prior known IP(s): ${prior.join(', ')}.`;
            const id = createAlert({
              severity: rule.severity, cvss: 4.5, name: 'Unusual Login Activity — Unfamiliar Source IP',
              src_ip: ip, target, vector: 'Brute Force', city, lat, lon, description,
              event_count: 1, rule_name: rule.rule_name, username: u, risk, risk_label, risk_why, dread,
            }, [ev.id]);
            record(rule, u, 1, 'N/A', id, description);
          }
        }
        if (!seen.has(u)) seen.set(u, new Set());
        seen.get(u).add(ip);
      }
    }

    // ---- Web exploit rules (SQLi / traversal / XSS) ----
    const webRules = [
      ['SQL_INJECTION_PROBE', 'SQL Injection Attempt', 'Real-Time SQL Injection Attack Detected', 'Injection', 'HIGH'],
      ['PATH_TRAVERSAL_PROBE', 'Path Traversal Attempt', 'Directory Traversal / Sensitive File Access Attempt', 'Traversal', 'HIGH'],
      ['XSS_PAYLOAD_DETECTED', 'XSS Injection Attempt', 'Cross-Site Scripting (XSS) Exploit Attempt', 'XSS', 'MEDIUM'],
    ];
    for (const [key, evType, title, vector, defSev] of webRules) {
      rule = byName(key);
      if (!rule) continue;
      for (const ev of events.filter((e) => e.event_type === evType)) {
        if (alreadyExists(key, ev.username, [ev.id])) continue;
        const [city, lat, lon] = geoFor(ev.ip_address);
        const target = 'WEB-FRONT-01';
        const [risk, risk_label, risk_why, dread] = dreadScore(vector, 1, target);
        const severity = rule.severity || defSev;
        const description = `Live web intrusion: ${ev.description}. Originating IP: ${ev.ip_address}.`;
        const id = createAlert({
          severity, cvss: 7.5, name: title, src_ip: ev.ip_address, target, vector, city, lat, lon,
          description, event_count: 1, rule_name: key, username: ev.username,
          risk, risk_label, risk_why, dread,
        }, [ev.id]);
        created++;
        detections.push({
          rule_name: rule.display_name, rule_code: key, username: ev.username, event_count: 1,
          time_window: 'Live', severity, explanation: description, alert_id: id,
        });
      }
    }
  });
  tx();

  logAudit(adminUsername, 'RUN_THREAT_DETECTION', `Scanned ${events.length} events. Created ${created} new alerts.`);
  return { events_scanned: events.length, rules_evaluated: rules.length, alerts_created: created, detections };
}

/** One realistic simulated alert (dashboard "+ Simulate Threat IP" button). */
function simulateAlert(adminUsername = 'System') {
  const [name, severity, cvss, vector] = pick(SIGS);
  const [city, lat, lon] = pick(GEO);
  const src_ip = Array.from({ length: 4 }, () => rnd(11, 220)).join('.');
  const target = pick(Object.keys(ASSET));
  const [risk, risk_label, risk_why, dread] = dreadScore(vector, rnd(1, 4), target);
  const id = createAlert({
    severity, cvss, name, src_ip, target, vector, city, lat, lon,
    description: `Simulated ${vector.toLowerCase()} indicator detected from ${src_ip} targeting ${target}.`,
    event_count: 1, rule_name: 'SIMULATED', username: adminUsername, risk, risk_label, risk_why, dread,
  });
  logAudit(adminUsername, 'SIMULATE_ALERT', `Created simulated alert: ${name} from ${src_ip}`);
  return ser.alert(db.prepare('SELECT * FROM alerts WHERE id=?').get(id));
}

module.exports = { runThreatDetection, simulateAlert, dreadScore, createAlert, geoFor, GEO, SIGS, ASSET, rnd, pick };
