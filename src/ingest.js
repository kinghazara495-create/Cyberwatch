'use strict';
/** Event validation & ingestion (port of log_processor.py). */
const { db, now, fmt } = require('./db');

const VALID_EVENT_TYPES = [
  'Successful Login', 'Failed Login', 'Logout', 'Access Denied', 'Account Activity',
  'Suspicious Login Pattern', 'Privilege Escalation Attempt',
  'SQL Injection Attempt', 'Path Traversal Attempt', 'XSS Injection Attempt',
];
const VALID_RESULTS = ['Success', 'Failure', 'Denied', 'Warning'];
const VALID_SEVERITIES = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

function sanitize(val, max = 255) {
  if (!val) return '';
  return String(val).trim().replace(/<[^>]*>/g, '').slice(0, max);
}

function validateEvent(ev) {
  const errors = [];
  const username = sanitize(ev.username);
  if (!username) errors.push('Username is required');
  const ip = sanitize(ev.ip_address || '127.0.0.1');
  let type = sanitize(ev.event_type || 'Account Activity');
  if (!VALID_EVENT_TYPES.includes(type)) type = 'Account Activity';
  let description = sanitize(ev.description);
  if (!description) description = `Security event for ${username} (${type})`;
  let result = sanitize(ev.result || 'Success');
  if (!VALID_RESULTS.includes(result)) result = 'Success';
  let severity = String(ev.severity || 'INFO').toUpperCase();
  if (!VALID_SEVERITIES.includes(severity)) severity = 'INFO';
  let ts = now();
  if (ev.timestamp) {
    const d = new Date(String(ev.timestamp).replace(' ', 'T'));
    if (!isNaN(d)) ts = fmt(d);
  }
  return {
    valid: errors.length === 0, errors,
    cleaned: { username, ip_address: ip, event_type: type, description, result, ts, severity, raw_data: JSON.stringify(ev) },
  };
}

const ins = db.prepare(`INSERT INTO security_events
  (username, ip_address, event_type, description, result, ts, severity, raw_data)
  VALUES (@username, @ip_address, @event_type, @description, @result, @ts, @severity, @raw_data)`);

/** @returns {[boolean, number|string[]]} */
function ingestEvent(ev) {
  const v = validateEvent(ev);
  if (!v.valid) return [false, v.errors];
  return [true, Number(ins.run(v.cleaned).lastInsertRowid)];
}

function ingestBatch(list) {
  let n = 0;
  db.transaction(() => {
    for (const item of list) {
      const v = validateEvent(item);
      if (v.valid) { ins.run(v.cleaned); n++; }
    }
  })();
  return n;
}

const recentEvents = (limit = 50) =>
  db.prepare('SELECT * FROM security_events ORDER BY ts DESC, id DESC LIMIT ?').all(limit);

module.exports = { ingestEvent, ingestBatch, recentEvents, validateEvent, VALID_EVENT_TYPES };
