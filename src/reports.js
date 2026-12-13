'use strict';
/** Report statistics + CSV helpers (port of reports.py / api_export). */
const { db, ser, iso } = require('./db');

const dayStart = (s) => `${s} 00:00:00`;
function dayAfter(s) {
  const d = new Date(`${s}T00:00:00Z`); d.setUTCDate(d.getUTCDate() + 1);
  return d.toISOString().slice(0, 10) + ' 00:00:00';
}
const validDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s || '') ? s : null;

function getReportStatistics(startDate, endDate) {
  startDate = validDate(startDate); endDate = validDate(endDate);
  const range = (col) => {
    const w = [], p = [];
    if (startDate) { w.push(`${col} >= ?`); p.push(dayStart(startDate)); }
    if (endDate) { w.push(`${col} < ?`); p.push(dayAfter(endDate)); }
    return [w.length ? 'WHERE ' + w.join(' AND ') : '', p];
  };
  const [ew, ep] = range('ts'), [aw, ap] = range('created');
  const events = db.prepare(`SELECT * FROM security_events ${ew} ORDER BY ts DESC`).all(...ep);
  const alerts = db.prepare(`SELECT * FROM alerts ${aw} ORDER BY created DESC`).all(...ap);
  const c = (arr, fn) => arr.filter(fn).length;
  return {
    total_events: events.length,
    successful_logins: c(events, (e) => e.event_type === 'Successful Login'),
    failed_logins: c(events, (e) => e.event_type === 'Failed Login'),
    access_denied: c(events, (e) => e.event_type === 'Access Denied'),
    suspicious_activities: c(events, (e) => ['HIGH', 'CRITICAL'].includes(e.severity)),
    total_alerts: alerts.length,
    high_severity_alerts: c(alerts, (a) => a.severity === 'HIGH'),
    medium_severity_alerts: c(alerts, (a) => a.severity === 'MEDIUM'),
    low_severity_alerts: c(alerts, (a) => a.severity === 'LOW'),
    open_alerts: c(alerts, (a) => a.status === 'Open'),
    investigating_alerts: c(alerts, (a) => a.status === 'Investigating'),
    resolved_alerts: c(alerts, (a) => a.status === 'Resolved'),
    alerts_list: alerts.slice(0, 50).map(ser.alert),
    events_sample: events.slice(0, 50).map(ser.event),
  };
}

function csvCell(v) {
  if (v === null || v === undefined) return '';
  let s = String(v);
  // Neutralise spreadsheet formula injection (=, +, -, @ at the start of a cell)
  if (/^[=+\-@]/.test(s) && !/^-?\d+(\.\d+)?$/.test(s)) s = "'" + s;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
const csvRow = (arr) => arr.map(csvCell).join(',');

/** Alert register CSV used by /api/export and /api/export-encrypted. */
function alertsCsv() {
  const rows = db.prepare('SELECT * FROM alerts ORDER BY created DESC').all();
  const lines = [csvRow(['id', 'severity', 'cvss', 'name', 'src_ip', 'target', 'vector', 'status', 'risk', 'created', 'assignee'])];
  for (const a of rows) {
    lines.push(csvRow([a.id, a.severity, a.cvss, a.name, a.src_ip, a.target, a.vector, a.status, a.risk, iso(a.created) || '', a.assignee || '']));
  }
  return lines.join('\r\n') + '\r\n';
}

module.exports = { getReportStatistics, alertsCsv, csvRow };
