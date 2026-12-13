'use strict';
/** HTML page routes + auth (port of the page/auth section of app.py). */
const express = require('express');
const { db, now, short, ser, logAudit } = require('../db');
const { checkPasswordHash, generatePasswordHash, csrfToken, safeEqual } = require('../security');
const { ingestEvent } = require('../ingest');
const { runThreatDetection } = require('../detection');
const { clientIp, parseUserAgent } = require('../waf');
const { getReportStatistics } = require('../reports');
const { loginRequired } = require('../auth');
const config = require('../config');
const { loginRateLimit } = require('../rate-limit');

const router = express.Router();
const DUMMY_PASSWORD_HASH = generatePasswordHash('not-a-real-user-password');
const auth = loginRequired();
const adminOnly = loginRequired(true);
const csrfOk = (req) => safeEqual(req.body && req.body.csrf, req.session._csrf_token);
const safeNext = (n) => (typeof n === 'string' && n.startsWith('/') && !n.startsWith('//') && !n.includes('\\') ? n : null);

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------
router.get('/login', (req, res) => {
  if (req.user) return res.redirect('/dashboard');
  res.render('login.html', { error: null });
});

router.post('/login', loginRateLimit, (req, res) => {
  if (req.user) return res.redirect('/dashboard');
  let error = null;
  if (!csrfOk(req)) {
    error = 'Security validation failed (invalid CSRF token).';
    return res.render('login.html', { error });
  }
  const username = String(req.body.username || '').trim().slice(0, 60);
  const password = String(req.body.password || '');
  if (!/^[A-Za-z0-9_.-]{3,60}$/.test(username) || password.length > 256) {
    return res.render('login.html', { error: 'Invalid credentials or account locked.' });
  }
  const ip = clientIp(req);
  const ua = parseUserAgent(req.get('User-Agent'));
  const user = db.prepare('SELECT * FROM users WHERE username=?').get(username);

  if (user && user.locked && user.locked_until && new Date(user.locked_until + 'Z').getTime() <= Date.now()) {
    db.prepare('UPDATE users SET locked=0, fails=0, locked_until=NULL WHERE id=?').run(user.id);
    user.locked = 0;
  }
  if (user && user.locked) {
    error = 'Account temporarily locked. Try again later or contact an administrator.';
    ingestEvent({ username: username || 'unknown', ip_address: ip, event_type: 'Failed Login',
      description: `Locked account login attempt: ${username}`, result: 'Failure', severity: 'HIGH' });
  } else if (checkPasswordHash(user ? user.pw_hash : DUMMY_PASSWORD_HASH, password) && user) {
    db.prepare('UPDATE users SET fails=0, last_login=? WHERE id=?').run(now(), user.id);
    req.session = { user_id: user.id, username: user.username, role: user.role, session_version: user.session_version || 0 };   // fresh session (fixation-safe)
    ingestEvent({ username, ip_address: ip, event_type: 'Successful Login',
      description: `Successful login for ${username} from ${ip} via ${ua}`, result: 'Success', severity: 'INFO' });
    logAudit(username, 'USER_LOGIN_SUCCESS', `Administrator logged in from ${ip} via ${ua}`, ip);
    req.flash('success', 'Welcome back. Real-time threat detection active.');
    return res.redirect(safeNext(req.query.next) || '/dashboard');
  } else {
    if (user) {
      const fails = user.fails + 1;
      const locked = fails >= config.MAX_FAILED_LOGINS ? 1 : 0;
      const until = locked ? new Date(Date.now() + config.LOCKOUT_MINUTES * 60000).toISOString().replace('T', ' ').slice(0, 19) : null;
      db.prepare('UPDATE users SET fails=?, locked=?, locked_until=? WHERE id=?')
        .run(fails, locked, until, user.id);
    }
    error = 'Invalid credentials or account locked.';
    ingestEvent({ username: username || 'unknown', ip_address: ip, event_type: 'Failed Login',
      description: `Failed login attempt for ${username} from ${ip} via ${ua}`, result: 'Failure', severity: 'MEDIUM' });
    logAudit(username || 'unknown', 'USER_LOGIN_FAILED', `Failed login from ${ip} via ${ua}`, ip);
    runThreatDetection(username || 'unknown');
  }
  res.render('login.html', { error });
});

router.get('/logout', auth, (req, res) => res.status(405).send('Use the sign-out form.'));
router.post('/logout', auth, (req, res) => {
  const username = req.session.username || 'System';
  const ip = clientIp(req);
  req.session = null;
  logAudit(username, 'USER_LOGOUT', 'User signed out', ip);
  res.redirect('/login');
});

// ---------------------------------------------------------------------------
// Simple pages
// ---------------------------------------------------------------------------
router.get('/', (req, res) => res.redirect('/dashboard'));
for (const [route, admin] of [
  ['dashboard', false], ['events', false], ['alerts', false], ['analysis', false],
  ['admin', true], ['assign', false], ['manage', true], ['files', false],
]) {
  router.get('/' + route, admin ? adminOnly : auth, (req, res) => res.render(route + '.html', { page: route }));
}

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------
router.get('/profile', auth, (req, res) => res.render('profile.html', { user: req.user, page: 'profile' }));

router.post('/profile', auth, (req, res) => {
  const user = req.user;
  const action = req.body.action;
  if (action === 'update_profile') {
    const full_name = String(req.body.full_name || '').trim();
    const email = String(req.body.email || '').trim();
    if (!full_name || !email) req.flash('warning', 'Name and email cannot be empty.');
    else {
      try {
        db.prepare('UPDATE users SET full_name=?, email=? WHERE id=?').run(full_name, email, user.id);
        logAudit(user.username, 'PROFILE_UPDATED', 'Updated profile details');
        req.flash('success', 'Profile updated successfully.');
      } catch { req.flash('warning', 'That email address is already in use.'); }
    }
  } else if (action === 'change_password') {
    const { current_password: cur = '', new_password: nw = '', confirm_password: conf = '' } = req.body;
    if (!checkPasswordHash(user.pw_hash, cur)) req.flash('danger', 'Incorrect current password.');
    else if (nw.length < 12 || nw.length > 256) req.flash('warning', 'New password must be 12–256 characters.');
    else if (nw !== conf) req.flash('warning', 'Passwords do not match.');
    else {
      db.prepare('UPDATE users SET pw_hash=?, fails=0, locked=0, locked_until=NULL, session_version=session_version+1 WHERE id=?').run(generatePasswordHash(nw), user.id);
      req.session = { _flashes: [] }; // invalidate the old signed session and require sign-in again
      logAudit(user.username, 'PASSWORD_CHANGED', 'Password changed');
      req.flash('success', 'Password changed. Please sign in again.');
    }
  }
  res.redirect('/profile');
});

// ---------------------------------------------------------------------------
// Settings (admin)
// ---------------------------------------------------------------------------
const SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

router.get('/settings', adminOnly, (req, res) => {
  const rules = db.prepare('SELECT * FROM detection_rules ORDER BY id ASC').all();
  const audits = db.prepare('SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 20').all()
    .map((a) => ({ ...a, time: a.timestamp ? a.timestamp.slice(0, 16) : '—' }));
  res.render('settings.html', { rules, audits, page: 'settings' });
});

router.post('/settings', adminOnly, (req, res) => {
  const b = req.body;
  if (b.action === 'update_rules') {
    const ids = [].concat(b.rule_id || []);
    const upd = db.prepare('UPDATE detection_rules SET threshold=?, time_window_minutes=?, severity=?, enabled=? WHERE id=?');
    db.transaction(() => {
      for (const rid of ids) {
        const rule = db.prepare('SELECT * FROM detection_rules WHERE id=?').get(parseInt(rid, 10));
        if (!rule) continue;
        const th = parseInt(b[`threshold_${rule.id}`], 10);
        const win = parseInt(b[`window_${rule.id}`], 10);
        const sev = String(b[`severity_${rule.id}`] || rule.severity).toUpperCase();
        upd.run(th > 0 ? th : rule.threshold, win > 0 ? win : rule.time_window_minutes,
          SEVERITIES.includes(sev) ? sev : rule.severity, b[`enabled_${rule.id}`] === '1' ? 1 : 0, rule.id);
      }
    })();
    logAudit(req.user.username, 'SETTINGS_RULES_UPDATE', 'Detection rules updated');
    req.flash('success', 'Detection rules updated.');
  } else if (b.action === 'run_detection') {
    runThreatDetection(req.user.username);
    req.flash('success', 'Threat detection engine executed.');
  } else if (b.action === 'purge_logs') {
    db.transaction(() => {
      db.prepare('DELETE FROM alert_events').run();
      db.prepare('DELETE FROM security_events').run();
      db.prepare('DELETE FROM alerts').run();
    })();
    logAudit(req.user.username, 'PURGE_LOGS', 'Cleared event/alert tables');
    req.flash('info', 'Logs purged. Monitoring live traffic.');
  }
  res.redirect('/settings');
});

// ---------------------------------------------------------------------------
// Investigation
// ---------------------------------------------------------------------------
router.get('/investigation/:id(\\d+)', auth, (req, res) => {
  const alert = db.prepare('SELECT * FROM alerts WHERE id=?').get(+req.params.id);
  if (!alert) { req.flash('warning', `Alert #${req.params.id} not found.`); return res.redirect('/alerts'); }
  const history = db.prepare(
    `SELECT * FROM audit_logs WHERE action IN ('ALERT_NOTE','ALERT_STATUS_UPDATE')
     AND (details LIKE ? OR details LIKE ?) ORDER BY timestamp DESC`)
    .all(`Note on Alert #${alert.id}:%`, `Alert #${alert.id} ->%`)
    .map((h) => ({ ...h, time: short(h.timestamp) }));
  res.render('investigation.html', { alert: ser.alert(alert), history, page: 'investigation' });
});

router.post('/investigation/:id(\\d+)', auth, (req, res) => {
  const id = +req.params.id;
  const alert = db.prepare('SELECT * FROM alerts WHERE id=?').get(id);
  if (!alert) { req.flash('warning', `Alert #${id} not found.`); return res.redirect('/alerts'); }
  const STATUSES = ['Open', 'Investigating', 'Resolved', 'Firewall Blocked'];
  const type = req.body.action_type;
  const status = STATUSES.includes(req.body.status) ? req.body.status : 'Investigating';
  const setStatus = () => db.prepare('UPDATE alerts SET status=?, resolved_at=? WHERE id=?')
    .run(status, status === 'Resolved' ? now() : alert.resolved_at, id);

  if (type === 'add_note') {
    const note = String(req.body.notes || '').trim();
    if (note) {
      logAudit(req.user.username, 'ALERT_NOTE', `Note on Alert #${id}: ${note} (status ${status})`);
      setStatus();
      req.flash('success', 'Investigation note recorded.');
    }
  } else if (type === 'update_status') {
    setStatus();
    logAudit(req.user.username, 'ALERT_STATUS_UPDATE', `Alert #${id} -> ${status}`);
    req.flash('info', `Alert #${id} status set to ${status}.`);
  }
  res.redirect(`/investigation/${id}`);
});

// ---------------------------------------------------------------------------
// Reports / detection
// ---------------------------------------------------------------------------
router.get('/reports', auth, (req, res) => {
  const start_date = String(req.query.start_date || ''), end_date = String(req.query.end_date || '');
  const stats = getReportStatistics(start_date || null, end_date || null);
  res.render('reports.html', { page: 'reports', stats, filters: { start_date, end_date } });
});

router.get('/detection', auth, (req, res) => {
  const rules = db.prepare('SELECT * FROM detection_rules ORDER BY id ASC').all();
  res.render('detection.html', { rules, page: 'detection' });
});

module.exports = router;
