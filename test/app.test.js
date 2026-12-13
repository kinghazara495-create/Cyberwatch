'use strict';
const os = require('os');
const fs = require('fs');
const path = require('path');
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');

// isolated DB + no demo noise, set BEFORE the app modules load
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cw-'));
process.env.DATABASE_PATH = path.join(tmp, 'test.db');
process.env.SEED_DEMO_DATA = 'false';
process.env.SECRET_KEY = 'test-secret';
process.env.TRUST_PROXY = 'loopback';
process.env.DEMO_MODE = 'true';

const { createApp } = require('../src/app');
const { fernetDecrypt } = require('../src/security');
const config = require('../src/config');

let server, base;
before(async () => {
  server = createApp().listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); });

/** tiny cookie-aware client */
class Client {
  constructor(ip) { this.cookies = {}; this.ip = ip; }
  async req(method, url, { body, json, headers = {}, redirect = 'manual' } = {}) {
    const h = { ...headers };
    const ck = Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; ');
    if (ck) h.cookie = ck;
    if (this.ip) h['x-forwarded-for'] = this.ip;
    let payload = body;
    if (json !== undefined) { h['content-type'] = 'application/json'; payload = JSON.stringify(json); }
    else if (body && !(body instanceof FormData)) { h['content-type'] = 'application/x-www-form-urlencoded'; payload = new URLSearchParams(body).toString(); }
    if (this.csrf) h['x-csrf-token'] = this.csrf;
    const res = await fetch(base + url, { method, headers: h, body: payload, redirect });
    for (const sc of res.headers.getSetCookie()) {
      const [kv] = sc.split(';'); const i = kv.indexOf('=');
      this.cookies[kv.slice(0, i)] = kv.slice(i + 1);
    }
    return res;
  }
  get(u, o) { return this.req('GET', u, o); }
  post(u, o) { return this.req('POST', u, o); }
  async login(username, password) {
    const page = await (await this.get('/login')).text();
    const csrf = page.match(/name="csrf" value="([^"]+)"/)[1];
    const r = await this.post('/login', { body: { csrf, username, password } });
    if (r.status === 302) {
      const dash = await (await this.get('/dashboard')).text();
      this.firstDash = dash;
      this.csrf = dash.match(/data-csrf="([^"]+)"/)[1];
    }
    return r;
  }
}

test('login page renders and unauthenticated access is blocked', async () => {
  const c = new Client('10.1.1.1');
  const r = await c.get('/login');
  assert.equal(r.status, 200);
  assert.match(await r.text(), /Zero-trust analyst sign-in/);
  assert.equal((await c.get('/dashboard')).status, 302);
  assert.equal((await c.get('/api/alerts')).status, 401);
});

test('bad credentials rejected, valid admin login works', async () => {
  const c = new Client('10.1.1.2');
  const bad = await c.login('admin', 'wrong');
  assert.equal(bad.status, 200);
  assert.match(await bad.text(), /Invalid credentials/);
  const ok = await c.login('admin', 'Admin@123');
  assert.equal(ok.status, 302);
  assert.equal(ok.headers.get('location'), '/dashboard');
  const html = c.firstDash;                    // first page after login carries the one-time flash
  assert.match(html, /CYBERWATCH SOC/);
  assert.match(html, /SOAR Policies/);          // admin-only nav item
  assert.match(html, /Welcome back/);           // flash message
  assert.doesNotMatch(await (await c.get('/dashboard')).text(), /Welcome back/);   // flash is consumed once
});

test('CSRF is enforced on POST', async () => {
  const c = new Client('10.1.1.3'); await c.login('admin', 'Admin@123');
  const saved = c.csrf; c.csrf = 'nope';
  assert.equal((await c.post('/api/simulate', { json: {} })).status, 400);
  c.csrf = saved;
  assert.equal((await c.post('/api/simulate', { json: {} })).status, 200);
});

test('analyst cannot reach admin pages or admin APIs', async () => {
  const c = new Client('10.1.1.4'); await c.login('analyst', 'Analyst@123');
  assert.equal((await c.get('/admin')).status, 403);
  assert.equal((await c.get('/manage')).status, 403);
  assert.equal((await c.get('/settings')).status, 403);
  assert.equal((await c.post('/api/users', { json: { username: 'newuser', password: 'Password#12345' } })).status, 403);
  assert.equal((await c.get('/api/users')).status, 403);
  assert.equal((await c.get('/api/analysts')).status, 200);
  const nav = await (await c.get('/dashboard')).text();
  assert.doesNotMatch(nav, /SOAR Policies/);
});

test('account lockout after MAX_FAILED_LOGINS and admin unlock', async () => {
  const admin = new Client('10.1.1.5'); await admin.login('admin', 'Admin@123');
  const made = await (await admin.post('/api/users', { json: { username: 'victim', password: 'Victim#12345', role: 'analyst' } })).json();
  assert.equal(made.ok, true);
  const v = new Client('10.9.9.9');
  for (let i = 0; i < config.MAX_FAILED_LOGINS; i++) await v.login('victim', 'bad');
  const locked = await v.login('victim', 'Victim#12345');
  assert.match(await locked.text(), /locked/i);
  const users = await (await admin.get('/api/users')).json();
  const u = users.find((x) => x.username === 'victim');
  assert.equal(u.locked, true);
  await admin.post(`/api/users/${u.id}/unlock`, { json: {} });
  assert.equal((await v.login('victim', 'Victim#12345')).status, 302);
  assert.equal((await (await admin.post(`/api/users/${u.id}/delete`, { json: {} })).json()).ok, true);
});

test('failed logins trigger detection alerts (brute force + IP burst)', async () => {
  const atk = new Client('203.0.113.77');
  for (let i = 0; i < 6; i++) await atk.login('ghost', 'guess' + i);   // unknown account: must not lock real admin
  const admin = new Client('10.1.1.6'); await admin.login('admin', 'Admin@123');
  const alerts = await (await admin.get('/api/alerts')).json();
  assert.ok(alerts.some((a) => a.rule_name === 'SUSPICIOUS_IP_BURST' && a.src_ip === '203.0.113.77'), 'IP burst alert');
  const a = alerts.find((x) => x.rule_name === 'SUSPICIOUS_IP_BURST');
  assert.ok(a.risk > 0 && a.dread.Damage, 'DREAD attached');
  assert.equal(a.city !== null, true);
});

test('WAF blocks SQLi / traversal / XSS, logs event and raises alert', async () => {
  const c = new Client('198.51.100.50');
  const r1 = await c.get('/login?file=../etc/passwd');
  assert.equal(r1.status, 403);
  assert.match(await r1.text(), /Directory Traversal/);
  assert.equal((await c.get("/login?id=1' OR 1=1")).status, 403);
  assert.equal((await c.get('/login?q=<script>alert(1)</script>')).status, 403);
  assert.equal((await c.get('/login?f=%2e%2e%2fetc%2fpasswd')).status, 403);   // url-encoded evasion
  assert.equal((await c.get('/api/alerts?x=UNION%20SELECT%201')).status, 403);
  const admin = new Client('10.1.1.7'); await admin.login('admin', 'Admin@123');
  const ev = await (await admin.get('/api/events?q=198.51.100.50')).json();
  assert.ok(ev.length >= 4);
  assert.ok(ev.some((e) => e.event_type === 'Path Traversal Attempt'));
  const alerts = await (await admin.get('/api/alerts')).json();
  assert.ok(alerts.some((a) => a.rule_name === 'PATH_TRAVERSAL_PROBE'));
});

test('X-Forwarded-For injection is neutralised', async () => {
  const c = new Client("');alert(1);('");
  await c.get('/login?x=../etc/passwd');
  const admin = new Client('10.1.1.8'); await admin.login('admin', 'Admin@123');
  const ev = await (await admin.get('/api/events')).json();
  assert.ok(ev.every((e) => /^[0-9a-fA-F:.]+$/.test(e.ip_address)));
});

test('simulate alert, block IP, playbook advances, alerts marked blocked', async () => {
  const c = new Client('10.1.1.9'); await c.login('admin', 'Admin@123');
  const before = await (await c.get('/api/playbook')).json();
  const sim = await (await c.post('/api/simulate', { json: {} })).json();
  const ip = sim.alerts[0].src_ip;
  const blk = await (await c.post('/api/block-ip', { json: { ip } })).json();
  assert.equal(blk.ok, true);
  const after = await (await c.get('/api/playbook')).json();
  assert.equal(after.stage, Math.min(before.stage + 1, 5));
  const alerts = await (await c.get('/api/alerts')).json();
  assert.equal(alerts.find((a) => a.src_ip === ip).status, 'Firewall Blocked');
  assert.equal((await c.post('/api/block-ip', { json: { ip: 'not-an-ip' } })).status, 400);
  assert.equal((await c.post('/api/block-ip', { json: { ip: '999.1.1.1' } })).status, 400);
  const look = await (await c.get('/api/lookup/' + ip)).json();
  assert.equal(look.blocked, true);
  assert.match(look.asn, /^AS\d+$/);
  const cp = await (await c.post('/api/copilot', { json: { message: `check ${ip}` } })).json();
  assert.match(cp.reply, /already blocked/);
});

test('dashboard API shape', async () => {
  const c = new Client('10.1.1.10'); await c.login('admin', 'Admin@123');
  const d = await (await c.get('/api/dashboard')).json();
  for (const k of ['score', 'events24', 'severities', 'mitigated', 'endpoints', 'alerts', 'radar', 'traffic', 'syn', 'drops', 'anomaly', 'playbook'])
    assert.ok(k in d, k);
  assert.equal(d.traffic.length, 24);
  assert.equal(Object.keys(d.radar).length, 5);
  const eps = await (await c.get('/api/eps')).json();
  assert.ok(eps.eps >= 1380 && eps.eps <= 1520);
  const chart = await (await c.get('/api/chart-data')).json();
  assert.ok(chart.timeline.labels.length > 0);
});

test('assign, done toggle, investigation notes + history', async () => {
  const c = new Client('10.1.1.11'); await c.login('admin', 'Admin@123');
  const alerts = await (await c.get('/api/alerts')).json();
  const id = alerts[0].id;
  assert.equal((await (await c.post(`/api/alerts/${id}/assign`, { json: { user: 'analyst' } })).json()).assignee, 'analyst');
  assert.equal((await c.post(`/api/alerts/${id}/assign`, { json: { user: 'ghost' } })).status, 400);
  assert.equal((await (await c.post(`/api/alerts/${id}/assign`, { json: { user: '' } })).json()).assignee, null);
  assert.equal((await (await c.post(`/api/alerts/${id}/done`, { json: {} })).json()).done, true);
  const form = await (await c.get(`/investigation/${id}`)).text();
  const csrf = form.match(/name="csrf" value="([^"]+)"/)[1];
  const r = await c.post(`/investigation/${id}`, { body: { csrf, action_type: 'add_note', notes: 'Checked firewall logs', status: 'Resolved' } });
  assert.equal(r.status, 302);
  const after = await (await c.get(`/investigation/${id}`)).text();
  assert.match(after, /Checked firewall logs/);
  assert.match(after, /Investigation note recorded/);
  const again = (await (await c.get('/api/alerts')).json()).find((a) => a.id === id);
  assert.equal(again.status, 'Resolved');
  assert.ok(again.resolved_at);
  assert.match(await (await c.get('/investigation/99999', { redirect: 'manual' })).headers.get('location'), /alerts/);
});

test('SOAR policy toggle + settings rule update + purge', async () => {
  const c = new Client('10.1.1.12'); await c.login('admin', 'Admin@123');
  const pol = await (await c.get('/api/policies')).json();
  assert.equal(pol.length, 4);
  assert.equal((await (await c.post(`/api/policies/${pol[0].id}/toggle`, { json: {} })).json()).enabled, false);

  const page = await (await c.get('/settings')).text();
  const csrf = page.match(/name="csrf" value="([^"]+)"/)[1];
  const rules = (await (await c.get('/detection')).text()).match(/High Frequency/) ? true : false;
  assert.ok(rules);
  await c.post('/settings', { body: { csrf, action: 'update_rules', rule_id: ['1', '2'], threshold_1: '9', window_1: '7', severity_1: 'CRITICAL', enabled_1: '1', threshold_2: '3', window_2: '10', severity_2: 'LOW' } });
  const html = await (await c.get('/settings')).text();
  assert.match(html, /value="9"/);
  assert.match(html, /<option value="CRITICAL" selected>/);

  await c.post('/settings', { body: { csrf, action: 'purge_logs' } });
  assert.equal((await (await c.get('/api/alerts')).json()).length, 0);
});

test('file manager: upload, list, download, delete, reject bad type', async () => {
  const c = new Client('10.1.1.13'); await c.login('admin', 'Admin@123');
  const fd = new FormData();
  fd.append('file', new Blob(['hello pcap']), 'evidence capture.log');
  const up = await (await c.post('/api/files/upload', { body: fd })).json();
  assert.equal(up.ok, true);
  assert.equal(up.file.original_filename, 'evidence capture.log');
  const list = await (await c.get('/api/files')).json();
  assert.equal(list.length, 1);
  const dl = await c.get(`/api/files/${up.file.id}/download`);
  assert.equal(await dl.text(), 'hello pcap');
  assert.match(dl.headers.get('content-disposition'), /evidence capture\.log/);
  const bad = new FormData(); bad.append('file', new Blob(['x']), 'evil.exe');
  const br = await c.post('/api/files/upload', { body: bad });
  assert.equal(br.status, 400);
  assert.match((await br.json()).error, /not allowed/);
  assert.equal((await (await c.post(`/api/files/${up.file.id}/delete`, { json: {} })).json()).ok, true);
  assert.equal((await (await c.get('/api/files')).json()).length, 0);
});

test('CSV export + Fernet-encrypted export decrypts to the same CSV', async () => {
  const c = new Client('10.1.1.14'); await c.login('admin', 'Admin@123');
  await c.post('/api/simulate', { json: {} });
  const csv = await (await c.get('/api/export')).text();
  assert.match(csv, /^id,severity,cvss,name,src_ip/);
  assert.ok(csv.trim().split('\r\n').length >= 2);
  const enc = await (await c.get('/api/export-encrypted')).text();
  const key = fs.readFileSync(config.SECRET_KEY_FILE, 'utf8').trim();
  assert.equal(fernetDecrypt(key, enc).toString('utf8').split('\r\n')[0], csv.split('\r\n')[0]);
});

test('reports page + date filter, profile update + password change', async () => {
  const c = new Client('10.1.1.15'); await c.login('analyst', 'Analyst@123');
  assert.match(await (await c.get('/reports?start_date=2020-01-01&end_date=2099-01-01')).text(), /Executive Summary/);
  assert.match(await (await c.get('/reports?start_date=2000-01-01&end_date=2000-01-02')).text(), /Total Security Events<\/td><td class="mono">0</);
  const form = await (await c.get('/profile')).text();
  const csrf = form.match(/name="csrf" value="([^"]+)"/)[1];
  await c.post('/profile', { body: { csrf, action: 'update_profile', full_name: 'Alice Analyst', email: 'alice@cw.local' } });
  assert.match(await (await c.get('/profile')).text(), /Alice Analyst/);
  await c.post('/profile', { body: { csrf, action: 'change_password', current_password: 'Analyst@123', new_password: 'NewPass#2026', confirm_password: 'NewPass#2026' } });
  assert.equal((await c.get('/profile')).status, 302); // password change invalidates the old session
  const c2 = new Client('10.1.1.16');
  assert.equal((await c2.login('analyst', 'Analyst@123')).status, 200);
  assert.equal((await c2.login('analyst', 'NewPass#2026')).status, 302);
});

test('logout clears the session; 404 page renders', async () => {
  const c = new Client('10.1.1.17'); await c.login('admin', 'Admin@123');
  assert.equal((await c.get('/logout')).status, 405);
  const r = await c.post('/logout', { body: { csrf: c.csrf } });
  assert.equal(r.status, 302);
  assert.equal((await c.get('/dashboard')).status, 302);
  const nf = await c.get('/definitely-missing');
  assert.equal(nf.status, 404);
  assert.match(await nf.text(), /404 Not Found/);
});

test('WAF inspects POST body fields and rejects XSS before route handling', async () => {
  const c = new Client('198.51.100.81'); await c.login('admin', 'Admin@123');
  const r = await c.post('/api/copilot', { json: { message: '<script>alert(1)</script>' } });
  assert.equal(r.status, 403);
  assert.equal((await r.json()).error, 'waf_blocked');
});

test('login rate limit returns 429 after repeated attempts from one IP', async () => {
  const c = new Client('198.51.100.82');
  let last;
  for (let i = 0; i < 11; i++) last = await c.login('unknown-user', `wrong-${i}`);
  assert.equal(last.status, 429);
  assert.ok(last.headers.get('retry-after'));
});

test('security response headers are present', async () => {
  const c = new Client('10.1.1.19');
  const r = await c.get('/login');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.match(r.headers.get('content-security-policy') || '', /object-src 'none'/);
});

test('open-redirect guard on ?next=', async () => {
  const c = new Client('10.1.1.18');
  const page = await (await c.get('/login?next=//evil.com')).text();
  const csrf = page.match(/name="csrf" value="([^"]+)"/)[1];
  const r = await c.post('/login?next=//evil.com', { body: { csrf, username: 'admin', password: 'Admin@123' } });
  assert.equal(r.headers.get('location'), '/dashboard');
});
