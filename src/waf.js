'use strict';
/** Real-time WAF: SQLi / path traversal / XSS inspection (port of before_request hook). */
const { ingestEvent } = require('./ingest');
const { runThreatDetection } = require('./detection');
const net = require('net');

const SQLI = /(\bUNION\b.+?\bSELECT\b|\bOR\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|--\s*$|\/\*.*?\*\/|;\s*DROP\b|;\s*DELETE\b|\bSLEEP\(\d+\))/i;
const TRAVERSAL = /(\.\.\/|\.\.\\|\/etc\/passwd|\/win\.ini|\/\.env|\/wp-config|\/wp-login)/;
const XSS = /(<script.*?>|javascript:|onload\s*=|onerror\s*=|alert\(|<iframe)/i;

const WAF_MAP = [
  ['sqli', SQLI, 'SQL Injection Attempt', 'SQL Injection Attempt', 'HIGH'],
  ['traversal', TRAVERSAL, 'Path Traversal Attempt', 'Directory Traversal / Sensitive File Access Attempt', 'HIGH'],
  ['xss', XSS, 'XSS Injection Attempt', 'Cross-Site Scripting (XSS) Exploit Attempt', 'MEDIUM'],
];

function clientIp(req) {
  // Express only honours forwarding headers when TRUST_PROXY is explicitly configured.
  let ip = String(req.ip || req.socket.remoteAddress || '127.0.0.1').replace(/^::ffff:/, '');
  if (net.isIP(ip) === 0) ip = String(req.socket.remoteAddress || '127.0.0.1').replace(/^::ffff:/, '');
  return ip.replace(/^::1$/, '127.0.0.1').slice(0, 45);
}

function collectBodyStrings(value, out = [], depth = 0) {
  if (depth > 5 || out.join('').length > 16000 || value == null) return out;
  if (typeof value === 'string') out.push(value.slice(0, 4000));
  else if (Array.isArray(value)) value.slice(0, 30).forEach(v => collectBodyStrings(v, out, depth + 1));
  else if (typeof value === 'object') Object.entries(value).slice(0, 50).forEach(([k, v]) => { out.push(k); collectBodyStrings(v, out, depth + 1); });
  return out;
}

function parseUserAgent(ua) {
  if (!ua) return 'Unknown Client';
  let os = 'Unknown OS';
  if (ua.includes('Windows')) os = 'Windows';
  else if (ua.includes('Android')) os = 'Android';
  else if (ua.includes('iPhone') || ua.includes('iPad')) os = 'iOS';
  else if (ua.includes('Macintosh') || ua.includes('Mac OS')) os = 'macOS';
  else if (ua.includes('Linux')) os = 'Linux';
  let browser = 'Browser';
  if (ua.includes('Edg')) browser = 'Edge';
  else if (ua.includes('Chrome')) browser = 'Chrome';
  else if (ua.includes('Firefox')) browser = 'Firefox';
  else if (ua.includes('Safari')) browser = 'Safari';
  else if (/curl|python|node|wget/i.test(ua)) browser = 'Automated Script / CLI';
  return `${browser} on ${os}`;
}

const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

function wafMiddleware(req, res, next) {
  if (req.path.startsWith('/static') || req.path === '/favicon.ico') return next();
  const qs = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?') + 1) : '';
  const rawTarget = qs ? `${req.path}?${qs}` : req.path;
  // Inspect both the raw string and its URL-decoded form (catches %2e%2e%2f style evasion)
  const bodyText = collectBodyStrings(req.body).join('&');
  const candidates = [rawTarget, safeDecode(safeDecode(rawTarget)), bodyText, safeDecode(bodyText)];

  for (const [, regex, eventType, title, severity] of WAF_MAP) {
    let m = null;
    for (const c of candidates) { m = regex.exec(c); if (m) break; }
    if (!m) continue;
    const payload = m[0];
    const ip = clientIp(req);
    const ua = parseUserAgent(req.get('User-Agent'));
    const username = (req.session && req.session.username) || 'unauthenticated_client';
    try {
      ingestEvent({
        username, ip_address: ip, event_type: eventType,
        description: `Live WAF intercepted a ${eventType.toLowerCase()} pattern | Device: ${ua} | ${req.method} ${req.path}`,
        result: 'Denied', severity,
      });
      runThreatDetection(username);
    } catch (e) { console.error('[WAF]', e.message); }
    const reason = `CYBERWATCH WAF: ${title} blocked from IP ${ip} via ${ua}`;
    if (req.path.startsWith('/api')) return res.status(403).json({ error: 'waf_blocked', reason });
    return res.status(403).render('403.html', { reason, payload, ip });
  }
  return next();
}

module.exports = { wafMiddleware, clientIp, parseUserAgent, collectBodyStrings };
