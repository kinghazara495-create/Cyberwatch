'use strict';
/**
 * CYBERWATCH SOC v3.0 - Express application factory.
 * Node.js port of the unified Flask app (app.py).
 */
const fs = require('fs');
const path = require('path');
const express = require('express');
const nunjucks = require('nunjucks');
const cookieSession = require('cookie-session');

const config = require('./config');
const { db, ser, logAudit } = require('./db');
const { csrfToken } = require('./security');
const { wantsJson } = require('./auth');
const { wafMiddleware } = require('./waf');
const { apiRateLimit } = require('./rate-limit');
const { bootstrap } = require('./seed');
const pages = require('./routes/pages');
const api = require('./routes/api');

const NAV = [
  ['dashboard', 'Dashboard'], ['events', 'Live Events'], ['analysis', 'Threat Analysis'],
  ['alerts', 'Real-Time Alerts'], ['assign', 'Assign Alerts'], ['files', 'File Manager'],
  ['admin', 'SOAR Policies'], ['manage', 'User Management'], ['profile', 'Profile'],
  ['settings', 'Settings'], ['reports', 'Reports'], ['detection', 'Detection Engine'],
];
const ADMIN_ONLY = new Set(['admin', 'manage', 'settings']);

function createApp() {
  fs.mkdirSync(config.UPLOAD_FOLDER, { recursive: true });
  fs.mkdirSync(config.INSTANCE_FOLDER, { recursive: true });
  bootstrap();

  const app = express();
  app.disable('x-powered-by');
  if (config.TRUST_PROXY) app.set('trust proxy', config.TRUST_PROXY);

  nunjucks.configure(path.join(config.BASE_DIR, 'views'), { autoescape: true, express: app, noCache: config.DEBUG });
  app.set('view engine', 'html');

  // ---- basic hardening headers ----
  app.use((req, res, next) => {
    res.set({
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'X-Permitted-Cross-Domain-Policies': 'none',
      'X-Download-Options': 'noopen',
      'Content-Security-Policy': "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data:; connect-src 'self'",
    });
    if (config.PRODUCTION) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    next();
  });

  app.use('/static', express.static(path.join(config.BASE_DIR, 'public')));
  app.use(express.urlencoded({ extended: false, limit: '256kb', parameterLimit: 100 }));
  app.use(express.json({ limit: '256kb' }));
  app.use(cookieSession({
    name: config.PRODUCTION ? '__Host-cw_session' : 'cw_session', keys: [config.SECRET_KEY],
    maxAge: config.SESSION_HOURS * 3600 * 1000,
    httpOnly: true, sameSite: 'lax', secure: config.SESSION_COOKIE_SECURE, path: '/',
  }));

  app.use((req, res, next) => {
    if (req.session && req.session.user_id) res.set('Cache-Control', 'no-store, private');
    next();
  });

  // ---- per-request helpers: current user, flash(), CSRF, template context ----
  app.use((req, res, next) => {
    req.user = req.session.user_id
      ? db.prepare('SELECT * FROM users WHERE id=?').get(req.session.user_id) || null : null;
    if (req.user && Number(req.session.session_version ?? -1) !== Number(req.user.session_version || 0)) {
      req.session = {};
      req.user = null;
    }
    req.flash = (category, message) => {
      req.session._flashes = [...(req.session._flashes || []), [category, message]];
    };
    res.locals.csrf_token = () => csrfToken(req.session);

    const render = res.render.bind(res);
    res.render = (view, opts = {}, cb) => {
      const role = req.user ? req.user.role : 'guest';
      const flashes = req.session._flashes || [];
      if (flashes.length) delete req.session._flashes;
      return render(view, {
        current_user: req.user ? ser.user(req.user) : null,
        nav_items: NAV.filter(([k]) => !ADMIN_ONLY.has(k) || role === 'admin'),
        app_name: config.APP_NAME, app_tagline: config.APP_TAGLINE,
        app_version: config.APP_VERSION, demo_mode: config.DEMO_MODE,
        flashes, ...opts,
      }, cb);
    };
    next();
  });

  // ---- real-time WAF (runs before every route, like Flask's before_request) ----
  app.use(wafMiddleware);

  app.use('/', pages);
  app.use('/api', apiRateLimit, api);

  // ---- error handlers ----
  app.use((req, res) => {
    if (wantsJson(req)) return res.status(404).json({ error: 'not found' });
    res.status(404).render('404.html', { error: '404 Not Found: The requested URL was not found on the server.' });
  });
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    console.error('[500]', err);
    if (wantsJson(req)) return res.status(500).json({ error: 'internal error' });
    res.status(500).render('500.html', { error: 'The server encountered an internal error.' });
  });

  return app;
}

module.exports = { createApp };
