'use strict';
const { safeEqual } = require('./security');

const wantsJson = (req) => req.originalUrl.startsWith('/api');

/** Route guard (port of @login_required / @login_required(admin=True)). Also enforces CSRF on POST. */
const loginRequired = (admin = false) => (req, res, next) => {
  if (!req.user) {
    if (req.session && req.session.user_id) req.session = null;      // account deleted while logged in
    return wantsJson(req)
      ? res.status(401).json({ error: 'auth' })
      : res.redirect('/login?next=' + encodeURIComponent(req.originalUrl.split('?')[0]));
  }
  if (admin && req.user.role !== 'admin') {
    return res.status(403).render('403.html', {
      error: "403 Forbidden: You don't have the permission to access the requested resource.",
    });
  }
  if (req.method === 'POST') {
    const tok = req.get('X-CSRF-Token') || (req.body && req.body.csrf) || '';
    if (!safeEqual(tok, req.session._csrf_token)) {
      return wantsJson(req)
        ? res.status(400).json({ error: 'csrf' })
        : res.status(400).send('400 Bad Request: CSRF validation failed.');
    }
  }
  next();
};

module.exports = { loginRequired, wantsJson };
