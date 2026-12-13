'use strict';

/** Small single-process limiter. For multiple Node workers/instances, replace with a shared Redis store. */
function createRateLimiter({ windowMs, max, message = 'Too many requests. Try again later.', keyGenerator = (req) => req.ip || 'unknown' }) {
  const hits = new Map();
  let lastSweep = Date.now();

  return function rateLimit(req, res, next) {
    const now = Date.now();
    if (now - lastSweep > windowMs) {
      for (const [key, entry] of hits) if (entry.resetAt <= now) hits.delete(key);
      lastSweep = now;
    }
    const key = String(keyGenerator(req)).slice(0, 200);
    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      res.set('RateLimit-Limit', String(max));
      res.set('RateLimit-Remaining', String(Math.max(0, max - 1)));
      return next();
    }
    entry.count += 1;
    res.set('RateLimit-Limit', String(max));
    res.set('RateLimit-Remaining', String(Math.max(0, max - entry.count)));
    res.set('RateLimit-Reset', String(Math.ceil((entry.resetAt - now) / 1000)));
    if (entry.count > max) {
      res.set('Retry-After', String(Math.max(1, Math.ceil((entry.resetAt - now) / 1000))));
      return res.status(429).json({ error: 'rate_limited', message });
    }
    next();
  };
}

const loginRateLimit = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: 'Too many sign-in attempts from this network. Wait 15 minutes and try again.',
});
const apiRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  max: 240,
  message: 'API request limit reached. Please slow down.',
});

module.exports = { createRateLimiter, loginRateLimit, apiRateLimit };
