'use strict';
const config = require('./src/config');
const { createApp } = require('./src/app');

const app = createApp();
app.listen(config.PORT, config.HOST, () => {
  console.log('='.repeat(65));
  console.log(' CYBERWATCH SOC v3.0 — Security Operations Center (Node.js)');
  console.log(` Localhost:  http://127.0.0.1:${config.PORT}`);
  console.log(` Bind address: ${config.HOST}:${config.PORT}`);
  console.log(` Environment: ${config.PRODUCTION ? 'production' : 'development'} | Demo mode: ${config.DEMO_MODE}`);
  if (config.DEMO_MODE) console.warn(' WARNING: Demo credentials are enabled. Do not expose this server to untrusted networks.');
  console.log('='.repeat(65));
});
