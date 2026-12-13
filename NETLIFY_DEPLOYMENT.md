# Deploy Cyber Watch with a Netlify public URL

## Important architecture note

Cyber Watch is a server-rendered Node.js/Express application using `better-sqlite3`, local uploads, and session cookies. Netlify's static hosting and serverless function filesystem are not a persistent Node server or durable SQLite disk. This deployment therefore uses:

- **Netlify:** public website URL, HTTPS, and reverse proxy.
- **Render:** persistent Node.js/Express process and persistent disk for SQLite/uploads.

Visitors use only the Netlify URL. Netlify forwards page requests, `/api/*`, and `/static/*` to the backend. This keeps the existing Nunjucks pages and Express routes intact rather than converting the whole app into a different frontend.

## Step 1 — Put this project in GitHub

1. Extract the ZIP.
2. Create a private GitHub repository for the project.
3. Upload the contents of the `cyberwatch-node` folder to the repository root (so `package.json`, `server.js`, `src/`, `views/`, and `public/` are at the root).
4. Do not commit `.env`, database files containing real user data, session secrets, or uploaded evidence.

## Step 2 — Deploy the backend on Render

1. Sign in to Render and choose **New → Blueprint**.
2. Connect the GitHub repository containing `render.yaml`.
3. Render should detect `render.yaml` and create `cyberwatch-soc-api`.
4. Set `ADMIN_USERNAME` and `ADMIN_PASSWORD` when prompted. Use a unique password of at least 14 characters. Do not reuse the demo password.
5. Deploy and wait for the service to become healthy.
6. Open `https://cyberwatch-soc-api.onrender.com/login` (or the exact hostname Render assigns). Confirm the login page loads.

The blueprint provisions a persistent disk. The disk is important: without it, SQLite data and uploaded files can disappear when the service is replaced or restarted. The `starter` service plan is specified because persistent disks require a paid Render service plan; check current Render pricing before deployment.

## Step 3 — Point Netlify at the actual Render hostname

Open `netlify.toml` and find:

```toml
to = "https://cyberwatch-soc-api.onrender.com/:splat"
```

If Render assigned a different hostname, replace `cyberwatch-soc-api.onrender.com` with the exact hostname shown in the Render dashboard. Keep `/:splat` unchanged.

## Step 4 — Deploy the public site on Netlify

1. Sign in to Netlify and choose **Add new site → Import an existing project**.
2. Connect the same GitHub repository.
3. Set the base directory to the repository root (or the `cyberwatch-node` directory if you uploaded the parent folder).
4. Set the publish directory to `netlify-public`.
5. No build command is required.
6. Deploy the site.

Open the Netlify URL. The login page should be served by the Render app through Netlify's proxy. Use the Netlify URL for your project demonstration.

## Step 5 — Verify before sharing

- Open `/login` through the Netlify domain.
- Sign in with the administrator account you configured on Render.
- Confirm the dashboard loads and `/static/css/style.css` loads.
- Check that dashboard API requests under `/api/` work.
- Upload a harmless test file and verify it remains available after a backend restart.
- Confirm login cookies are marked Secure and HttpOnly in browser developer tools.
- Run `npm test` in the repository and review any failures.

## Security and limitations

- Never enable demo mode or seed demo data in production.
- Keep `SECRET_KEY` private. Render's blueprint generates one; do not expose it in GitHub.
- Keep `ADMIN_PASSWORD` private and unique.
- Do not store sensitive real-world evidence in this educational deployment without a proper security/privacy review and backup plan.
- The app's login/API rate-limit counters are in-memory. They reset on process restart and are not shared across multiple instances. Keep one backend instance for this prototype; use a shared Redis-compatible store before scaling.
- Netlify is the public domain/proxy, not the process host for Express. The backend process and persistent SQLite disk are on Render.
- This setup does not make the application attack-proof. Run the included tests and an independent security review before using real accounts or sensitive data.

## Troubleshooting

**Netlify shows a 404:** confirm `netlify.toml` is in the repository root and the site deployed the latest commit.

**Netlify shows a 502/503:** open the Render backend URL directly and check its deploy logs and health status.

**Netlify still displays the placeholder page:** the catch-all proxy redirect was not deployed; check the Netlify deploy log and `netlify.toml` location.

**Login redirects or cookies fail:** access the app through HTTPS on the Netlify domain, not the Render URL mixed with the Netlify URL. Clear old cookies and retry.

**Backend URL changed:** update the `to =` destination in `netlify.toml` and redeploy Netlify.
