// CyberWatch SOC — shared frontend helpers
const CSRF = document.body.dataset.csrf, $ = s => document.querySelector(s);
// HTML-escape untrusted values (event descriptions, IPs, usernames come from network input)
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const drawer = $('#drawer');

async function api(url, body) {
  const opts = body !== undefined
    ? { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF }, body: JSON.stringify(body) }
    : {};
  const r = await fetch(url, opts);
  if (r.status === 401) location = '/login';
  return r.json();
}

async function tickEps() {
  try {
    const d = await api('/api/eps');
    if ($('#eps')) $('#eps').textContent = d.eps.toLocaleString() + ' EPS';
  } catch (e) { /* ignore */ }
}
tickEps(); setInterval(tickEps, 2600);

function openCopilot(msg) {
  if (!drawer) return;
  drawer.classList.add('open');
  if (msg) { $('#cin').value = msg; ask(); }
}
async function ask() {
  const i = $('#cin'); if (!i) return;
  const t = i.value.trim(); if (!t) return;
  const c = $('#chat');
  c.insertAdjacentHTML('beforeend', `<p style="background:#12304a">${esc(t)}</p>`);
  i.value = '';
  const d = await api('/api/copilot', { message: t });
  c.insertAdjacentHTML('beforeend', `<p>${esc(d.reply)}</p>`);
  c.scrollTop = 1e9;
}

async function newScan() {
  const b = $('#scanbtn'); if (!b) return;
  b.disabled = true;
  try { await api('/api/scan', {}); } catch (e) {}
  for (let n = 0; n <= 315; n += 21) {
    b.textContent = `Scanning ${n}/315…`;
    await new Promise(r => setTimeout(r, 50));
  }
  const d = await api('/api/scan', {});
  b.textContent = `✔ ${d.online}/${d.total} online`;
  if (typeof load === 'function') load();
  setTimeout(() => { b.textContent = '⟳ New Scan'; b.disabled = false; }, 1500);
}

document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    const g = $('#gsearch'); if (g) g.focus();
  }
});
$('#gsearch').addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    const v = e.target.value.trim();
    if (v) location = '/events?q=' + encodeURIComponent(v);
  }
});

const rc = r => r >= 8.5 ? '#f43f5e' : r >= 6.5 ? '#f59e0b' : r >= 4 ? '#22d3ee' : '#10b981';
const riskCell = a => `<td class="riskCell" title="${esc(a.risk_why)}"><b class="mono" style="color:${rc(a.risk)}">${a.risk}</b><small class="sub">/10</small><span class="rbar"><i style="width:${a.risk * 10}%;background:${rc(a.risk)}"></i></span><br><small style="color:${rc(a.risk)}">${esc(a.risk_label || 'Low')}</small></td>`;

// Block IP (used by dashboard/alerts) + advance playbook
async function blockIp(ip) {
  await api('/api/block-ip', { ip });
  if (typeof load === 'function') load();
  if (typeof pollPb === 'function') pollPb();
}
// Mark alert done
async function markDone(id) {
  await api(`/api/alerts/${id}/done`, {});
  if (typeof load === 'function') load();
}
