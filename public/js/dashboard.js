// CyberWatch SOC — dashboard: Leaflet map + ApexCharts + playbook + alert stream
const SOC = [40.7, -74];
const col = { CRITICAL: '#f43f5e', HIGH: '#f59e0b', MEDIUM: '#f59e0b', LOW: '#22d3ee' };
let map, layer, charts = {};

function ring(el, val, c, fmt) {
  const ch = new ApexCharts($(el), {
    chart: { type: 'radialBar', height: 120, sparkline: { enabled: true } },
    series: [val], colors: [c],
    plotOptions: { radialBar: { hollow: { size: '60%' }, track: { background: '#16233f' }, dataLabels: { name: { show: false }, value: { fontSize: '18px', color: '#e2e8f0', formatter: fmt } } } }
  });
  ch.render(); return ch;
}
function spark(el, data) {
  return new ApexCharts($(el), {
    chart: { type: 'area', height: 50, sparkline: { enabled: true } },
    series: [{ data }], colors: ['#22d3ee'],
    stroke: { width: 2, curve: 'smooth' },
    fill: { type: 'gradient', gradient: { opacityFrom: 0.5, opacityTo: 0 } }
  });
}
function row(a) {
  const b = a.status === 'Firewall Blocked';
  return `<tr>
    <td><span class="pill ${esc(a.severity)}">${esc(a.severity)}</span><br><span class="mono">${a.cvss}</span></td>
    <td>${esc(a.name)}</td>
    <td class="mono">${esc(a.src_ip)} → ${esc(a.target)}</td>${riskCell(a)}
    <td class="${b ? 'ok' : ''}">${a.assignee ? '👤 ' + esc(a.assignee) + ' · ' : ''}${b ? 'Firewall Blocked' : esc(a.status)}</td>
    <td>
      <button class="btn sm" onclick="openCopilot('${a.src_ip}')">Investigate</button>
      ${b ? '' : `<button class="btn sm" onclick="blockIp('${a.src_ip}')">Block IP</button>`}
      <button class="btn sm" onclick="markDone(${a.id})">✓ Done</button>
    </td>
  </tr>`;
}
function plot(alerts) {
  layer.clearLayers();
  L.circleMarker(SOC, { radius: 8, color: '#22d3ee', fillOpacity: 0.9 }).addTo(layer).bindPopup('SOC core');
  alerts.forEach(a => {
    const c = col[a.severity] || '#22d3ee';
    L.polyline([[a.lat, a.lon], SOC], { color: c, dashArray: '6 6', weight: 1.5 }).addTo(layer);
    L.circleMarker([a.lat, a.lon], { radius: 5, color: c }).addTo(layer)
      .bindPopup(`<b class="mono">${esc(a.src_ip)}</b><br>${esc(a.city)}<br>${esc(a.vector)}<br>${esc(a.status)}`);
  });
}
function extras(d) {
  const c = d.alerts.find(a => a.severity === 'CRITICAL') || d.alerts[0];
  const bf = d.alerts.find(a => a.vector === 'Brute Force');
  const ps = d.alerts.find(a => a.vector === 'Port Scan') || d.alerts[0];
  $('#ovg').textContent = bf ? `IP: ${bf.src_ip} · ${bf.target}` : 'No active brute force';
  $('#ovr').textContent = ps ? `${ps.src_ip} · ${ps.city}` : '';
  if (c) {
    $('#ins').innerHTML = `<b style="color:var(--cyan)">AI Insight:</b> ${esc(c.vector)} activity (${esc(c.name)}) from <span class="mono">${esc(c.src_ip)}</span> targeting <span class="mono">${esc(c.target)}</span>, DREAD ${c.risk}/10. ${c.status === 'Firewall Blocked' ? 'Source blocked at perimeter.' : 'Recommend blocking and reviewing PCAP.'}`;
  } else {
    $('#ins').textContent = 'No open threats.';
  }
}
function tab(m) {
  const d = charts.d;
  document.querySelectorAll('.tabs button').forEach(b => b.classList.toggle('on', b.dataset.m === m));
  charts.line.updateOptions({
    series: m === 'h'
      ? [{ name: 'Inbound Traffic', data: d.traffic }, { name: 'AI Anomaly Score', data: d.anomaly }]
      : [{ name: 'TCP packets', data: d.syn }, { name: 'Blocked / alerted', data: d.drops }]
  });
}
document.querySelectorAll('.tabs button').forEach(b => b.onclick = () => tab(b.dataset.m));
async function load() {
  const d = await api('/api/dashboard');
  charts.d = d;
  const e = d.endpoints || { online: 0, total: 315 };
  const pct = e.total ? 100 * e.online / e.total : 0;
  $('#k2').textContent = d.events24.toLocaleString();
  $('#k3').textContent = Object.values(d.severities).reduce((x, y) => x + y, 0);
  $('#k3p').innerHTML = `<span class="pill CRITICAL">${d.severities.CRITICAL} Critical</span><span class="pill HIGH">${d.severities.HIGH} High</span><span class="pill MEDIUM">${d.severities.MEDIUM} Med</span>`;
  $('#k4').textContent = d.mitigated;
  $('#tb').innerHTML = (d.alerts.map(row).join('') || '<tr><td colspan=6 class="sub">No open alerts 🎉</td></tr>');
  plot(d.alerts);
  extras(d);
  $('#risk').textContent = d.score >= 80 ? 'LOW RISK' : d.score >= 60 ? 'MODERATE RISK' : 'HIGH RISK';
  if ($('#ep')) $('#ep').textContent = `${e.online} / ${e.total} online`;
  $('#unread').textContent = d.alerts.length;
  if (!charts.init) {
    charts.init = 1;
    charts.k1 = ring('#k1', d.score, '#10b981', v => Math.round(v));
    charts.k5 = ring('#k5', pct, '#22d3ee', v => v.toFixed(1) + '%');
    charts.sp = spark('#k2c', d.traffic); charts.sp.render();
    charts.line = new ApexCharts($('#ch'), {
      chart: { type: 'area', height: 170, toolbar: { show: false }, background: 'transparent' },
      theme: { mode: 'dark' },
      series: [{ name: 'Inbound Traffic', data: d.traffic }, { name: 'AI Anomaly Score', data: d.anomaly }],
      colors: ['#22d3ee', '#a855f7'], stroke: { width: 2, curve: 'smooth' },
      dataLabels: { enabled: false },
      fill: { type: 'gradient', gradient: { opacityFrom: 0.35, opacityTo: 0 } }
    }); charts.line.render();
    charts.radar = new ApexCharts($('#radar'), {
      chart: { type: 'radar', height: 290, toolbar: { show: false }, background: 'transparent' },
      theme: { mode: 'dark' },
      series: [{ name: 'Threat', data: Object.values(d.radar) }],
      plotOptions: { radar: { size: 95, polygons: { strokeColors: '#1e3a5f', connectorColors: '#1e3a5f', fill: { colors: ['#0e1830', '#0b1426'] } } } },
      yaxis: { show: false, min: 0, max: 100 }, markers: { size: 3 },
      labels: Object.keys(d.radar), colors: ['#f43f5e']
    }); charts.radar.render();
  } else {
    charts.k1.updateSeries([d.score]);
    charts.k5.updateSeries([pct]);
    charts.radar.updateSeries([{ name: 'Threat', data: Object.values(d.radar) }]);
    charts.sp.updateSeries([{ data: d.traffic }]);
    tab(document.querySelector('.tabs .on')?.dataset.m || 'h');
  }
}
async function pollPb() {
  const p = await api('/api/playbook');
  const st = p.stage;
  $('#pbn').textContent = p.name;
  $('#pb').innerHTML = p.stages.map((s, i) => `<div class="step"><div class="node ${i < st ? 'done' : i === st ? 'act' : ''}">${i < st ? '✓' : i + 1}</div>${esc(s)}${i === st ? ' <small style="color:var(--cyan)">• Running</small>' : ''}</div>`).join('');
  $('#pbl').innerHTML = p.log.map(l => `<span>${esc(l)}</span>`).join('');
}
async function simulate() {
  await api('/api/simulate', {});
  load();
}
map = L.map('map', { worldCopyJump: true, minZoom: 1, attributionControl: false }).setView([20, 0], 2);
// Base tile layer (OpenStreetMap) — required or the map stays blank/gray
L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
  maxZoom: 6, minZoom: 1,
  attribution: '© OpenStreetMap'
}).addTo(map);
fetch('/static/vendor/world.json')
  .then(r => r.json())
  .then(g => L.geoJSON(g, {
    style: { color: '#1e3a5f', weight: 0.8, fillColor: '#13233f', fillOpacity: 1 }, interactive: false
  }).addTo(map).bringToBack())
  .catch(e => console.error('world map', e));
layer = L.layerGroup().addTo(map);
const fit = () => { map.invalidateSize(); map.fitBounds([[-58, -170], [80, 190]]); };
setTimeout(fit, 300);
window.addEventListener('resize', fit);
load(); pollPb();
setInterval(load, 15000);
setInterval(pollPb, 2000);
