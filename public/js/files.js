// CyberWatch SOC — file manager (upload / list / download / delete)
async function loadFiles() {
  const d = await api('/api/files');
  const tb = $('#files-list');
  if (!tb) return;
  tb.innerHTML = d.map(f => `
    <div class="file-row">
      <div>
        <div class="mono">${esc(f.original_filename)}</div>
        <div class="file-size">${(f.file_size / 1024).toFixed(1)} KB &bull; ${esc(f.uploaded_by || 'system')} &bull; ${(f.uploaded_at || '').slice(0, 16)}</div>
      </div>
      <div class="file-actions">
        <a class="btn sm" href="/api/files/${f.id}/download">⇩</a>
        <button class="btn sm danger" onclick="delFile(${f.id})">🗑</button>
      </div>
    </div>
  `).join('') || '<div class="empty">No files uploaded yet.</div>';
}
async function upFile() {
  const inp = $('#fileInput');
  if (!inp || !inp.files.length) return alert('Choose a file first');
  const fd = new FormData();
  fd.append('file', inp.files[0]);
  const r = await fetch('/api/files/upload', {
    method: 'POST',
    headers: { 'X-CSRF-Token': CSRF },
    body: fd,
  });
  const j = await r.json();
  if (!r.ok) return alert(j.error || 'upload failed');
  inp.value = '';
  loadFiles();
}
async function delFile(id) {
  if (!confirm('Delete this file?')) return;
  await api(`/api/files/${id}/delete`, {});
  loadFiles();
}
document.addEventListener('DOMContentLoaded', () => {
  const btn = $('#upBtn');
  if (btn) btn.onclick = upFile;
  loadFiles();
});
