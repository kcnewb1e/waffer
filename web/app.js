const state = {
  view: 'overview',
  granularity: 'day',
  agentFilter: '',
  agents: [],
  findings: [],
  selectedFindings: new Set(),
  unreadNotifs: 0,
  sse: null,
};

const $ = (id) => document.getElementById(id);

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  if (res.status === 401 && !url.includes('/auth/')) {
    showAuth(true, false);
    throw new Error('Unauthorized');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function esc(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '-';
  return d.toLocaleString('id-ID', { dateStyle: 'short', timeStyle: 'short' });
}

function toast(title, msg, severity = 'info') {
  const box = $('toast-box');
  const el = document.createElement('div');
  el.className = `toast ${severity}`;
  el.innerHTML = `<div style="font-weight:600;margin-bottom:2px">${esc(title)}</div><div class="small muted">${esc(msg)}</div>`;
  box.appendChild(el);
  setTimeout(() => el.remove(), 6000);
}

// Auth flow
async function checkAuth() {
  const st = await api('/api/auth/status');
  if (!st.initialized) {
    $('setup-puburl').value = window.location.origin;
    showAuth(false, false);
  } else if (!st.authenticated) {
    showAuth(true, false);
  } else {
    showAuth(true, true);
    bootApp();
  }
}

function showAuth(initialized, authed) {
  if (authed) {
    $('auth-screen').classList.add('hidden');
    $('app-shell').classList.remove('hidden');
    return;
  }
  $('app-shell').classList.add('hidden');
  $('auth-screen').classList.remove('hidden');
  $('setup-form').classList.toggle('hidden', initialized);
  $('login-form').classList.toggle('hidden', !initialized);
}

$('btn-setup').onclick = async () => {
  try {
    await api('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({
        password: $('setup-pass').value,
        public_url: $('setup-puburl').value,
      }),
    });
    showAuth(true, true);
    bootApp();
  } catch (e) {
    $('auth-error').textContent = e.message;
    $('auth-error').classList.remove('hidden');
  }
};

$('btn-login').onclick = async () => {
  try {
    await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ password: $('login-pass').value }),
    });
    showAuth(true, true);
    bootApp();
  } catch (e) {
    $('auth-error').textContent = e.message;
    $('auth-error').classList.remove('hidden');
  }
};

$('btn-logout').onclick = async () => {
  await api('/api/auth/logout', { method: 'POST' });
  if (state.sse) state.sse.close();
  showAuth(true, false);
};

// Navigation
document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.onclick = () => switchView(btn.dataset.view);
});

function switchView(view) {
  state.view = view;
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
  document.querySelectorAll('.view').forEach((v) => v.classList.add('hidden'));
  $(`view-${view}`).classList.remove('hidden');

  const titles = {
    overview: ['Overview', 'Ringkasan kesehatan agent, deteksi malware/judol, dan self-hardening real-time.'],
    agents: ['Agents & Installer', 'Kelola agent Linux/Windows beserta status enumerasi server & API.'],
    findings: ['Temuan Malware & Judi Online', 'Tinjau, pilih massal, cek AI, atau resolve file mencurigakan.'],
    traffic: ['Trafik Serangan WAF', 'Log percobaan serangan HTTP/API yang terdeteksi dan diblokir.'],
    hardening: ['Self-Hardening & Rules', 'Rule proteksi otomatis hasil pembelajaran AI saat ada serangan lolos.'],
    settings: ['Settings & AI Key', 'Konfigurasi Public URL Master dan API Key AI Eksternal.'],
  };
  $('page-title').textContent = titles[view][0];
  $('page-subtitle').textContent = titles[view][1];
  refreshCurrentView();
}

async function bootApp() {
  await loadAgentsDropdown();
  await refreshCurrentView();
  await loadNotifications();
  connectSSE();
  setInterval(() => {
    if (state.view === 'overview' || state.view === 'agents') {
      refreshCurrentView();
    }
  }, 10000);
}

async function refreshCurrentView() {
  if (state.view === 'overview') return loadOverview();
  if (state.view === 'agents') return loadAgentsView();
  if (state.view === 'findings') return loadFindings();
  if (state.view === 'traffic') return loadTraffic();
  if (state.view === 'hardening') return loadHardening();
  if (state.view === 'settings') return loadSettings();
}

async function loadAgentsDropdown() {
  const data = await api('/api/agents');
  state.agents = data.agents || [];
  const opts = '<option value="">Semua Agent</option>' + state.agents.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('');
  ['overview-agent-filter', 'findings-filter-agent', 'traffic-filter-agent'].forEach((id) => {
    const el = $(id);
    if (el) {
      const cur = el.value;
      el.innerHTML = opts;
      el.value = cur;
    }
  });
  const ruleAg = $('rule-agent');
  if (ruleAg) {
    ruleAg.innerHTML = '<option value="*">Semua Agent (*)</option>' + state.agents.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('');
  }
}

// Overview & Infographics
document.querySelectorAll('#granularity-tabs .seg-btn').forEach((b) => {
  b.onclick = () => {
    state.granularity = b.dataset.g;
    document.querySelectorAll('#granularity-tabs .seg-btn').forEach((x) => x.classList.toggle('active', x === b));
    loadOverview();
  };
});
$('overview-agent-filter').onchange = (e) => {
  state.agentFilter = e.target.value;
  loadOverview();
};

async function loadOverview() {
  const data = await api(`/api/analytics?granularity=${encodeURIComponent(state.granularity)}&agent_id=${encodeURIComponent(state.agentFilter)}`);
  const k = data.kpi;
  $('kpi-agents').textContent = k.total_agents;
  $('kpi-agents-sub').textContent = `${k.online_agents} online, ${k.offline_agents} offline`;
  $('kpi-findings').textContent = k.open_findings;
  $('kpi-blocked').textContent = k.total_blocked;
  $('kpi-hardened').textContent = k.hardening_rules;
  $('kpi-incidents-sub').textContent = `${k.total_incidents} insiden bypass dipelajari`;

  renderTimeSeriesChart(data.time_series || []);
  renderCategories(data.by_category || []);
  renderOverviewAgents(data.by_agent || []);
}

function renderTimeSeriesChart(series) {
  const box = $('chart-timeseries');
  if (!series.length) {
    box.innerHTML = '<div class="muted small">Belum ada data pada periode ini.</div>';
    return;
  }
  const w = 680, h = 210, padL = 34, padB = 28, padT = 12, padR = 10;
  const maxVal = Math.max(4, ...series.map((s) => Math.max(s.blocked, s.findings, s.hardened)));
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const step = plotW / series.length;
  const barW = Math.max(2, Math.min(12, step * 0.26));

  let bars = '';
  let labels = '';
  const labelEvery = series.length > 14 ? Math.ceil(series.length / 8) : 1;

  series.forEach((pt, idx) => {
    const cx = padL + idx * step + step / 2;
    const hB = (pt.blocked / maxVal) * plotH;
    const hF = (pt.findings / maxVal) * plotH;
    const hH = (pt.hardened / maxVal) * plotH;
    const title = `${pt.bucket}\nDiblokir: ${pt.blocked} | Temuan: ${pt.findings} | Hardened: ${pt.hardened}`;

    bars += `<g><title>${esc(title)}</title>`;
    bars += `<rect x="${cx - barW * 1.5}" y="${padT + plotH - hB}" width="${barW}" height="${hB}" rx="2" fill="#f59e0b" />`;
    bars += `<rect x="${cx - barW * 0.4}" y="${padT + plotH - hF}" width="${barW}" height="${hF}" rx="2" fill="#ef4444" />`;
    bars += `<rect x="${cx + barW * 0.7}" y="${padT + plotH - hH}" width="${barW}" height="${hH}" rx="2" fill="#10b981" />`;
    bars += `</g>`;

    if (idx % labelEvery === 0 || idx === series.length - 1) {
      const shortLbl = pt.bucket.length > 10 ? pt.bucket.slice(11) : pt.bucket.slice(5);
      labels += `<text x="${cx}" y="${h - 8}" text-anchor="middle" fill="#8b9bb4" font-size="10">${esc(shortLbl || pt.bucket)}</text>`;
    }
  });

  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH / 4) * i;
    const val = Math.round(maxVal * (1 - i / 4));
    grid += `<line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="rgba(148,163,184,0.14)" stroke-dasharray="3 3" />`;
    grid += `<text x="${padL - 6}" y="${y + 4}" text-anchor="end" fill="#8b9bb4" font-size="10">${val}</text>`;
  }

  box.innerHTML = `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto">${grid}${bars}${labels}</svg>`;
}

function renderCategories(cats) {
  const box = $('chart-categories');
  if (!cats.length) {
    box.innerHTML = '<div class="muted small">Belum ada temuan atau serangan tercatat.</div>';
    return;
  }
  const maxC = Math.max(1, ...cats.map((c) => c.count));
  const colors = {
    webshell: '#ef4444', judol: '#ec4899', malware: '#f97316', obfuscation: '#f59e0b',
    rce: '#ef4444', sqli: '#f59e0b', xss: '#eab308', lfi: '#8b5cf6', self_hardened: '#10b981',
  };
  box.innerHTML = cats.slice(0, 8).map((c) => {
    const pct = Math.max(4, Math.round((c.count / maxC) * 100));
    const col = colors[c.category] || '#3b82f6';
    return `<div class="cat-row">
      <div class="cat-top"><span><strong>${esc(c.category.toUpperCase())}</strong> <span class="muted">(${esc(c.source)})</span></span><span>${c.count}</span></div>
      <div class="cat-track"><div class="cat-fill" style="width:${pct}%;background:${col}"></div></div>
    </div>`;
  }).join('');
}

function renderOverviewAgents(list) {
  const tb = $('overview-agent-table');
  if (!list.length) {
    tb.innerHTML = '<tr><td colspan="7" class="muted">Belum ada agent terdaftar. Klik "+ Tambah Agent" untuk mulai.</td></tr>';
    return;
  }
  tb.innerHTML = list.map((a) => `
    <tr class="clickable" onclick="openAgentDetail('${esc(a.agent_id)}')">
      <td><strong>${esc(a.name)}</strong><div class="small muted">${esc(a.agent_id)}</div></td>
      <td>${esc(a.os || '-')}</td>
      <td><span class="pill pill-${esc(a.status)}">${esc(a.status)}</span></td>
      <td class="small muted">${a.cpu_percent ? a.cpu_percent.toFixed(1) + '% CPU' : '-'} / ${a.memory_mb ? a.memory_mb.toFixed(1) + ' MB' : '-'}</td>
      <td>${a.open_findings}</td>
      <td>${a.blocked_traffic}</td>
      <td>${a.hardened_rules}</td>
    </tr>
  `).join('');
}

// Agents View
async function loadAgentsView() {
  await loadAgentsDropdown();
  const grid = $('agents-grid');
  if (!state.agents.length) {
    grid.innerHTML = '<div class="card muted">Belum ada agent. Klik "+ Tambah Agent" di pojok kanan atas.</div>';
    return;
  }
  grid.innerHTML = state.agents.map((a) => `
    <div class="agent-card">
      <div class="agent-top">
        <div>
          <strong>${esc(a.name)}</strong>
          <div class="small muted">${esc(a.id)} &bull; ${esc(a.os || 'belum terhubung')} ${esc(a.arch || '')}</div>
        </div>
        <span class="pill pill-${esc(a.status)}">${esc(a.status)}</span>
      </div>
      <div class="small muted">Mode: <strong>${esc(a.mode)}</strong>${a.mode === 'proxy' && a.listen_addr ? ` (${esc(a.listen_addr)} -> ${esc(a.upstream_url)})` : ' (Zero-Config Auto)'}</div>
      <div class="small muted">Files: ${a.files_count} | API Endpoints: ${a.endpoints_count} | Last seen: ${fmtTime(a.last_seen)}</div>
      <div class="btn-row">
        <button class="btn btn-primary small" onclick="openAgentDetail('${esc(a.id)}')">Detail &amp; Installer</button>
        <button class="btn btn-ghost small" onclick="triggerScan('${esc(a.id)}')">Scan Sekarang</button>
        <button class="btn btn-danger small" onclick="deleteAgent('${esc(a.id)}')">Hapus</button>
      </div>
    </div>
  `).join('');
}

window.triggerScan = async (id) => {
  await api(`/api/agents/${id}/scan`, { method: 'POST' });
  toast('Scan Dijadwalkan', 'Agent akan segera melakukan full enumeration & scan.', 'info');
};

window.deleteAgent = async (id) => {
  if (!confirm('Hapus agent ini beserta seluruh data temuannya?')) return;
  await api(`/api/agents/${id}`, { method: 'DELETE' });
  toast('Agent Dihapus', id, 'info');
  refreshCurrentView();
};

window.openAgentDetail = async (id) => {
  const data = await api(`/api/agents/${id}`);
  const a = data.agent;
  const inst = data.installers;
  const en = data.enumeration;
  $('detail-title').textContent = `Agent: ${a.name} (${a.id})`;

  let enumHtml = '<div class="muted small">Belum ada data enumerasi dari agent.</div>';
  let covHtml = '<div class="muted small">Belum ada data coverage dari agent.</div>';
  if (en) {
    const eps = (en.api_endpoints || []).slice(0, 25).map((e) => `<li><code>${esc(e.method)} ${esc(e.path)}</code> <span class="muted">(${esc(e.source)})</span></li>`).join('');
    const ports = (en.open_ports || []).map((p) => `${p.port}/${p.protocol}`).join(', ');
    const cov = en.coverage || {};
    const badge = (on, extra = '') => on
      ? `<span class="pill pill-online">Aktif</span>${extra ? ' <span class="muted small">' + esc(extra) + '</span>' : ''}`
      : `<span class="pill pill-offline">Tidak Aktif</span>`;
    covHtml = `
      <table>
        <tbody>
          <tr><td>Log Watcher</td><td>${badge(cov.log_watcher, (cov.log_paths || []).join(', '))}</td></tr>
          <tr><td>PHP Runtime Sensor</td><td>${badge(cov.php_sensor, (cov.php_pools || []).join(', '))}</td></tr>
          <tr><td>File Scanner</td><td>${badge(cov.file_scanner, (en.webroots || []).join(', '))}</td></tr>
          <tr><td>Inline Proxy WAF</td><td>${badge(cov.inline_proxy)}</td></tr>
        </tbody>
      </table>
    `;
    enumHtml = `
      <div class="small"><strong>Webroots Terdeteksi:</strong> ${esc((en.webroots || []).join(', ') || '-')}</div>
      <div class="small"><strong>Tech Stack:</strong> ${esc((en.tech_stack || []).join(', ') || '-')}</div>
      <div class="small"><strong>Open Ports:</strong> ${esc(ports || '-')}</div>
      <div class="small"><strong>Total File Discovered:</strong> ${en.total_files}</div>
      <div class="small"><strong>API Endpoints (${(en.api_endpoints || []).length}):</strong></div>
      <ul class="small" style="margin:4px 0;padding-left:18px;max-height:140px;overflow:auto">${eps || '<li class="muted">Belum terdeteksi</li>'}</ul>
    `;
  }

  $('detail-body').innerHTML = `
    <div class="installer-box">
      <div class="installer-title">Coverage Proteksi Agent</div>
      ${covHtml}
    </div>
    <div class="installer-box">
      <div class="installer-title">Pengaturan Mode &amp; Path Agent</div>
      <div class="grid-2-tight">
        <div>
          <label class="small muted">Mode Proteksi</label>
          <select id="edit-ag-mode">
            <option value="auto" ${a.mode === 'auto' ? 'selected' : ''}>Zero-Config Comprehensive (PHP Sensor + Log + Scanner)</option>
            <option value="monitor" ${a.mode === 'monitor' ? 'selected' : ''}>Monitor Only (Deteksi Tanpa Blokir)</option>
            <option value="proxy" ${a.mode === 'proxy' ? 'selected' : ''}>Inline Reverse Proxy WAF (Port Redirect)</option>
          </select>
        </div>
        <div>
          <label class="small muted">Folder Webroot / API</label>
          <input id="edit-ag-paths" value="${esc((a.watch_paths || []).join(', '))}" />
        </div>
      </div>
      <div class="grid-2-tight">
        <div>
          <label class="small muted">Listen Port WAF (hanya mode proxy)</label>
          <input id="edit-ag-listen" value="${esc(a.listen_addr || ':8080')}" />
        </div>
        <div>
          <label class="small muted">Upstream Web Server (hanya mode proxy)</label>
          <input id="edit-ag-upstream" value="${esc(a.upstream_url || 'http://127.0.0.1:80')}" />
        </div>
      </div>
      <div class="btn-row">
        <button class="btn btn-primary small" onclick="saveAgentConfig('${esc(a.id)}')">Simpan Perubahan Mode</button>
      </div>
    </div>
    <div class="installer-box">
      <div class="installer-title">Linux 1-Command Installer</div>
      <code>${esc(inst.linux_cmd)}</code>
      <button class="btn btn-ghost small" onclick="copyText('${esc(inst.linux_cmd)}')">Salin Linux Command</button>
    </div>
    <div class="installer-box">
      <div class="installer-title">Windows PowerShell / 1-Click .bat</div>
      <code>${esc(inst.windows_cmd)}</code>
      <div class="btn-row">
        <button class="btn btn-ghost small" onclick="copyText('${esc(inst.windows_cmd)}')">Salin PowerShell</button>
        <a class="btn btn-primary small" href="${esc(inst.windows_bat_url)}" download>Download 1-Click (.bat)</a>
      </div>
    </div>
    <div class="installer-box">
      <div class="installer-title">Hasil Enumerasi Server &amp; API</div>
      ${enumHtml}
    </div>
  `;
  $('modal-detail').classList.remove('hidden');
};

window.saveAgentConfig = async (id) => {
  try {
    const paths = $('edit-ag-paths').value.split(',').map((s) => s.trim()).filter(Boolean);
    await api(`/api/agents/${id}`, {
      method: 'PUT',
      body: JSON.stringify({
        mode: $('edit-ag-mode').value,
        listen_addr: $('edit-ag-listen').value.trim(),
        upstream_url: $('edit-ag-upstream').value.trim(),
        watch_paths: paths,
      }),
    });
    toast('Konfigurasi Agent Disimpan', 'Mode proteksi dan watch path otomatis tersinkron ke agent dalam beberapa detik.', 'info');
    loadAgentsView();
  } catch (e) {
    toast('Gagal Simpan', e.message, 'high');
  }
};

$('btn-close-detail').onclick = () => $('modal-detail').classList.add('hidden');

// Add Agent Modal
$('ag-mode').onchange = () => {
  $('ag-proxy-fields').classList.toggle('hidden', $('ag-mode').value !== 'proxy');
};
$('btn-open-add-agent').onclick = () => {
  $('agent-create-form').classList.remove('hidden');
  $('agent-install-result').classList.add('hidden');
  $('ag-proxy-fields').classList.toggle('hidden', $('ag-mode').value !== 'proxy');
  $('modal-agent').classList.remove('hidden');
};
$('btn-close-agent-modal').onclick = () => $('modal-agent').classList.add('hidden');

$('btn-submit-agent').onclick = async () => {
  const mode = $('ag-mode').value;
  const paths = $('ag-paths').value.split(',').map((s) => s.trim()).filter(Boolean);
  const res = await api('/api/agents', {
    method: 'POST',
    body: JSON.stringify({
      name: $('ag-name').value.trim(),
      mode,
      listen_addr: mode === 'proxy' ? $('ag-listen').value.trim() : '',
      upstream_url: mode === 'proxy' ? $('ag-upstream').value.trim() : '',
      watch_paths: paths,
    }),
  });
  $('agent-create-form').classList.add('hidden');
  $('agent-install-result').classList.remove('hidden');
  $('inst-linux-cmd').textContent = res.installers.linux_cmd;
  $('inst-win-cmd').textContent = res.installers.windows_cmd;
  $('inst-win-bat').href = res.installers.windows_bat_url;
  loadAgentsDropdown();
  if (state.view === 'agents' || state.view === 'overview') refreshCurrentView();
};

document.querySelectorAll('.copy-btn').forEach((b) => {
  b.onclick = () => copyText($(b.dataset.copy).textContent);
});

window.copyText = async (txt) => {
  await navigator.clipboard.writeText(txt);
  toast('Tersalin', 'Teks disalin ke clipboard.', 'info');
};

// Findings + Bulk Selection
['findings-filter-agent', 'findings-filter-cat', 'findings-filter-status'].forEach((id) => {
  $(id).onchange = () => {
    state.selectedFindings.clear();
    loadFindings();
  };
});
$('findings-search').oninput = () => renderFindingsList();

async function loadFindings() {
  const q = new URLSearchParams({
    agent_id: $('findings-filter-agent').value,
    category: $('findings-filter-cat').value,
    status: $('findings-filter-status').value,
  });
  const data = await api('/api/findings?' + q.toString());
  state.findings = data.findings || [];
  // Prune selections no longer in loaded dataset
  const validIds = new Set(state.findings.map((f) => f.id));
  for (const id of Array.from(state.selectedFindings)) {
    if (!validIds.has(id)) state.selectedFindings.delete(id);
  }
  renderFindingsList();
}

function getFilteredFindings() {
  const term = ($('findings-search').value || '').trim().toLowerCase();
  if (!term) return state.findings;
  return state.findings.filter((f) =>
    (f.file_path || '').toLowerCase().includes(term) ||
    (f.rule_matched || '').toLowerCase().includes(term) ||
    (f.agent_name || '').toLowerCase().includes(term) ||
    (f.snippet || '').toLowerCase().includes(term)
  );
}

function renderFindingsList() {
  const rows = getFilteredFindings();
  const box = $('findings-list');
  $('findings-count-label').textContent = `(${rows.length} temuan)`;

  if (!rows.length) {
    box.innerHTML = '<div class="card muted">Tidak ada temuan sesuai filter.</div>';
    updateBulkUI(rows);
    return;
  }

  box.innerHTML = rows.map((f) => {
    const checked = state.selectedFindings.has(f.id);
    return `
      <div class="finding-item ${checked ? 'selected' : ''}" data-fid="${esc(f.id)}">
        <div class="finding-check">
          <input type="checkbox" ${checked ? 'checked' : ''} onchange="toggleFindingSelect('${esc(f.id)}', this.checked)" />
        </div>
        <div class="finding-main">
          <div class="finding-top">
            <div class="finding-title-group">
              <span class="pill pill-${esc(f.severity)}">${esc(f.category)}</span>
              <span class="finding-rule">${esc(f.rule_matched)}</span>
              <span class="pill pill-${esc(f.status)}">${esc(f.status)}</span>
            </div>
            <div class="finding-meta">
              <span>${esc(f.agent_name)}</span>
              <span>&bull;</span>
              <span>${fmtTime(f.detected_at)}</span>
            </div>
          </div>
          <div class="finding-path">${esc(f.file_path)}:${f.line_number}</div>
          <div class="finding-snippet" title="${esc(f.snippet)}">${esc(f.snippet)}</div>
          ${f.ai_analysis ? `<div class="finding-ai"><strong>AI:</strong> ${esc(f.ai_analysis)}</div>` : ''}
        </div>
        <div class="finding-actions">
          <button class="btn btn-ghost small" onclick="inspectFinding('${esc(f.id)}')">Inspect</button>
          <button class="btn btn-ghost small" onclick="analyzeFinding('${esc(f.id)}')">AI Cek</button>
          <button class="btn btn-primary small" onclick="setFindingStatus('${esc(f.id)}','resolved')">Resolve</button>
        </div>
      </div>
    `;
  }).join('');

  updateBulkUI(rows);
}

function updateBulkUI(visibleRows) {
  const count = state.selectedFindings.size;
  $('findings-selected-count').textContent = `${count} dipilih`;
  $('findings-bulk-actions').classList.toggle('hidden', count === 0);
  const allVisibleChecked = visibleRows.length > 0 && visibleRows.every((f) => state.selectedFindings.has(f.id));
  $('findings-select-all').checked = allVisibleChecked;
}

window.toggleFindingSelect = (id, isChecked) => {
  if (isChecked) state.selectedFindings.add(id);
  else state.selectedFindings.delete(id);
  const item = document.querySelector(`.finding-item[data-fid="${CSS.escape(id)}"]`);
  if (item) item.classList.toggle('selected', isChecked);
  updateBulkUI(getFilteredFindings());
};

$('findings-select-all').onchange = (e) => {
  const rows = getFilteredFindings();
  if (e.target.checked) rows.forEach((f) => state.selectedFindings.add(f.id));
  else rows.forEach((f) => state.selectedFindings.delete(f.id));
  renderFindingsList();
};

$('btn-bulk-clear').onclick = () => {
  state.selectedFindings.clear();
  renderFindingsList();
};

$('btn-bulk-resolve').onclick = () => runBulkStatus('resolved');
$('btn-bulk-fp').onclick = () => runBulkStatus('false_positive');

async function runBulkStatus(status) {
  const ids = Array.from(state.selectedFindings);
  if (!ids.length) return;
  await api('/api/findings/bulk-status', {
    method: 'POST',
    body: JSON.stringify({ ids, status }),
  });
  toast('Bulk Update Selesai', `${ids.length} temuan ditandai sebagai ${status}.`, 'info');
  state.selectedFindings.clear();
  loadFindings();
}

$('btn-bulk-ai').onclick = async () => {
  const ids = Array.from(state.selectedFindings);
  if (!ids.length) return;
  if (ids.length > 30) {
    toast('Maksimal 30 Temuan per Batch', 'Silakan pilih hingga 30 temuan sekali jalan agar cepat dan hemat kuota AI.', 'medium');
    return;
  }
  const btn = $('btn-bulk-ai');
  btn.disabled = true;
  btn.textContent = 'Menganalisis...';
  try {
    toast('Mass AI Cek Dimulai', `Menganalisis ${ids.length} temuan (pola sama otomatis dideduplikasi)...`, 'info');
    const res = await api('/api/findings/bulk-analyze', {
      method: 'POST',
      body: JSON.stringify({ ids }),
    });
    if (res.failed > 0 && res.last_error) {
      toast('Mass AI Cek Selesai Sebagian', `Berhasil: ${res.analyzed}, Gagal: ${res.failed} (${res.last_error})`, 'high');
    } else {
      toast('Mass AI Cek Selesai', `${res.analyzed} temuan berhasil dianalisis AI.`, 'info');
    }
    loadFindings();
  } catch (e) {
    toast('Gagal Mass AI Cek', e.message, 'high');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Mass AI Cek';
  }
};

window.inspectFinding = (id) => {
  const f = state.findings.find((x) => x.id === id);
  if (!f) return;
  $('fmodal-title').textContent = f.rule_matched;
  $('fmodal-body').innerHTML = `
    <div class="btn-row" style="align-items:center">
      <span class="pill pill-${esc(f.severity)}">${esc(f.category)}</span>
      <span class="pill pill-${esc(f.status)}">${esc(f.status)}</span>
      <span class="small muted">${esc(f.agent_name)} &bull; ${fmtTime(f.detected_at)}</span>
    </div>
    <div class="installer-box">
      <div class="installer-title">Lokasi File &amp; Hash</div>
      <code>${esc(f.file_path)}:${f.line_number} (sha256: ${esc(f.file_hash || '-')})</code>
    </div>
    <div class="installer-box">
      <div class="installer-title">Snippet Kode Terdeteksi</div>
      <pre style="max-height:240px;overflow:auto">${esc(f.snippet)}</pre>
    </div>
    ${f.ai_analysis ? `<div class="finding-ai"><strong>Hasil Analisis AI:</strong><br/>${esc(f.ai_analysis)}</div>` : ''}
    <div class="btn-row">
      <button class="btn btn-ghost small" onclick="analyzeFinding('${esc(f.id)}', true)">AI Cek</button>
      <button class="btn btn-primary small" onclick="setFindingStatus('${esc(f.id)}','resolved', true)">Resolve</button>
      <button class="btn btn-ghost small" onclick="setFindingStatus('${esc(f.id)}','false_positive', true)">False Positive</button>
    </div>
  `;
  $('modal-finding').classList.remove('hidden');
};

$('btn-close-finding').onclick = () => $('modal-finding').classList.add('hidden');

window.setFindingStatus = async (id, status, closeModal = false) => {
  await api(`/api/findings/${id}/status`, { method: 'POST', body: JSON.stringify({ status }) });
  if (closeModal) $('modal-finding').classList.add('hidden');
  loadFindings();
};

window.analyzeFinding = async (id, refreshModal = false) => {
  try {
    toast('Menganalisis...', 'Mengirim snippet ke AI Eksternal...', 'info');
    await api(`/api/findings/${id}/analyze`, { method: 'POST' });
    await loadFindings();
    if (refreshModal) inspectFinding(id);
  } catch (e) {
    toast('Gagal AI Analisis', e.message, 'high');
  }
};

// Traffic
['traffic-filter-agent', 'traffic-filter-action'].forEach((id) => {
  $(id).onchange = loadTraffic;
});

async function loadTraffic() {
  const q = new URLSearchParams({
    agent_id: $('traffic-filter-agent').value,
    action: $('traffic-filter-action').value,
  });
  const data = await api('/api/traffic?' + q.toString());
  const tb = $('traffic-table');
  const rows = data.events || [];
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="6" class="muted">Belum ada trafik mencurigakan.</td></tr>';
    return;
  }
  tb.innerHTML = rows.map((t) => `
    <tr>
      <td><strong>${esc(t.agent_name)}</strong><div class="small muted">${fmtTime(t.created_at)}</div></td>
      <td><code>${esc(t.source_ip)}</code></td>
      <td><code class="code-inline" title="${esc(t.method + ' ' + t.path + (t.query ? '?' + t.query : ''))}">${esc(t.method)} ${esc(t.path)}${t.query ? '?' + esc(t.query) : ''}</code></td>
      <td><span class="pill pill-${esc(t.severity)}">${esc(t.category)}</span><div class="small muted" style="margin-top:4px">${esc(t.rule_name)}</div></td>
      <td><span class="pill pill-${esc(t.action)}">${esc(t.action)}</span></td>
      <td><button class="btn btn-ghost small" onclick="hardenTraffic('${esc(t.id)}')">AI Harden</button></td>
    </tr>
  `).join('');
}

window.hardenTraffic = async (id) => {
  try {
    const res = await api(`/api/traffic/${id}/harden`, { method: 'POST' });
    toast('Self-Hardening Dibuat', res.summary || 'Rule blokir baru ditambahkan.', 'info');
  } catch (e) {
    toast('Error', e.message, 'high');
  }
};

// Self-Hardening & Rules
async function loadHardening() {
  const [incData, rulesData] = await Promise.all([api('/api/incidents'), api('/api/rules')]);
  const incBox = $('incidents-list');
  const incs = incData.incidents || [];
  incBox.innerHTML = incs.length ? incs.map((i) => `
    <div class="inc-card">
      <div style="display:flex;justify-content:space-between;gap:8px">
        <strong>${esc(i.agent_name)} &bull; ${esc(i.trigger_type)}</strong>
        <span class="small muted">${fmtTime(i.detected_at)}</span>
      </div>
      <div class="small" style="margin:6px 0"><code>${esc(i.method)} ${esc(i.path)}</code> (HTTP ${i.response_status})</div>
      <div class="small muted">${esc(i.ai_summary)}</div>
      <div class="small" style="color:#34d399;margin-top:6px">Engine: ${esc(i.engine_used)} | Rule: ${esc(i.generated_rule_id)}</div>
    </div>
  `).join('') : '<div class="muted small">Belum ada insiden bypass yang memicu self-hardening.</div>';

  const tb = $('rules-table');
  const rules = rulesData.rules || [];
  tb.innerHTML = rules.map((r) => `
    <tr>
      <td><strong>${esc(r.name)}</strong><div class="small muted">${esc(r.reason)}</div></td>
      <td class="small">${esc(r.agent_id)} ${r.path_prefix ? '(' + esc(r.path_prefix) + ')' : ''}</td>
      <td><span class="pill ${r.source === 'ai_self_hardening' ? 'pill-online' : 'pill-info'}">${esc(r.source)}</span></td>
      <td class="small"><code class="code-inline" title="${esc(r.pattern)}">${esc(r.target_field)}: ${esc(r.pattern)}</code></td>
      <td>${r.hit_count}</td>
      <td><button class="btn btn-ghost small" onclick="toggleRule('${esc(r.id)}', ${!r.enabled})">${r.enabled ? 'Aktif' : 'Nonaktif'}</button></td>
      <td>${r.source !== 'builtin' ? `<button class="btn btn-danger small" onclick="deleteRule('${esc(r.id)}')">Hapus</button>` : ''}</td>
    </tr>
  `).join('');
}

$('btn-add-rule').onclick = async () => {
  await api('/api/rules', {
    method: 'POST',
    body: JSON.stringify({
      name: $('rule-name').value.trim(),
      agent_id: $('rule-agent').value,
      target_field: $('rule-field').value,
      path_prefix: $('rule-prefix').value.trim(),
      pattern: $('rule-pattern').value.trim(),
      category: 'manual',
      severity: 'high',
      is_regex: true,
      action: 'block',
    }),
  });
  $('rule-name').value = '';
  $('rule-pattern').value = '';
  loadHardening();
};

window.toggleRule = async (id, enabled) => {
  await api(`/api/rules/${id}/toggle`, { method: 'POST', body: JSON.stringify({ enabled }) });
  loadHardening();
};

window.deleteRule = async (id) => {
  await api(`/api/rules/${id}`, { method: 'DELETE' });
  loadHardening();
};

// Settings
async function loadSettings() {
  const s = await api('/api/settings');
  $('set-puburl').value = s.public_url || '';
  $('set-provider').value = s.ai.provider || 'gemini';
  $('set-model').value = s.ai.model || '';
  $('set-baseurl').value = s.ai.base_url || '';
  $('set-apikey').value = '';
  $('set-autoharden').checked = !!s.ai.auto_harden;
  $('key-status').textContent = s.ai.has_key ? `(Tersimpan: ${s.ai.masked_key})` : '(Belum ada key)';
}

$('btn-save-settings').onclick = async () => {
  try {
    await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        public_url: $('set-puburl').value.trim(),
        ai: {
          provider: $('set-provider').value,
          model: $('set-model').value.trim(),
          base_url: $('set-baseurl').value.trim(),
          api_key: $('set-apikey').value.trim(),
          auto_harden: $('set-autoharden').checked,
          auto_analyze: true,
        },
      }),
    });
    $('settings-msg').textContent = 'Konfigurasi berhasil disimpan.';
    $('settings-msg').style.color = '#34d399';
    loadSettings();
  } catch (e) {
    $('settings-msg').textContent = e.message;
    $('settings-msg').style.color = '#f87171';
  }
};

$('btn-test-ai').onclick = async () => {
  $('settings-msg').textContent = 'Menguji koneksi AI...';
  $('settings-msg').style.color = '#8b9bb4';
  try {
    const res = await api('/api/settings/test-ai', {
      method: 'POST',
      body: JSON.stringify({
        provider: $('set-provider').value,
        model: $('set-model').value.trim(),
        base_url: $('set-baseurl').value.trim(),
        api_key: $('set-apikey').value.trim(),
      }),
    });
    $('settings-msg').textContent = 'Koneksi AI Sukses: ' + res.reply;
    $('settings-msg').style.color = '#34d399';
  } catch (e) {
    $('settings-msg').textContent = 'Gagal: ' + e.message;
    $('settings-msg').style.color = '#f87171';
  }
};

// Notifications + SSE
async function loadNotifications() {
  const data = await api('/api/notifications');
  const list = data.notifications || [];
  renderNotifs(list);
}

function renderNotifs(list) {
  const box = $('notif-list');
  box.innerHTML = list.length ? list.map((n) => `
    <div class="notif-item">
      <div style="display:flex;justify-content:space-between;gap:8px">
        <strong>${esc(n.title)}</strong>
        <span class="muted">${fmtTime(n.created_at)}</span>
      </div>
      <div class="muted" style="margin-top:2px">${esc(n.message)}</div>
    </div>
  `).join('') : '<div class="notif-item muted">Belum ada notifikasi.</div>';
}

$('btn-notif').onclick = () => {
  $('notif-dropdown').classList.toggle('hidden');
  state.unreadNotifs = 0;
  $('notif-badge').classList.add('hidden');
};
$('btn-clear-notif').onclick = () => {
  state.unreadNotifs = 0;
  $('notif-badge').classList.add('hidden');
  $('notif-dropdown').classList.add('hidden');
};

function connectSSE() {
  if (state.sse) state.sse.close();
  const es = new EventSource('/api/events/stream');
  es.addEventListener('notification', (e) => {
    const n = JSON.parse(e.data);
    toast(n.title, n.message, n.severity);
    state.unreadNotifs++;
    $('notif-badge').textContent = state.unreadNotifs;
    $('notif-badge').classList.remove('hidden');
    loadNotifications();
    if (state.view === 'overview') loadOverview();
    if (state.view === 'findings' && state.selectedFindings.size === 0) loadFindings();
    if (state.view === 'traffic') loadTraffic();
    if (state.view === 'hardening') loadHardening();
  });
  state.sse = es;
}

checkAuth();
