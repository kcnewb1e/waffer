const state = {
  view: 'overview',
  granularity: 'day',
  agentFilter: '',
  agents: [],
  findings: [],
  selectedFindings: new Set(),
  findingsPage: 1,
  unreadNotifs: 0,
  sse: null,
  hardeningTab: 'rules',
  rules: [],
  incidents: [],
  auditLogs: [],
  auditValid: true,
  incPage: 1,
  audPage: 1,
  trafficEvents: [],
  trafficPage: 1,
  customFrom: '',
  customTo: '',
  selectedBucket: '',
  timelineEvents: [],
};

const $ = (id) => document.getElementById(id);

const ICONS = {
  power: '<svg class="ico" viewBox="0 0 24 24"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>',
  play: '<svg class="ico" viewBox="0 0 24 24"><polygon points="5 3 19 12 5 21 5 3"/></svg>',
  trash: '<svg class="ico" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>',
  eye: '<svg class="ico" viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>',
  spark: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2z"/></svg>',
  check: '<svg class="ico" viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>',
  scan: '<svg class="ico" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>',
  terminal: '<svg class="ico" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
  shield: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  copy: '<svg class="ico" viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  server: '<svg class="ico" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/></svg>',
};

let lastClickBtn = null;
let lastClickAt = 0;

document.addEventListener('click', (e) => {
  const btn = e.target.closest('.btn, .btn-icon-ghost, .seg-btn, .nav-item');
  if (!btn) return;
  lastClickBtn = btn;
  lastClickAt = Date.now();
  requestAnimationFrame(() => {
    btn.classList.remove('is-clicked');
    requestAnimationFrame(() => {
      btn.classList.add('is-clicked');
      setTimeout(() => btn.classList.remove('is-clicked'), 340);
    });
  });
}, true);

async function api(url, opts = {}) {
  let activeBtn = null;
  if (lastClickBtn && Date.now() - lastClickAt < 80 && opts.method && opts.method !== 'GET') {
    activeBtn = lastClickBtn;
    activeBtn.classList.add('is-loading');
    activeBtn.disabled = true;
  }
  try {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401 && !url.includes('/auth/')) {
      showAuth(true, false);
      throw new Error('Unauthorized');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (activeBtn) {
        activeBtn.classList.add('is-err');
        setTimeout(() => activeBtn.classList.remove('is-err'), 450);
      }
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    if (activeBtn) {
      activeBtn.classList.add('is-done');
      setTimeout(() => activeBtn.classList.remove('is-done'), 500);
    }
    return data;
  } catch (err) {
    if (activeBtn) {
      activeBtn.classList.add('is-err');
      setTimeout(() => activeBtn.classList.remove('is-err'), 450);
    }
    throw err;
  } finally {
    if (activeBtn) {
      activeBtn.classList.remove('is-loading');
      activeBtn.disabled = false;
    }
  }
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
  return d.toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function fmtTimeCell(iso) {
  if (!iso) return '<div class="time-cell"><span>-</span><strong>-</strong></div>';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '<div class="time-cell"><span>-</span><strong>-</strong></div>';
  const datePart = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  const timePart = d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });
  return `<div class="time-cell"><span>${esc(datePart)}</span><strong>${esc(timePart)}</strong></div>`;
}

function actorChip(name) {
  const s = (name || '?').trim();
  const initial = (s[0] || '?').toUpperCase();
  return `<div class="actor-chip"><span class="actor-avatar">${esc(initial)}</span><span>${esc(s)}</span></div>`;
}

function statusDot(cls, label) {
  return `<span class="status-dot ${cls}">${esc(label)}</span>`;
}

function toast(title, msg, severity = 'info') {
  const box = $('toast-box');
  const el = document.createElement('div');
  el.className = `toast ${severity}`;
  el.innerHTML = `<div style="font-weight:600;margin-bottom:2px">${esc(title)}</div><div class="small muted">${esc(msg)}</div>`;
  box.appendChild(el);
  setTimeout(() => el.remove(), 6000);
}

// Preloader & Auth flow
function setLoaderProgress(pct, label) {
  const bar = $('loader-bar');
  const pctEl = $('loader-pct');
  const txtEl = $('loader-status');
  if (bar) bar.style.width = `${Math.max(0, Math.min(100, pct))}%`;
  if (pctEl) pctEl.textContent = `${Math.round(pct)}%`;
  if (txtEl && label) txtEl.textContent = label;
}

function finishPreloader() {
  const el = $('app-preloader');
  if (!el || el.classList.contains('is-done')) return;
  el.classList.add('is-done');
  setTimeout(() => el.classList.add('hidden'), 320);
}

function waitForBootAssets() {
  const tasks = [];
  if (document.readyState !== 'complete' && typeof window.addEventListener === 'function') {
    tasks.push(new Promise((res) => window.addEventListener('load', res, { once: true })));
  }
  const logo = document.querySelector ? document.querySelector('.preloader-logo') : null;
  if (logo && !logo.complete && typeof logo.addEventListener === 'function') {
    tasks.push(new Promise((res) => {
      logo.addEventListener('load', res, { once: true });
      logo.addEventListener('error', res, { once: true });
    }));
  }
  if (!tasks.length) return Promise.resolve();
  return Promise.race([
    Promise.all(tasks),
    new Promise((res) => setTimeout(res, 1500)),
  ]);
}

async function checkAuth() {
  try {
    setLoaderProgress(28, 'Loading interface assets...');
    await waitForBootAssets();
    setLoaderProgress(50, 'Verifying console session...');
    const st = await api('/api/auth/status');
    if (!st.initialized) {
      $('setup-puburl').value = window.location.origin;
      setLoaderProgress(100, 'Ready for setup');
      showAuth(false, false);
    } else if (!st.authenticated) {
      setLoaderProgress(100, 'Authentication required');
      showAuth(true, false);
    } else {
      showAuth(true, true);
      await bootApp(true);
      setLoaderProgress(100, 'Ready');
      await new Promise((res) => setTimeout(res, 140));
    }
  } catch (_) {
    setLoaderProgress(100, 'Loaded');
  } finally {
    finishPreloader();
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
    overview: ['Overview', 'Real-time fleet telemetry, malware detection, and autonomous hardening.'],
    agents: ['Agents', 'Manage Linux and Windows agents, inspect coverage, and copy installers.'],
    findings: ['Findings', 'Review, AI-verify, or bulk-resolve detected malware, webshells, and injections.'],
    traffic: ['Traffic', 'Blocked, hardened, and monitored HTTP/API attack attempts.'],
    hardening: ['Hardening & Rules', 'Autonomous AI virtual patches and active WAF rulesets.'],
    settings: ['Settings', 'Master public endpoint and external AI provider configuration.'],
  };
  $('page-title').textContent = titles[view][0];
  $('page-subtitle').textContent = titles[view][1];
  refreshCurrentView();
}

async function bootApp(withProgress = false) {
  if (withProgress) setLoaderProgress(66, 'Syncing fleet agents...');
  await loadAgentsDropdown();
  if (withProgress) setLoaderProgress(82, 'Loading telemetry & rules...');
  await refreshCurrentView();
  if (withProgress) setLoaderProgress(94, 'Connecting live stream...');
  await loadNotifications();
  connectSSE();
  if (!state.pollTimer) {
    state.pollTimer = setInterval(() => {
      if (state.view === 'overview' || state.view === 'agents') {
        refreshCurrentView();
      }
      loadNotifications();
    }, 10000);
  }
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
  const opts = '<option value="">All Agents</option>' + state.agents.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('');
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
    ruleAg.innerHTML = '<option value="*">All Agents (*)</option>' + state.agents.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('');
  }
}

// Overview & Infographics
document.querySelectorAll('#granularity-tabs .seg-btn').forEach((b) => {
  b.onclick = () => {
    state.granularity = b.dataset.g;
    state.customFrom = '';
    state.customTo = '';
    state.selectedBucket = '';
    $('overview-date-reset').classList.add('hidden');
    document.querySelectorAll('#granularity-tabs .seg-btn').forEach((x) => x.classList.toggle('active', x === b));
    loadOverview();
  };
});
$('overview-agent-filter').onchange = (e) => {
  state.agentFilter = e.target.value;
  state.selectedBucket = '';
  loadOverview();
};
['overview-from', 'overview-to'].forEach((id) => {
  $(id).onchange = () => {
    state.customFrom = $('overview-from').value;
    state.customTo = $('overview-to').value;
    state.selectedBucket = '';
    const hasCustom = !!(state.customFrom || state.customTo);
    $('overview-date-reset').classList.toggle('hidden', !hasCustom);
    if (hasCustom) {
      document.querySelectorAll('#granularity-tabs .seg-btn').forEach((x) => x.classList.remove('active'));
    }
    loadOverview();
  };
});
$('overview-date-reset').onclick = () => {
  state.customFrom = '';
  state.customTo = '';
  state.selectedBucket = '';
  $('overview-from').value = '';
  $('overview-to').value = '';
  $('overview-date-reset').classList.add('hidden');
  document.querySelectorAll('#granularity-tabs .seg-btn').forEach((x) => x.classList.toggle('active', x.dataset.g === state.granularity));
  loadOverview();
};

function formatOverviewWindow(granularity, series) {
  const fmtDate = (d) => d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  const now = new Date();
  if (granularity === 'hour') {
    const start = new Date(now.getTime() - 24 * 3600 * 1000);
    return `${start.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false })} - ${now.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false })} (24H)`;
  }
  if (granularity === 'month') {
    const start = new Date(now.getFullYear(), now.getMonth() - 11, 1);
    return `${start.toLocaleDateString('en-US', { month: 'short', year: 'numeric' })} - ${now.toLocaleDateString('en-US', { month: 'short', year: 'numeric' })}`;
  }
  if (granularity === 'year') {
    return `${now.getFullYear() - 4} - ${now.getFullYear()} (5Y)`;
  }
  const start = new Date(now.getTime() - 29 * 86400 * 1000);
  return `${fmtDate(start)} - ${fmtDate(now)}`;
}

function renderKpiSparkline(series) {
  const el = $('kpi-fleet-spark');
  if (!el) return;
  const pts = (series || []).slice(-14).map((s) => (s.blocked || 0) + (s.findings || 0) + (s.hardened || 0));
  if (!pts.length) {
    el.innerHTML = '';
    return;
  }
  const max = Math.max(1, ...pts);
  const w = 68, h = 24, pad = 2;
  const coords = pts.map((v, i) => {
    const x = pts.length === 1 ? w / 2 : pad + (i / (pts.length - 1)) * (w - pad * 2);
    const y = h - pad - (v / max) * (h - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const area = `${pad},${h - pad} ${coords.join(' ')} ${w - pad},${h - pad}`;
  el.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}"><polygon points="${area}" fill="rgba(56, 189, 248, 0.16)" /><polyline points="${coords.join(' ')}" fill="none" stroke="#38bdf8" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" /></svg>`;
}

function calcHalfDelta(series, field) {
  if (!series || series.length < 4) return null;
  const mid = Math.floor(series.length / 2);
  let prev = 0, curr = 0;
  for (let i = 0; i < mid; i++) prev += series[i][field] || 0;
  for (let i = mid; i < series.length; i++) curr += series[i][field] || 0;
  if (prev === 0 && curr === 0) return null;
  if (prev === 0) return `+${curr} new`;
  const pct = Math.round(((curr - prev) / prev) * 100);
  return pct >= 0 ? `+${pct}%` : `${pct}%`;
}

async function loadOverview() {
  const tzOff = new Date().getTimezoneOffset();
  const params = new URLSearchParams({
    granularity: state.granularity,
    agent_id: state.agentFilter,
    tz_offset: String(tzOff),
  });
  if (state.customFrom) params.set('from', state.customFrom);
  if (state.customTo) params.set('to', state.customTo);

  const data = await api('/api/analytics?' + params.toString());
  const k = data.kpi;
  const series = data.time_series || [];
  const cats = data.by_category || [];

  $('kpi-agents').textContent = k.total_agents;
  $('kpi-agents-sub').textContent = `${k.online_agents} online, ${k.offline_agents} offline`;
  $('kpi-findings').textContent = k.open_findings;
  $('kpi-blocked').textContent = k.total_blocked;
  $('kpi-hardened').textContent = k.hardening_rules;
  $('kpi-incidents-sub').textContent = `${k.total_incidents} bypass incidents patched`;

  if (!state.customFrom && data.from) $('overview-from').value = data.from;
  if (!state.customTo && data.to) $('overview-to').value = data.to;

  const effGran = data.granularity || state.granularity;
  const subMap = {
    hour: 'Hourly activity (click point to filter)',
    day: 'Daily activity (click point to filter)',
    month: 'Monthly activity (click point to filter)',
    year: 'Yearly activity (click point to filter)',
  };
  const tlSub = $('timeline-sub');
  if (tlSub) tlSub.textContent = subMap[effGran] || subMap.day;

  const blkBadge = $('kpi-blocked-badge');
  const blkDelta = calcHalfDelta(series, 'blocked');
  if (blkBadge) {
    if (blkDelta) {
      blkBadge.textContent = blkDelta;
      blkBadge.classList.remove('hidden');
    } else {
      blkBadge.classList.add('hidden');
    }
  }

  const hardBadge = $('kpi-hardened-badge');
  if (hardBadge) {
    if (k.hardening_rules > 0) {
      hardBadge.textContent = 'Auto-Immune';
      hardBadge.classList.remove('hidden');
    } else {
      hardBadge.classList.add('hidden');
    }
  }

  renderKpiSparkline(series);
  renderTimeSeriesChart(series);
  renderCategories(cats);
  renderOverviewAgents(data.by_agent || []);
  renderKeyInsights(k, cats, blkDelta);
  await loadTimelineTraffic(data.from || '', data.to || '');
}

async function loadTimelineTraffic(winFrom, winTo) {
  const box = $('timeline-drill');
  if (!box) return;
  const tzOff = new Date().getTimezoneOffset();
  const params = new URLSearchParams({
    agent_id: state.agentFilter,
    tz_offset: String(tzOff),
    limit: '60',
  });
  if (state.selectedBucket) {
    params.set('bucket', state.selectedBucket);
  } else {
    if (winFrom) params.set('from', winFrom);
    if (winTo) params.set('to', winTo);
  }
  const data = await api('/api/traffic?' + params.toString());
  const events = data.events || [];
  state.timelineEvents = events;
  state.timelinePage = 1;
  state.timelineFrom = winFrom || '';
  state.timelineTo = winTo || '';
  renderTimelineTrafficCard();
}

function renderTimelineTrafficCard() {
  const box = $('timeline-drill');
  if (!box) return;
  const events = state.timelineEvents || [];
  const winFrom = state.timelineFrom || '';
  const winTo = state.timelineTo || '';
  const scopeLabel = state.selectedBucket
    ? `Bucket: ${state.selectedBucket}`
    : `${winFrom || '-'} to ${winTo || '-'}`;
  const clearBtn = state.selectedBucket
    ? `<button type="button" class="btn btn-ghost small" onclick="clearTimelineBucket()">Show Full Range</button>`
    : '';

  const perPage = 6;
  const totalPages = Math.max(1, Math.ceil(events.length / perPage));
  state.timelinePage = Math.min(Math.max(1, state.timelinePage || 1), totalPages);
  const start = (state.timelinePage - 1) * perPage;
  const slice = events.slice(start, start + perPage);

  const rowsHtml = slice.length ? slice.map((t) => {
    const reqTxt = `${t.method || 'GET'} ${t.path || '/'}${t.query ? '?' + t.query : ''}`;
    const payloadHint = t.matched_sample || t.body_sample || t.query || '-';
    return `
      <tr class="clickable" onclick="inspectTraffic('${esc(t.id)}')">
        <td>${fmtTimeCell(t.created_at)}</td>
        <td>${actorChip(t.source_ip || '-')}</td>
        <td>
          <div class="timeline-target"><code class="code-inline" title="${esc(reqTxt)}">${esc(reqTxt)}</code></div>
          <div class="timeline-rule-sub" title="${esc(payloadHint)}">${esc(t.rule_name || t.category)} &bull; ${esc(payloadHint)}</div>
        </td>
        <td><span class="tag-chip">${esc(t.category)}</span></td>
        <td>${trafficStatusDot(t)}</td>
        <td class="num" onclick="event.stopPropagation()">
          <button type="button" class="btn-icon-ghost btn-ico-box" onclick="inspectTraffic('${esc(t.id)}')" data-tip="Inspect full HTTP request &amp; response">${ICONS.eye}</button>
        </td>
      </tr>
    `;
  }).join('') : `<tr><td colspan="6" class="muted">No attack or traffic events recorded in ${esc(scopeLabel)}.</td></tr>`;

  const pagerHtml = events.length > perPage
    ? `<div class="pager">${renderPagerHtml(events.length, state.timelinePage, totalPages, 'setTimelinePage')}</div>`
    : '';

  box.innerHTML = `
    <div class="card-head-rich" style="margin-bottom:16px">
      <div class="card-title-group">
        <div class="card-ico kpi-ico-amber"><svg class="ico" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg></div>
        <div>
          <h3>Traffic Breakdown</h3>
          <div class="muted small">${esc(scopeLabel)} &bull; ${events.length} event${events.length === 1 ? '' : 's'}</div>
        </div>
      </div>
      <div class="btn-row">
        ${clearBtn}
        <button type="button" class="btn btn-ghost small" onclick="openTrafficWithWindow('${esc(winFrom)}','${esc(winTo)}')">Open Full Traffic View</button>
      </div>
    </div>
    <div class="table-wrap">
      <table class="timeline-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Source</th>
            <th>Request &amp; Payload</th>
            <th>Category</th>
            <th>Status</th>
            <th class="num">Inspect</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
    ${pagerHtml}
  `;
}

window.setTimelinePage = (p) => { state.timelinePage = p; renderTimelineTrafficCard(); };

window.clearTimelineBucket = () => {
  state.selectedBucket = '';
  loadOverview();
};

window.openTrafficWithWindow = (fromVal, toVal) => {
  if ($('traffic-from')) $('traffic-from').value = fromVal || '';
  if ($('traffic-to')) $('traffic-to').value = toVal || '';
  if ($('traffic-filter-agent')) $('traffic-filter-agent').value = state.agentFilter || '';
  switchView('traffic');
};

function renderTimeSeriesChart(series) {
  const box = $('chart-timeseries');
  if (!series.length) {
    box.innerHTML = '<div class="muted small">No telemetry recorded in this window.</div>';
    return;
  }
  const w = 700, h = 225, padL = 38, padB = 30, padT = 14, padR = 14;
  const maxVal = Math.max(4, ...series.map((s) => Math.max(s.blocked, s.findings, s.hardened)));
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const xFor = (i) => series.length === 1 ? padL + plotW / 2 : padL + (i / (series.length - 1)) * plotW;
  const yFor = (v) => padT + plotH - (v / maxVal) * plotH;

  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH / 4) * i;
    const val = Math.round(maxVal * (1 - i / 4));
    grid += `<line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="rgba(148,163,184,0.11)" stroke-dasharray="3 4" />`;
    grid += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#8494ad" font-size="10.5">${val}</text>`;
  }

  const buildSeriesSVG = (field, strokeColor, gradId, drawArea) => {
    const pts = series.map((s, i) => ({ x: xFor(i), y: yFor(s[field] || 0), v: s[field] || 0 }));
    const linePath = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
    let out = '';
    if (drawArea && pts.length > 1) {
      const areaPath = `${linePath} L${pts[pts.length - 1].x.toFixed(1)},${(padT + plotH).toFixed(1)} L${pts[0].x.toFixed(1)},${(padT + plotH).toFixed(1)} Z`;
      out += `<path d="${areaPath}" fill="url(#${gradId})" />`;
    }
    out += `<path d="${linePath}" fill="none" stroke="${strokeColor}" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round" />`;
    pts.forEach((p) => {
      if (p.v > 0 || series.length <= 16) {
        out += `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${p.v > 0 ? 3.5 : 2.3}" fill="${strokeColor}" stroke="#0d1322" stroke-width="1.3" />`;
      }
    });
    return out;
  };

  let labels = '';
  let hitboxes = '';
  const labelEvery = series.length > 14 ? Math.ceil(series.length / 7) : 1;
  const colW = Math.max(12, plotW / Math.max(1, series.length));

  series.forEach((pt, idx) => {
    const cx = xFor(idx);
    if (idx % labelEvery === 0 || idx === series.length - 1) {
      const shortLbl = pt.bucket.length > 10 ? pt.bucket.slice(11) : pt.bucket.slice(5);
      labels += `<text x="${cx.toFixed(1)}" y="${h - 8}" text-anchor="middle" fill="#8494ad" font-size="10.5">${esc(shortLbl || pt.bucket)}</text>`;
    }
    const isSel = state.selectedBucket === pt.bucket;
    const fillAttr = isSel ? 'rgba(56, 189, 248, 0.14)' : 'transparent';
    const title = `${pt.bucket}\nBlocked: ${pt.blocked} | Findings: ${pt.findings} | Hardened: ${pt.hardened}\n(Click to inspect traffic)`;
    hitboxes += `<rect class="chart-hit" data-bucket="${esc(pt.bucket)}" x="${(cx - colW / 2).toFixed(1)}" y="${padT}" width="${colW.toFixed(1)}" height="${plotH}" rx="4" fill="${fillAttr}" onclick="selectTimelineBucket('${esc(pt.bucket)}')"><title>${esc(title)}</title></rect>`;
  });

  const defs = `
    <defs>
      <linearGradient id="grad-blocked" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#f59e0b" stop-opacity="0.34" />
        <stop offset="100%" stop-color="#f59e0b" stop-opacity="0.0" />
      </linearGradient>
      <linearGradient id="grad-hardened" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#10b981" stop-opacity="0.22" />
        <stop offset="100%" stop-color="#10b981" stop-opacity="0.0" />
      </linearGradient>
    </defs>
  `;

  const svgFindings = buildSeriesSVG('findings', '#ef4444', '', false);
  const svgHardened = buildSeriesSVG('hardened', '#10b981', 'grad-hardened', true);
  const svgBlocked = buildSeriesSVG('blocked', '#f59e0b', 'grad-blocked', true);

  box.innerHTML = `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto">${defs}${grid}${svgFindings}${svgHardened}${svgBlocked}${labels}${hitboxes}</svg>`;
}

window.selectTimelineBucket = (bucket) => {
  state.selectedBucket = state.selectedBucket === bucket ? '' : bucket;
  loadOverview();
};

function renderCategories(cats) {
  const box = $('chart-categories');
  if (!cats.length) {
    box.innerHTML = '<div class="muted small">No threat vectors recorded yet.</div>';
    return;
  }
  const palette = {
    scanner: '#2563eb', rce: '#ef4444', sqli: '#f59e0b', xss: '#fb923c',
    lfi: '#8b5cf6', ssti: '#ec4899', ssrf: '#06b6d4', xxe: '#f43f5e',
    webshell: '#ef4444', webshell_probe: '#ef4444', judol: '#ec4899',
    malware: '#f97316', obfuscation: '#eab308', self_hardened: '#10b981',
    agentic_attack: '#a855f7', evasion_suspect: '#38bdf8',
  };

  const total = cats.reduce((acc, c) => acc + c.count, 0) || 1;
  const top = cats.slice(0, 4);
  if (cats.length > 4) {
    const restCount = cats.slice(4).reduce((acc, c) => acc + c.count, 0);
    top.push({ category: 'others', source: 'mixed', count: restCount });
  }

  const r = 54, cx = 80, cy = 80, circ = 2 * Math.PI * r;
  let offset = 0;
  const segments = top.map((c, idx) => {
    const col = c.category === 'others' ? '#7c3aed' : (palette[c.category] || ['#3b82f6', '#06b6d4', '#10b981', '#f59e0b'][idx % 4]);
    const frac = c.count / total;
    const len = frac * circ;
    const dash = `${len.toFixed(2)} ${(circ - len).toFixed(2)}`;
    const seg = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${col}" stroke-width="18" stroke-dasharray="${dash}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${cx} ${cy})" />`;
    offset += len;
    return { ...c, col, pct: ((c.count / total) * 100).toFixed(1), svg: seg };
  });

  const donutHtml = `
    <div class="donut-wrap">
      <svg viewBox="0 0 160 160" width="160" height="160">
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(148,175,224,0.12)" stroke-width="18" />
        ${segments.map((s) => s.svg).join('')}
      </svg>
      <div class="donut-center">
        <strong>${total}</strong>
        <span>Total Vectors</span>
      </div>
    </div>
  `;

  const rowsHtml = `
    <div class="vec-table">
      <div class="vec-head">
        <span>Vector (Type)</span>
        <span class="num">Count</span>
        <span class="num">Share</span>
      </div>
      ${segments.map((s) => `
        <div class="vec-row">
          <div class="vec-name">
            <span class="vec-dot" style="background:${s.col}"></span>
            <strong>${esc(s.category === 'others' ? 'Others' : s.category.toUpperCase())}</strong>
            <span class="muted small">${s.category === 'others' ? '' : `(${esc(s.source)})`}</span>
          </div>
          <span class="num">${s.count}</span>
          <span class="num muted">${s.pct}%</span>
        </div>
      `).join('')}
    </div>
  `;

  box.innerHTML = donutHtml + rowsHtml;
}

function platformIconSvg(osName) {
  const low = (osName || '').toLowerCase();
  if (low.includes('darwin') || low.includes('mac')) {
    return '<svg class="ico" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><line x1="2" y1="20" x2="22" y2="20"/></svg>';
  }
  if (low.includes('win')) {
    return '<svg class="ico" viewBox="0 0 24 24"><rect x="3" y="3" width="8" height="8"/><rect x="13" y="3" width="8" height="8"/><rect x="3" y="13" width="8" height="8"/><rect x="13" y="13" width="8" height="8"/></svg>';
  }
  return '<svg class="ico" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>';
}

function renderOverviewAgents(list) {
  const tb = $('overview-agent-table');
  if (!list.length) {
    tb.innerHTML = '<tr><td colspan="8" class="muted">No agents registered yet. Click "+ Add Agent" to deploy your first sensor.</td></tr>';
    return;
  }
  tb.innerHTML = list.map((a) => {
    const memPct = a.memory_mb ? Math.min(100, Math.max(12, Math.round((a.memory_mb / 64) * 100))) : 0;
    const osLabel = a.os === 'darwin' ? 'macOS' : (a.os || 'pending');
    return `
      <tr class="clickable" onclick="openAgentDetail('${esc(a.agent_id)}')">
        <td>
          <div style="display:flex;align-items:center;gap:12px">
            <div class="os-badge">${ICONS.server}</div>
            <div>
              <strong>${esc(a.name)}</strong>
              <div class="small muted">${esc(a.agent_id)}</div>
            </div>
          </div>
        </td>
        <td><span class="platform-chip muted">${platformIconSvg(a.os)}<span>${esc(osLabel)}</span></span></td>
        <td><span class="pill pill-${esc(a.status)}">${esc(a.status)}</span></td>
        <td>
          <div class="small">${a.memory_mb ? a.memory_mb.toFixed(1) + ' MB' : '-'} / ${a.cpu_percent ? a.cpu_percent.toFixed(1) + '%' : '-'}</div>
          <div class="mem-bar-track"><div class="mem-bar-fill" style="width:${memPct}%"></div></div>
        </td>
        <td class="num ${a.open_findings > 0 ? 'danger' : ''}">${a.open_findings}</td>
        <td class="num">${a.blocked_traffic}</td>
        <td class="num">${a.hardened_rules}</td>
        <td class="num" onclick="event.stopPropagation()">
          <button class="btn btn-ghost small" onclick="openAgentDetail('${esc(a.agent_id)}')">${ICONS.eye}<span>Inspect</span></button>
        </td>
      </tr>
    `;
  }).join('');
}

function renderKeyInsights(k, cats, blkDelta) {
  const box = $('overview-insights');
  if (!box) return;
  const topCat = cats && cats.length ? cats[0] : null;
  const totalVec = cats ? cats.reduce((a, c) => a + c.count, 0) : 0;
  const topShare = topCat && totalVec > 0 ? Math.round((topCat.count / totalVec) * 100) : 0;

  const findCard = k.open_findings === 0
    ? { ico: 'kpi-ico-green', svg: ICONS.check, title: 'No Open Findings', sub: 'No malware, webshell, or judol detected.' }
    : { ico: 'kpi-ico-red', svg: '<svg class="ico" viewBox="0 0 24 24"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>', title: `${k.open_findings} Open Findings`, sub: 'Review file scanner alerts in Findings.' };

  const blkSub = topCat
    ? `Top vector: ${topCat.category.toUpperCase()} (${topShare}% of fleet vectors).`
    : (blkDelta ? `${blkDelta} vs. earlier half of window.` : 'Traffic engine ready across active agents.');

  const hardSub = k.total_incidents > 0
    ? `${k.total_incidents} bypass incidents converted to rules.`
    : 'Zero bypasses detected in active period.';

  box.innerHTML = `
    <div class="insights-grid">
      <div class="insight-item">
        <div class="card-ico kpi-ico-amber"><svg class="ico" viewBox="0 0 24 24"><path d="M9 18h6"/><path d="M10 22h4"/><path d="M12 2a7 7 0 0 0-4 12.7c.7.6 1 1.4 1 2.3h6c0-.9.3-1.7 1-2.3A7 7 0 0 0 12 2z"/></svg></div>
        <div>
          <div class="insight-title">Key Insights</div>
          <div class="insight-sub">Security highlights for the selected period.</div>
        </div>
      </div>
      <div class="insight-item">
        <div class="card-ico ${findCard.ico}">${findCard.svg}</div>
        <div>
          <div class="insight-title">${esc(findCard.title)}</div>
          <div class="insight-sub">${esc(findCard.sub)}</div>
        </div>
      </div>
      <div class="insight-item">
        <div class="card-ico kpi-ico-amber"><svg class="ico" viewBox="0 0 24 24"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></div>
        <div>
          <div class="insight-title">${k.total_blocked} Attacks Blocked</div>
          <div class="insight-sub">${esc(blkSub)}</div>
        </div>
      </div>
      <div class="insight-item">
        <div class="card-ico kpi-ico-green">${ICONS.shield}</div>
        <div>
          <div class="insight-title">${k.hardening_rules} Rules Hardened</div>
          <div class="insight-sub">${esc(hardSub)}</div>
        </div>
      </div>
    </div>
  `;
}

// Agents View
async function loadAgentsView() {
  await loadAgentsDropdown();
  const grid = $('agents-grid');
  if (!state.agents.length) {
    grid.innerHTML = '<div class="card muted">No agents deployed yet. Click "Add Agent" in the top bar.</div>';
    return;
  }
  grid.innerHTML = state.agents.map((a) => `
    <div class="agent-card">
      <div class="agent-top">
        <div class="agent-id-row">
          <div class="os-badge">${ICONS.server}</div>
          <div>
            <strong>${esc(a.name)}</strong>
            <div class="small muted">${esc(a.id)} &bull; ${esc(a.os || 'pending')} ${esc(a.arch || '')}</div>
          </div>
        </div>
        <span class="pill pill-${esc(a.status)}">${esc(a.status)}</span>
      </div>
      <div class="agent-stats">
        <div class="stat-cell">
          <span class="stat-lbl">Mode</span>
          <span class="stat-val">${esc(a.mode === 'auto' ? 'Zero-Config Auto' : a.mode)}</span>
        </div>
        <div class="stat-cell">
          <span class="stat-lbl">Last Seen</span>
          <span class="stat-val">${fmtTime(a.last_seen)}</span>
        </div>
        <div class="stat-cell">
          <span class="stat-lbl">Files</span>
          <span class="stat-val">${a.files_count}</span>
        </div>
        <div class="stat-cell">
          <span class="stat-lbl">API Endpoints</span>
          <span class="stat-val">${a.endpoints_count}</span>
        </div>
      </div>
      <div class="agent-foot">
        <div class="btn-row">
          <button class="btn btn-primary small" data-tip="Inspect coverage, mode settings, and installers" onclick="openAgentDetail('${esc(a.id)}')">${ICONS.terminal}<span>Details</span></button>
          <button class="btn btn-ghost small" data-tip="Trigger full file & API scan now" onclick="triggerScan('${esc(a.id)}')">${ICONS.scan}<span>Scan</span></button>
        </div>
        <button class="btn btn-danger small" data-tip="Remove agent and delete its telemetry" onclick="deleteAgent('${esc(a.id)}')">${ICONS.trash}</button>
      </div>
    </div>
  `).join('');
}

window.triggerScan = async (id) => {
  await api(`/api/agents/${id}/scan`, { method: 'POST' });
  toast('Scan Queued', 'Agent will perform full asset enumeration and malware scan.', 'info');
};

window.deleteAgent = async (id) => {
  if (!confirm('Delete this agent and all its telemetry?')) return;
  await api(`/api/agents/${id}`, { method: 'DELETE' });
  toast('Agent Deleted', id, 'info');
  refreshCurrentView();
};

window.openAgentDetail = async (id) => {
  const data = await api(`/api/agents/${id}`);
  const a = data.agent;
  const inst = data.installers;
  const en = data.enumeration;
  $('detail-title').textContent = `${a.name} (${a.id})`;

  let enumHtml = '<div class="muted small">Waiting for initial enumeration from agent.</div>';
  let covHtml = '<div class="muted small">Waiting for coverage telemetry.</div>';
  if (en) {
    const eps = (en.api_endpoints || []).slice(0, 25).map((e) => `<li><code>${esc(e.method)} ${esc(e.path)}</code> <span class="muted">(${esc(e.source)})</span></li>`).join('');
    const ports = (en.open_ports || []).map((p) => `${p.port}/${p.protocol}`).join(', ');
    const cov = en.coverage || {};
    const badge = (on, extraHtml = '') => on
      ? `<span class="pill pill-active">ACTIVE</span>${extraHtml ? ' ' + extraHtml : ''}`
      : `<span class="pill pill-disabled">INACTIVE</span>${extraHtml ? ' ' + extraHtml : ''}`;
    let proxyExtraHtml = '';
    if (cov.inline_proxy && cov.proxy_listen) {
      const proxyUrl = `http://127.0.0.1${cov.proxy_listen}`;
      proxyExtraHtml = `<code style="font-size:11px;padding:2px 6px">${esc(proxyUrl)}</code> <span class="muted small">-&gt; ${esc(cov.proxy_upstream || a.upstream_url || '')}</span> <button type="button" class="btn btn-ghost small" style="padding:2px 8px;font-size:11px" onclick="copyText('${esc(proxyUrl)}')">${ICONS.copy}<span>Copy</span></button>`;
      if (cov.proxy_note) proxyExtraHtml += `<div class="muted small" style="margin-top:4px">${esc(cov.proxy_note)}</div>`;
    } else if (cov.proxy_note) {
      proxyExtraHtml = `<span class="muted small">${esc(cov.proxy_note)}</span>`;
    }
    covHtml = `
      <table>
        <tbody>
          <tr><td>Log Watcher</td><td>${badge(cov.log_watcher, cov.log_paths && cov.log_paths.length ? `<span class="muted small">${esc(cov.log_paths.join(', '))}</span>` : '')}</td></tr>
          <tr><td>PHP Runtime Sensor</td><td>${badge(cov.php_sensor, cov.php_pools && cov.php_pools.length ? `<span class="muted small">${esc(cov.php_pools.join(', '))}</span>` : '')}</td></tr>
          <tr><td>File Scanner</td><td>${badge(cov.file_scanner, en.webroots && en.webroots.length ? `<span class="muted small">${esc(en.webroots.join(', '))}</span>` : '')}</td></tr>
          <tr><td>Inline Proxy WAF</td><td>${badge(cov.inline_proxy, proxyExtraHtml)}</td></tr>
        </tbody>
      </table>
    `;
    enumHtml = `
      <div class="small"><strong>Webroots:</strong> ${esc((en.webroots || []).join(', ') || '-')}</div>
      <div class="small"><strong>Stack:</strong> ${esc((en.tech_stack || []).join(', ') || '-')}</div>
      <div class="small"><strong>Open Ports:</strong> ${esc(ports || '-')}</div>
      <div class="small"><strong>Total Files:</strong> ${en.total_files}</div>
      <div class="small"><strong>API Endpoints (${(en.api_endpoints || []).length}):</strong></div>
      <ul class="small" style="margin:4px 0;padding-left:18px;max-height:140px;overflow:auto">${eps || '<li class="muted">None detected yet</li>'}</ul>
    `;
  }

  $('detail-body').innerHTML = `
    <div class="installer-box">
      <div class="installer-title">Protection Coverage</div>
      ${covHtml}
    </div>
    <div class="installer-box">
      <div class="installer-title">Mode &amp; Path Configuration</div>
      <div class="grid-2-tight">
        <div class="field-group">
          <label>Protection Mode</label>
          <select id="edit-ag-mode">
            <option value="auto" ${a.mode === 'auto' ? 'selected' : ''}>Zero-Config Auto (PHP Sensor + Log + Scanner)</option>
            <option value="monitor" ${a.mode === 'monitor' ? 'selected' : ''}>Monitor Only (Detect without Blocking)</option>
            <option value="proxy" ${a.mode === 'proxy' ? 'selected' : ''}>Inline Reverse Proxy</option>
          </select>
        </div>
        <div class="field-group">
          <label>Webroot / API Paths</label>
          <input id="edit-ag-paths" value="${esc((a.watch_paths || []).join(', '))}" />
        </div>
      </div>
      <div id="edit-ag-proxy-fields" class="${a.mode === 'proxy' ? '' : 'hidden'}">
        <div class="grid-2-tight">
          <div class="field-group">
            <label>WAF Listen Port (blank = auto)</label>
            <input id="edit-ag-listen" value="${esc(!a.listen_addr || a.listen_addr === 'auto' ? '' : a.listen_addr)}" placeholder="auto (auto-pick free port)" />
          </div>
          <div class="field-group">
            <label>Upstream App URL</label>
            <input id="edit-ag-upstream" value="${esc(a.upstream_url || '')}" placeholder="e.g. http://127.0.0.1:8080" />
          </div>
        </div>
        ${(() => {
          const ownPort = ((en && en.coverage && en.coverage.proxy_listen) || '').replace(/^:/, '');
          const ports = ((en && en.open_ports) || [])
            .map((p) => String(p.port || ''))
            .filter((p) => p && p !== ownPort)
            .slice(0, 8);
          if (!ports.length) return '';
          return `<div class="btn-row" style="margin-top:6px;flex-wrap:wrap"><span class="muted small">Detected local ports:</span>${ports.map((p) => `<button type="button" class="btn btn-ghost small" style="padding:2px 8px;font-size:11px" onclick="$('edit-ag-upstream').value='http://127.0.0.1:${esc(p)}'">Use :${esc(p)}</button>`).join('')}</div>`;
        })()}
      </div>
      <div class="btn-row">
        <button class="btn btn-primary small" data-tip="Apply mode and path changes to agent" onclick="saveAgentConfig('${esc(a.id)}')">${ICONS.check}<span>Save Changes</span></button>
      </div>
    </div>
    <div class="installer-box">
      <div class="installer-title">Linux / macOS Installer</div>
      <code>${esc(inst.linux_cmd)}</code>
      <button class="btn btn-ghost small" data-tip="Copy one-line Linux or macOS installer to clipboard" onclick="copyText('${esc(inst.linux_cmd)}')">${ICONS.copy}<span>Copy Unix Command</span></button>
    </div>
    <div class="installer-box">
      <div class="installer-title">Windows Installer</div>
      <code>${esc(inst.windows_cmd)}</code>
      <div class="btn-row">
        <button class="btn btn-ghost small" data-tip="Copy PowerShell installer to clipboard" onclick="copyText('${esc(inst.windows_cmd)}')">${ICONS.copy}<span>Copy PowerShell</span></button>
        <a class="btn btn-primary small" href="${esc(inst.windows_bat_url)}" download data-tip="Download 1-click elevated Windows .bat installer">Download .bat</a>
      </div>
    </div>
    <div class="installer-box">
      <div class="installer-title">Asset Enumeration</div>
      ${enumHtml}
    </div>
  `;
  $('edit-ag-mode').onchange = () => {
    $('edit-ag-proxy-fields').classList.toggle('hidden', $('edit-ag-mode').value !== 'proxy');
  };
  $('modal-detail').classList.remove('hidden');
};

function normalizeListenPort(raw) {
  const s = (raw || '').trim();
  if (!s || s.toLowerCase() === 'auto') return 'auto';
  if (/^\d+$/.test(s)) return ':' + s;
  return s;
}

window.saveAgentConfig = async (id) => {
  try {
    const mode = $('edit-ag-mode').value;
    const listen = normalizeListenPort($('edit-ag-listen').value);
    const upstream = $('edit-ag-upstream').value.trim();
    if (mode === 'proxy' && !upstream) {
      toast('Missing Upstream URL', 'Enter the Upstream App URL (e.g. http://127.0.0.1:8080).', 'medium');
      return;
    }
    const paths = $('edit-ag-paths').value.split(',').map((s) => s.trim()).filter(Boolean);
    await api(`/api/agents/${id}`, {
      method: 'PUT',
      body: JSON.stringify({
        mode,
        listen_addr: mode === 'proxy' ? listen : '',
        upstream_url: mode === 'proxy' ? upstream : '',
        watch_paths: paths,
      }),
    });
    toast('Configuration Saved', 'Agent will sync changes on next heartbeat.', 'info');
    await loadAgentsView();
    await openAgentDetail(id);
  } catch (e) {
    toast('Save Failed', e.message, 'high');
  }
};

$('btn-close-detail').onclick = () => $('modal-detail').classList.add('hidden');

// Add Agent Modal
$('ag-mode').onchange = () => {
  $('ag-proxy-fields').classList.toggle('hidden', $('ag-mode').value !== 'proxy');
};
$('btn-open-add-agent').onclick = () => {
  $('ag-name').value = '';
  $('ag-mode').value = 'auto';
  $('ag-listen').value = '';
  $('ag-upstream').value = '';
  $('ag-paths').value = '';
  $('agent-create-form').classList.remove('hidden');
  $('agent-install-result').classList.add('hidden');
  $('ag-proxy-fields').classList.add('hidden');
  $('modal-agent').classList.remove('hidden');
};
$('btn-close-agent-modal').onclick = () => $('modal-agent').classList.add('hidden');

$('btn-submit-agent').onclick = async () => {
  const name = $('ag-name').value.trim();
  const mode = $('ag-mode').value;
  const listen = normalizeListenPort($('ag-listen').value);
  const upstream = $('ag-upstream').value.trim();
  if (!name) {
    toast('Missing Name', 'Application / Domain Name is required.', 'medium');
    return;
  }
  if (mode === 'proxy' && !upstream) {
    toast('Missing Upstream URL', 'Enter the Upstream App URL (e.g. http://127.0.0.1:8080).', 'medium');
    return;
  }
  const paths = $('ag-paths').value.split(',').map((s) => s.trim()).filter(Boolean);
  const res = await api('/api/agents', {
    method: 'POST',
    body: JSON.stringify({
      name,
      mode,
      listen_addr: mode === 'proxy' ? listen : '',
      upstream_url: mode === 'proxy' ? upstream : '',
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
  if (!txt) {
    toast('Nothing to Copy', 'This field is empty.', 'info');
    return;
  }
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(txt);
    } else {
      const ta = document.createElement('textarea');
      ta.value = txt;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      if (!ok) throw new Error('Clipboard copy failed');
    }
    toast('Copied', 'Copied to clipboard.', 'info');
  } catch (e) {
    toast('Copy Failed', e.message || 'Browser blocked clipboard access.', 'high');
  }
};

// Findings + Bulk Selection
['findings-filter-agent', 'findings-filter-cat', 'findings-filter-status'].forEach((id) => {
  $(id).onchange = () => {
    state.selectedFindings.clear();
    loadFindings();
  };
});
$('findings-search').oninput = () => {
  state.findingsPage = 1;
  renderFindingsList();
};
$('btn-refresh-findings').onclick = () => loadFindings();

async function loadFindings() {
  const q = new URLSearchParams({
    agent_id: $('findings-filter-agent').value,
    category: $('findings-filter-cat').value,
    status: $('findings-filter-status').value,
  });
  const data = await api('/api/findings?' + q.toString());
  state.findings = data.findings || [];
  state.findingsPage = 1;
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

function findingStatusDot(st) {
  switch (st) {
    case 'open': return statusDot('status-danger', 'Open');
    case 'ai_safe': return statusDot('status-ok', 'AI Safe');
    case 'resolved': return statusDot('status-info', 'Resolved');
    case 'false_positive': return statusDot('status-muted', 'False Positive');
    default: return statusDot('status-muted', st || '-');
  }
}

function renderFindingsList() {
  const rows = getFilteredFindings();
  $('findings-count-num').textContent = rows.length;
  $('findings-count-label').textContent = `(${rows.length} total)`;

  const perPage = 15;
  const totalPages = Math.max(1, Math.ceil(rows.length / perPage));
  state.findingsPage = Math.min(Math.max(1, state.findingsPage), totalPages);
  const start = (state.findingsPage - 1) * perPage;
  const slice = rows.slice(start, start + perPage);

  const tb = $('findings-table');
  if (!slice.length) {
    tb.innerHTML = '<tr><td colspan="7" class="muted">No findings match the current filter.</td></tr>';
    $('findings-pager').innerHTML = '';
    updateBulkUI(rows);
    return;
  }

  tb.innerHTML = slice.map((f) => {
    const checked = state.selectedFindings.has(f.id);
    const shortPath = `${f.file_path}:${f.line_number}`;
    return `
      <tr class="clickable" data-fid="${esc(f.id)}">
        <td onclick="event.stopPropagation()">
          <input type="checkbox" ${checked ? 'checked' : ''} onchange="toggleFindingSelect('${esc(f.id)}', this.checked)" />
        </td>
        <td>${fmtTimeCell(f.detected_at)}</td>
        <td>${actorChip(f.agent_name)}</td>
        <td><code class="code-inline" title="${esc(shortPath)}">${esc(shortPath)}</code></td>
        <td><span class="tag-chip">${esc(f.category)}</span> <span class="small muted">${esc(f.rule_matched)}</span></td>
        <td>${findingStatusDot(f.status)}</td>
        <td class="num">
          <button type="button" class="btn-icon-ghost btn-ico-box" data-fact="inspect" data-fid="${esc(f.id)}" data-tip="Inspect file context &amp; actions">${ICONS.eye}</button>
        </td>
      </tr>
    `;
  }).join('');

  $('findings-pager').innerHTML = renderPagerHtml(rows.length, state.findingsPage, totalPages, 'setFindingsPage');
  updateBulkUI(rows);
}

window.setFindingsPage = (p) => { state.findingsPage = p; renderFindingsList(); };

$('findings-table').onclick = (e) => {
  if (e.target.closest('input[type="checkbox"]')) return;
  const row = e.target.closest('[data-fid]');
  if (row) inspectFinding(row.dataset.fid);
};

function updateBulkUI(visibleRows) {
  const count = state.selectedFindings.size;
  $('findings-selected-count').textContent = `${count} selected`;
  $('findings-bulk-actions').classList.toggle('hidden', count === 0);
  const allVisibleChecked = visibleRows.length > 0 && visibleRows.every((f) => state.selectedFindings.has(f.id));
  $('findings-select-all').checked = allVisibleChecked;
}

window.toggleFindingSelect = (id, isChecked) => {
  if (isChecked) state.selectedFindings.add(id);
  else state.selectedFindings.delete(id);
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
  toast('Bulk Update Complete', `${ids.length} findings marked as ${status.replace('_', ' ')}.`, 'info');
  state.selectedFindings.clear();
  loadFindings();
}

$('btn-bulk-ai').onclick = async () => {
  const ids = Array.from(state.selectedFindings);
  if (!ids.length) return;
  if (ids.length > 30) {
    toast('Batch Limit', 'Select up to 30 items per AI verification batch.', 'medium');
    return;
  }
  const btn = $('btn-bulk-ai');
  btn.disabled = true;
  try {
    toast('AI Verification Started', `Analyzing ${ids.length} selected items...`, 'info');
    const res = await api('/api/findings/bulk-analyze', {
      method: 'POST',
      body: JSON.stringify({ ids }),
    });
    if (res.failed > 0 && res.last_error) {
      toast('Partial Completion', `Verified: ${res.analyzed}, Failed: ${res.failed} (${res.last_error})`, 'high');
    } else {
      toast('AI Verification Complete', `${res.analyzed} items verified.`, 'info');
    }
    loadFindings();
  } catch (e) {
    toast('AI Verification Failed', e.message, 'high');
  } finally {
    btn.disabled = false;
  }
};

window.inspectFinding = (id) => {
  const f = state.findings.find((x) => x.id === id);
  if (!f) return;
  $('fmodal-title').textContent = f.rule_matched;
  $('fmodal-body').innerHTML = `
    <div class="btn-row">
      <span class="pill pill-${esc(f.severity)}">${esc(f.category)}</span>
      <span class="pill pill-${esc(f.status)}">${esc(f.status.replace('_', ' '))}</span>
      <span class="small muted">${esc(f.agent_name)} &bull; ${fmtTime(f.detected_at)}</span>
    </div>
    <div class="installer-box">
      <div class="installer-title">File Path &amp; SHA-256</div>
      <code>${esc(f.file_path)}:${f.line_number} (${esc(f.file_hash || '-')})</code>
    </div>
    <div class="installer-box">
      <div class="installer-title">Code Context</div>
      <pre style="max-height:240px;overflow:auto">${esc(f.snippet)}</pre>
    </div>
    ${f.ai_analysis ? `<div class="finding-ai"><strong>AI Assessment:</strong><br/>${esc(f.ai_analysis)}</div>` : ''}
    <div class="btn-row">
      <button class="btn btn-ghost small" data-tip="Verify snippet with external AI" onclick="analyzeFinding('${esc(f.id)}', true)">${ICONS.spark}<span>AI Verify</span></button>
      <button class="btn btn-primary small" data-tip="Mark finding as resolved" onclick="setFindingStatus('${esc(f.id)}','resolved', true)">${ICONS.check}<span>Resolve</span></button>
      <button class="btn btn-ghost small" data-tip="Suppress finding unless file hash changes" onclick="setFindingStatus('${esc(f.id)}','false_positive', true)">False Positive</button>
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
    toast('Analyzing...', 'Verifying snippet via external AI...', 'info');
    await api(`/api/findings/${id}/analyze`, { method: 'POST' });
    await loadFindings();
    if (refreshModal) inspectFinding(id);
  } catch (e) {
    toast('AI Verification Failed', e.message, 'high');
  }
};

// Traffic
['traffic-filter-agent', 'traffic-filter-action', 'traffic-from', 'traffic-to'].forEach((id) => {
  if ($(id)) $(id).onchange = loadTraffic;
});
$('traffic-search').oninput = () => {
  state.trafficPage = 1;
  renderTrafficTable();
};
$('btn-refresh-traffic').onclick = () => loadTraffic();
$('btn-close-traffic').onclick = () => $('modal-traffic').classList.add('hidden');

async function loadTraffic() {
  const q = new URLSearchParams({
    agent_id: $('traffic-filter-agent').value,
    action: $('traffic-filter-action').value,
    tz_offset: String(new Date().getTimezoneOffset()),
  });
  if ($('traffic-from') && $('traffic-from').value) q.set('from', $('traffic-from').value);
  if ($('traffic-to') && $('traffic-to').value) q.set('to', $('traffic-to').value);
  const data = await api('/api/traffic?' + q.toString());
  state.trafficEvents = data.events || [];
  state.trafficPage = 1;
  renderTrafficTable();
}

function trafficStatusDot(t) {
  switch (t.action) {
    case 'blocked': return statusDot('status-danger', t.status_code > 0 ? `Blocked (${t.status_code})` : 'Blocked');
    case 'hardened': return statusDot('status-info', 'Hardened');
    case 'shadow': return statusDot('status-warn', 'Shadow');
    default: return statusDot('status-warn', t.status_code > 0 ? `Monitored (${t.status_code})` : 'Monitored');
  }
}

function renderTrafficTable() {
  const term = ($('traffic-search').value || '').trim().toLowerCase();
  const filtered = state.trafficEvents.filter((t) => {
    if (!term) return true;
    return (t.source_ip || '').toLowerCase().includes(term) ||
      (t.path || '').toLowerCase().includes(term) ||
      (t.query || '').toLowerCase().includes(term) ||
      (t.rule_name || '').toLowerCase().includes(term) ||
      (t.headers_sample || '').toLowerCase().includes(term) ||
      (t.body_sample || '').toLowerCase().includes(term);
  });

  $('traffic-count-num').textContent = filtered.length;
  const perPage = 15;
  const totalPages = Math.max(1, Math.ceil(filtered.length / perPage));
  state.trafficPage = Math.min(Math.max(1, state.trafficPage), totalPages);
  const start = (state.trafficPage - 1) * perPage;
  const slice = filtered.slice(start, start + perPage);

  const tb = $('traffic-table');
  if (!slice.length) {
    tb.innerHTML = '<tr><td colspan="6" class="muted">No traffic events match the current filter.</td></tr>';
    $('traffic-pager').innerHTML = '';
    return;
  }
  tb.innerHTML = slice.map((t) => {
    const fullReq = `${t.method} ${t.path}${t.query ? '?' + t.query : ''}`;
    return `
      <tr class="clickable" data-tid="${esc(t.id)}">
        <td>${fmtTimeCell(t.created_at)}</td>
        <td>${actorChip(t.source_ip || '-')}</td>
        <td><code class="code-inline" title="${esc(fullReq)}">${esc(fullReq)}</code></td>
        <td><span class="tag-chip">${esc(t.category)}</span></td>
        <td>${trafficStatusDot(t)}</td>
        <td class="num">
          <button type="button" class="btn-icon-ghost btn-ico-box" data-tact="inspect" data-tid="${esc(t.id)}" data-tip="Inspect request headers &amp; response">${ICONS.eye}</button>
        </td>
      </tr>
    `;
  }).join('');

  $('traffic-pager').innerHTML = renderPagerHtml(filtered.length, state.trafficPage, totalPages, 'setTrafficPage');
}

$('traffic-table').onclick = (e) => {
  const row = e.target.closest('[data-tid]');
  if (row) inspectTraffic(row.dataset.tid);
};

window.setTrafficPage = (p) => { state.trafficPage = p; renderTrafficTable(); };

function formatRawHeaderLines(raw, fallbackLines = []) {
  const lines = (raw || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const all = lines.length ? lines : fallbackLines.filter(Boolean);
  return all.map((line) => {
    const idx = line.indexOf(':');
    if (idx <= 0) return '';
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    const redacted = v === '[REDACTED]';
    return `<div class="http-kv-row"><span class="http-k">${esc(k)}:</span><span class="http-v ${redacted ? 'is-redacted' : ''}">${esc(v)}</span></div>`;
  }).join('');
}

function prettyBody(raw) {
  if (!raw) return '';
  const trimmed = raw.trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try { return JSON.stringify(JSON.parse(trimmed), null, 2); } catch (_) {}
  }
  return raw;
}

function buildCurlCommand(t) {
  const path = `${t.path || '/'}${t.query ? '?' + t.query : ''}`;
  const safePath = path.replace(/'/g, `'\\''`);
  let cmd = `curl -i -X ${t.method || 'GET'} 'https://TARGET_HOST${safePath}'`;
  const lines = (t.headers_sample || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (v === '[REDACTED]' || k.toLowerCase() === 'host' || k.toLowerCase() === 'content-length') continue;
    cmd += ` \\\n  -H '${k.replace(/'/g, `'\\''`)}: ${v.replace(/'/g, `'\\''`)}'`;
  }
  if (t.body_sample) {
    cmd += ` \\\n  --data-raw '${t.body_sample.replace(/'/g, `'\\''`)}'`;
  }
  return cmd;
}

window.inspectTraffic = (id) => {
  const t = state.trafficEvents.find((x) => x.id === id) || (state.timelineEvents || []).find((x) => x.id === id);
  if (!t) return;

  const fullPath = `${t.path || '/'}${t.query ? '?' + t.query : ''}`;
  const reqStart = `${t.method || 'GET'} ${fullPath} HTTP/1.1`;
  const reqHdrRaw = (t.headers_sample || '').trim() || (t.user_agent ? `User-Agent: ${t.user_agent}` : '');
  const reqBodyPretty = prettyBody(t.body_sample || '');
  const rawReqText = [reqStart, reqHdrRaw, reqBodyPretty ? '\n' + reqBodyPretty : ''].filter(Boolean).join('\n');

  const rawRespHdrLines = (t.response_headers || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const hasStart = rawRespHdrLines.length > 0 && /^HTTP\//i.test(rawRespHdrLines[0]);
  const respStart = hasStart ? rawRespHdrLines[0] : (t.status_code > 0 ? `HTTP/1.1 ${t.status_code}` : 'HTTP/1.1');
  const respHdrOnly = (hasStart ? rawRespHdrLines.slice(1) : rawRespHdrLines).join('\n') ||
    ((t.action === 'blocked' || t.action === 'hardened') ? 'Content-Type: application/json' : '');
  let respBodyPretty = prettyBody(t.response_sample || '');
  if (!respBodyPretty && (t.action === 'blocked' || t.action === 'hardened')) {
    respBodyPretty = JSON.stringify({
      blocked_by: 'Waffer Agentic WAF',
      rule: t.rule_name,
      category: t.category,
    }, null, 2);
  }
  const rawRespText = [respStart, respHdrOnly, respBodyPretty ? '\n' + respBodyPretty : ''].filter(Boolean).join('\n');

  $('tmodal-title').textContent = 'HTTP Traffic Inspector';
  $('tmodal-badges').innerHTML = `
    <span class="pill pill-${esc(t.action)}">${esc(t.action)}</span>
    ${t.status_code > 0 ? `<span class="pill ${t.status_code >= 500 ? 'pill-critical' : (t.status_code === 403 ? 'pill-blocked' : 'pill-info')}">HTTP ${t.status_code}</span>` : ''}
    <span class="pill pill-${esc(t.severity)}">${esc(t.category)}</span>
  `;

  window.__tInspect = {
    curl: buildCurlCommand(t),
    rawReq: rawReqText,
    rawResp: rawRespText,
  };

  $('tmodal-body').innerHTML = `
    <div class="http-meta-strip">
      <div class="http-meta-items">
        <span>Agent: <strong>${esc(t.agent_name || t.agent_id)}</strong></span>
        <span>IP: <strong>${esc(t.source_ip || '-')}</strong></span>
        <span>Time: <strong>${fmtTime(t.created_at)}</strong></span>
        <span>Rule: <strong>${esc(t.rule_name || '-')}</strong> <span class="muted">v${t.rule_version || 1}${t.matched_field ? ' &bull; ' + esc(t.matched_field) : ''}</span></span>
        ${t.matched_sample ? `<span>Match: <code>${esc(t.matched_sample)}</code></span>` : ''}
      </div>
      <div class="btn-row">
        <button class="btn btn-ghost small" data-tip="Copy equivalent curl command" onclick="copyText(window.__tInspect.curl)">${ICONS.copy}<span>Copy cURL</span></button>
        ${(t.action === 'monitored' || t.action === 'shadow')
          ? `<button class="btn btn-primary small" data-tip="Generate a blocking rule from this request via AI" onclick="hardenTraffic('${esc(t.id)}', true)">${ICONS.shield}<span>AI Harden</span></button>`
          : ''}
      </div>
    </div>

    <div class="http-panel">
      <div class="http-panel-head">
        <span class="http-panel-title">Request</span>
        <button class="btn btn-ghost small" data-tip="Copy raw HTTP request" onclick="copyText(window.__tInspect.rawReq)">${ICONS.copy}<span>Copy</span></button>
      </div>
      <div class="http-raw-box">
        <div class="http-start-line">${esc(reqStart)}</div>
        ${formatRawHeaderLines(reqHdrRaw)}
        ${reqBodyPretty
          ? `<div class="http-body-sep">${esc(reqBodyPretty)}</div>`
          : ''}
      </div>
    </div>

    <div class="http-panel">
      <div class="http-panel-head">
        <span class="http-panel-title">Response ${t.status_code > 0 ? `<span class="pill ${t.status_code >= 500 ? 'pill-critical' : (t.status_code === 403 ? 'pill-blocked' : 'pill-info')}">HTTP ${t.status_code}</span>` : ''}</span>
        <button class="btn btn-ghost small" data-tip="Copy raw HTTP response" onclick="copyText(window.__tInspect.rawResp)">${ICONS.copy}<span>Copy</span></button>
      </div>
      <div class="http-raw-box">
        <div class="http-start-line">${esc(respStart)}</div>
        ${formatRawHeaderLines(respHdrOnly)}
        ${respBodyPretty
          ? `<div class="http-body-sep">${esc(respBodyPretty)}</div>`
          : '<div class="http-body-sep muted">No response body captured (logged pre-response in monitor/shadow mode).</div>'}
      </div>
    </div>
  `;

  $('modal-traffic').classList.remove('hidden');
};

window.hardenTraffic = async (id, fromModal = false) => {
  try {
    const res = await api(`/api/traffic/${id}/harden`, { method: 'POST' });
    toast('Rule Deployed', res.summary || 'New virtual-patch rule armed.', 'info');
    if (fromModal) $('modal-traffic').classList.add('hidden');
    loadTraffic();
  } catch (e) {
    toast('Error', e.message, 'high');
  }
};

// Self-Hardening & Rules
$('btn-open-rule-modal').onclick = () => $('modal-rule').classList.remove('hidden');
$('btn-close-rule-modal').onclick = () => $('modal-rule').classList.add('hidden');
$('btn-close-rule-detail').onclick = () => $('modal-rule-detail').classList.add('hidden');
$('btn-close-incident').onclick = () => $('modal-incident').classList.add('hidden');

function updateHardeningCounter() {
  const numEl = $('hardening-count-num');
  const lblEl = $('hardening-count-lbl');
  if (!numEl || !lblEl) return;
  if (state.hardeningTab === 'rules') {
    numEl.textContent = state.rules.length;
    lblEl.textContent = 'RULES';
  } else if (state.hardeningTab === 'history') {
    numEl.textContent = state.incidents.length;
    lblEl.textContent = 'PATCHES';
  } else {
    numEl.textContent = state.auditLogs.length;
    lblEl.textContent = 'LOGS';
  }
}

function switchHardeningTab(tab) {
  state.hardeningTab = tab;
  document.querySelectorAll('#hardening-tabs .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.htab === tab);
  });
  $('subview-rules').classList.toggle('hidden', tab !== 'rules');
  $('subview-history').classList.toggle('hidden', tab !== 'history');
  $('subview-audit').classList.toggle('hidden', tab !== 'audit');
  updateHardeningCounter();
}

document.querySelectorAll('#hardening-tabs .seg-btn').forEach((b) => {
  b.onclick = () => switchHardeningTab(b.dataset.htab);
});
$('rules-search').oninput = () => renderRulesTable();
$('rules-filter-origin').onchange = () => renderRulesTable();
$('inc-search').oninput = () => { state.incPage = 1; renderIncidentsTable(); };
$('inc-filter-trigger').onchange = () => { state.incPage = 1; renderIncidentsTable(); };

async function loadHardening() {
  const [incData, rulesData, auditData, setData] = await Promise.all([
    api('/api/incidents'),
    api('/api/rules'),
    api('/api/audit'),
    api('/api/settings'),
  ]);
  const ks = !!(setData.ai && setData.ai.kill_switch);
  const ksBtn = $('btn-kill-switch');
  ksBtn.dataset.paused = ks ? '1' : '0';
  ksBtn.textContent = ks ? 'Resume AI Rules (Kill Switch ON)' : 'Pause All AI Rules';
  ksBtn.dataset.tip = ks ? 'Restore AI rules to enforced blocking mode' : 'Emergency switch: downgrade all AI rules to shadow mode';
  ksBtn.className = ks ? 'btn btn-ok small' : 'btn btn-warn small';

  state.rules = rulesData.rules || [];
  state.incidents = incData.incidents || [];
  state.auditLogs = auditData.logs || [];
  state.auditValid = !!auditData.chain_valid;

  $('tab-cnt-rules').textContent = state.rules.length;
  $('tab-cnt-history').textContent = state.incidents.length;
  $('tab-cnt-audit').textContent = state.auditLogs.length;

  const audBadge = $('audit-chain-badge');
  audBadge.textContent = state.auditValid ? 'CHAIN VERIFIED' : 'CHAIN TAMPERED';
  audBadge.className = state.auditValid ? 'pill pill-active' : 'pill pill-critical';

  renderRulesTable();
  renderIncidentsTable();
  renderAuditTable();
  switchHardeningTab(state.hardeningTab);
}

function renderRulesTable() {
  const term = ($('rules-search').value || '').trim().toLowerCase();
  const origin = $('rules-filter-origin').value;
  const rules = state.rules.filter((r) => {
    if (origin && r.source !== origin) return false;
    if (!term) return true;
    return (r.name || '').toLowerCase().includes(term) ||
      (r.agent_id || '').toLowerCase().includes(term) ||
      (r.pattern || '').toLowerCase().includes(term) ||
      (r.reason || '').toLowerCase().includes(term);
  });
  const tb = $('rules-table');
  tb.innerHTML = rules.length ? rules.map((r) => {
    const scope = r.agent_id + (r.path_prefix ? ` (${r.path_prefix})` : '');
    const stDot = !r.enabled
      ? statusDot('status-muted', 'Disabled')
      : (r.action === 'shadow' ? statusDot('status-warn', 'Shadow') : statusDot('status-ok', 'Active'));
    return `
      <tr class="clickable" data-rid="${esc(r.id)}">
        <td><strong>${esc(r.name)}</strong> <span class="small muted">v${r.version || 1}</span></td>
        <td><span class="tag-chip">${esc(r.source)}</span></td>
        <td><span class="tag-cyan">${esc(scope)}</span></td>
        <td class="num">${r.hit_count}</td>
        <td>${stDot}</td>
        <td class="num">
          <button type="button" class="btn-icon-ghost btn-ico-box" data-tip="Inspect pattern, TTL &amp; manage rule">${ICONS.eye}</button>
        </td>
      </tr>
    `;
  }).join('') : '<tr><td colspan="6" class="muted">No rules match the current filter.</td></tr>';
}

$('rules-table').onclick = (e) => {
  const row = e.target.closest('[data-rid]');
  if (row) inspectRule(row.dataset.rid);
};

window.inspectRule = (id) => {
  const r = state.rules.find((x) => x.id === id);
  if (!r) return;
  $('rmodal-title').textContent = `${r.name} (v${r.version || 1})`;
  $('rmodal-badges').innerHTML = `
    <span class="pill ${r.enabled ? 'pill-active' : 'pill-disabled'}">${r.enabled ? 'ACTIVE' : 'DISABLED'}</span>
    <span class="pill ${r.action === 'shadow' ? 'pill-shadow' : 'pill-info'}">${esc(r.action)}</span>
    <span class="tag-chip">${esc(r.source)}</span>
  `;
  $('rmodal-body').innerHTML = `
    <div class="http-meta-strip">
      <div class="http-meta-items">
        <span>Rule ID: <code>${esc(r.id)}</code></span>
        <span>Category: <strong>${esc(r.category)}</strong></span>
        <span>Scope: <strong>${esc(r.agent_id)}${r.path_prefix ? ' (' + esc(r.path_prefix) + ')' : ''}</strong></span>
        <span>Hits: <strong>${r.hit_count}</strong></span>
        ${r.expires_at ? `<span>TTL: <strong>${fmtTime(r.expires_at)}</strong></span>` : ''}
      </div>
    </div>
    ${r.reason ? `<div class="field-group"><label>Rule Description</label><div class="finding-path">${esc(r.reason)}</div></div>` : ''}
    <div class="http-panel">
      <div class="http-panel-head">
        <span class="http-panel-title">Match Pattern (${esc(r.target_field || 'any')}${r.is_regex ? ' / regex' : ' / substr'})</span>
        <button class="btn btn-ghost small" data-tip="Copy pattern" onclick="copyText(${JSON.stringify(r.pattern)})">${ICONS.copy}<span>Copy</span></button>
      </div>
      <div class="http-raw-box"><code>${esc(r.pattern)}</code></div>
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:4px">
      ${r.action === 'shadow'
        ? `<button class="btn btn-primary small" data-tip="Promote shadow rule to active 403 blocking" onclick="promoteRule('${esc(r.id)}', true)">${ICONS.shield}<span>Promote to Block</span></button>`
        : (r.source === 'ai_self_hardening' ? `<button class="btn btn-ghost small" data-tip="Downgrade rule to non-blocking shadow mode" onclick="demoteRule('${esc(r.id)}', true)">Move to Shadow</button>` : '')}
      ${r.enabled
        ? `<button class="btn btn-warn small" data-tip="Temporarily disable this rule" onclick="toggleRule('${esc(r.id)}', false, true)">${ICONS.power}<span>Disable Rule</span></button>`
        : `<button class="btn btn-ok small" data-tip="Re-enable this disabled rule" onclick="toggleRule('${esc(r.id)}', true, true)">${ICONS.play}<span>Enable Rule</span></button>`}
      ${r.source !== 'builtin'
        ? `<button class="btn btn-danger small" data-tip="Permanently delete this rule" onclick="deleteRule('${esc(r.id)}', true)">${ICONS.trash}<span>Delete</span></button>`
        : ''}
    </div>
  `;
  $('modal-rule-detail').classList.remove('hidden');
};

function renderIncidentsTable() {
  const term = ($('inc-search').value || '').trim().toLowerCase();
  const trig = $('inc-filter-trigger').value;
  const filtered = state.incidents.filter((i) => {
    if (trig && i.trigger_type !== trig) return false;
    if (!term) return true;
    return (i.path || '').toLowerCase().includes(term) ||
      (i.agent_name || '').toLowerCase().includes(term) ||
      (i.ai_summary || '').toLowerCase().includes(term) ||
      (i.generated_rule_id || '').toLowerCase().includes(term);
  });
  const perPage = 10;
  const totalPages = Math.max(1, Math.ceil(filtered.length / perPage));
  state.incPage = Math.min(Math.max(1, state.incPage), totalPages);
  const start = (state.incPage - 1) * perPage;
  const slice = filtered.slice(start, start + perPage);

  const tb = $('incidents-table');
  tb.innerHTML = slice.length ? slice.map((i) => {
    const reqTarget = `${i.method} ${i.path}${i.query ? '?' + i.query : ''}`;
    const stDot = i.response_status >= 500
      ? statusDot('status-danger', `Patched (${i.response_status})`)
      : statusDot('status-ok', `Patched (${i.trigger_type})`);
    return `
      <tr class="clickable" data-iid="${esc(i.id)}">
        <td>${fmtTimeCell(i.detected_at)}</td>
        <td>${actorChip(i.agent_name || i.agent_id)}</td>
        <td><code class="code-inline" title="${esc(reqTarget)}">${esc(reqTarget)}</code></td>
        <td><span class="tag-cyan">${esc(i.generated_rule_id || '-')}</span></td>
        <td>${stDot}</td>
        <td class="num">
          <button type="button" class="btn-icon-ghost btn-ico-box" data-iact="inspect" data-iid="${esc(i.id)}" data-tip="Inspect AI rationale &amp; payload">${ICONS.eye}</button>
        </td>
      </tr>
    `;
  }).join('') : '<tr><td colspan="6" class="muted">No AI patch history entries match the current filter.</td></tr>';

  $('inc-pager').innerHTML = renderPagerHtml(filtered.length, state.incPage, totalPages, 'setIncPage');
}

$('incidents-table').onclick = (e) => {
  const row = e.target.closest('[data-iid]');
  if (row) inspectIncident(row.dataset.iid);
};

function renderAuditTable() {
  const logs = state.auditLogs;
  const perPage = 15;
  const totalPages = Math.max(1, Math.ceil(logs.length / perPage));
  state.audPage = Math.min(Math.max(1, state.audPage), totalPages);
  const start = (state.audPage - 1) * perPage;
  const slice = logs.slice(start, start + perPage);

  const stDot = state.auditValid
    ? statusDot('status-ok', 'Verified')
    : statusDot('status-danger', 'Tampered');

  const audTb = $('audit-table');
  audTb.innerHTML = slice.length ? slice.map((l) => `
    <tr>
      <td>${fmtTimeCell(l.created_at)}</td>
      <td>${actorChip(l.actor)}</td>
      <td><span class="tag-chip">${esc(l.action)}</span></td>
      <td><span class="tag-cyan">${esc(l.target)}</span></td>
      <td>${stDot}</td>
      <td class="small muted"><span class="code-inline" style="background:transparent;padding:0;color:var(--muted)" title="${esc(l.detail || '-')}">${esc(l.detail || '-')}</span></td>
    </tr>
  `).join('') : '<tr><td colspan="6" class="muted">No audit entries yet.</td></tr>';

  $('aud-pager').innerHTML = renderPagerHtml(logs.length, state.audPage, totalPages, 'setAudPage');
}

function renderPagerHtml(total, page, totalPages, fnName) {
  if (!total) return '';
  return `
    <span class="small muted">Showing page ${page} of ${totalPages} (${total} total)</span>
    <div class="btn-row">
      <button class="btn btn-ghost small" ${page <= 1 ? 'disabled' : ''} data-tip="Go to previous page" onclick="${fnName}(${page - 1})">Prev</button>
      <button class="btn btn-ghost small" ${page >= totalPages ? 'disabled' : ''} data-tip="Go to next page" onclick="${fnName}(${page + 1})">Next</button>
    </div>
  `;
}

window.setIncPage = (p) => { state.incPage = p; renderIncidentsTable(); };
window.setAudPage = (p) => { state.audPage = p; renderAuditTable(); };

window.inspectIncident = (id) => {
  const inc = state.incidents.find((x) => x.id === id);
  if (!inc) return;
  $('imodal-title').textContent = `AI Patch Details: ${inc.generated_rule_id || inc.id}`;
  const fullTarget = `${inc.method || ''} ${inc.path || ''}${inc.query ? '?' + inc.query : ''}`;
  $('imodal-body').innerHTML = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <span class="pill ${inc.trigger_type === 'manual' ? 'pill-info' : 'pill-medium'}">${esc(inc.trigger_type)}</span>
      ${inc.response_status > 0 ? `<span class="pill ${inc.response_status >= 500 ? 'pill-critical' : 'pill-info'}">HTTP ${inc.response_status}</span>` : ''}
      <span class="small muted">${esc(inc.agent_name || inc.agent_id)} &bull; IP ${esc(inc.source_ip || '-')} &bull; ${fmtTime(inc.detected_at)}</span>
    </div>
    <div class="field-group">
      <label>Request Target</label>
      <div class="finding-path">${esc(fullTarget)}</div>
    </div>
    <div class="field-group">
      <label>AI Decision &amp; Generated Rule (${esc(inc.engine_used)})</label>
      <div class="finding-ai">
        <div><strong>Rule ID:</strong> <code>${esc(inc.generated_rule_id)}</code></div>
        <div style="margin-top:6px">${esc(inc.ai_summary)}</div>
      </div>
    </div>
    ${inc.user_agent ? `<div class="field-group"><label>User-Agent</label><div class="finding-path">${esc(inc.user_agent)}</div></div>` : ''}
    ${inc.body_sample ? `<div class="field-group"><label>Body Payload Sample</label><pre class="finding-path" style="margin:0;white-space:pre-wrap;max-height:180px;overflow:auto">${esc(inc.body_sample)}</pre></div>` : ''}
    ${inc.response_sample ? `<div class="field-group"><label>Response Anomaly Sample</label><pre class="finding-path" style="margin:0;white-space:pre-wrap;max-height:160px;overflow:auto">${esc(inc.response_sample)}</pre></div>` : ''}
    ${inc.correlated_file ? `<div class="field-group"><label>Correlated File Drop</label><div class="finding-path">${esc(inc.correlated_file)}</div></div>` : ''}
  `;
  $('modal-incident').classList.remove('hidden');
};

$('btn-kill-switch').onclick = async () => {
  const currentlyPaused = $('btn-kill-switch').dataset.paused === '1';
  await api('/api/hardening/kill-switch', { method: 'POST', body: JSON.stringify({ paused: !currentlyPaused }) });
  toast('Kill Switch Updated', !currentlyPaused ? 'All AI rules moved to safe SHADOW mode.' : 'AI rules enforcement restored.', 'info');
  loadHardening();
};

window.promoteRule = async (id, fromModal = false) => {
  await api(`/api/rules/${id}/promote`, { method: 'POST' });
  toast('Rule Promoted', 'Rule is now enforcing 403 block.', 'info');
  if (fromModal) $('modal-rule-detail').classList.add('hidden');
  loadHardening();
};

window.demoteRule = async (id, fromModal = false) => {
  await api(`/api/rules/${id}/demote`, { method: 'POST' });
  toast('Moved to Shadow', 'Rule now logs would-block events without blocking.', 'info');
  if (fromModal) $('modal-rule-detail').classList.add('hidden');
  loadHardening();
};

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
  $('modal-rule').classList.add('hidden');
  toast('Rule Deployed', 'Custom rule pushed to agent fleet.', 'info');
  loadHardening();
};

window.toggleRule = async (id, enabled, fromModal = false) => {
  await api(`/api/rules/${id}/toggle`, { method: 'POST', body: JSON.stringify({ enabled }) });
  if (fromModal) $('modal-rule-detail').classList.add('hidden');
  loadHardening();
};

window.deleteRule = async (id, fromModal = false) => {
  await api(`/api/rules/${id}`, { method: 'DELETE' });
  if (fromModal) $('modal-rule-detail').classList.add('hidden');
  loadHardening();
};

// Settings
async function loadSettings() {
  const s = await api('/api/settings');
  $('set-puburl').value = s.public_url || '';
  const allow = s.allowlist || { cidrs: [], path_prefixes: [] };
  $('set-allow-cidrs').value = (allow.cidrs || []).join(', ');
  $('set-allow-paths').value = (allow.path_prefixes || []).join(', ');
  $('set-provider').value = s.ai.provider || 'gemini';
  $('set-model').value = s.ai.model || '';
  $('set-baseurl').value = s.ai.base_url || '';
  $('set-apikey').value = '';
  $('set-budget').value = s.ai.daily_call_limit || 100;
  $('ai-usage-label').textContent = `(Used today: ${s.ai.calls_today || 0} / ${s.ai.daily_call_limit || 100})`;
  $('set-autoharden').checked = !!s.ai.auto_harden;
  $('set-autoenforce').checked = !!s.ai.auto_enforce_ai;
  $('key-status').textContent = s.ai.has_key ? `(Saved: ${s.ai.masked_key})` : '(Not configured)';
}

$('btn-save-settings').onclick = async () => {
  try {
    const cidrs = $('set-allow-cidrs').value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
    const paths = $('set-allow-paths').value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
    await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        public_url: $('set-puburl').value.trim(),
        allowlist: { cidrs, path_prefixes: paths },
        ai: {
          provider: $('set-provider').value,
          model: $('set-model').value.trim(),
          base_url: $('set-baseurl').value.trim(),
          api_key: $('set-apikey').value.trim(),
          daily_call_limit: parseInt($('set-budget').value || '100', 10),
          auto_harden: $('set-autoharden').checked,
          auto_analyze: true,
          auto_enforce_ai: $('set-autoenforce').checked,
        },
      }),
    });
    $('settings-msg').textContent = 'Configuration saved.';
    $('settings-msg').style.color = '#34d399';
    loadSettings();
  } catch (e) {
    $('settings-msg').textContent = e.message;
    $('settings-msg').style.color = '#f87171';
  }
};

$('btn-test-ai').onclick = async () => {
  $('settings-msg').textContent = 'Testing external AI connection...';
  $('settings-msg').style.color = '#8494ad';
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
    $('settings-msg').textContent = 'AI Connected: ' + res.reply;
    $('settings-msg').style.color = '#34d399';
  } catch (e) {
    $('settings-msg').textContent = 'Connection Failed: ' + e.message;
    $('settings-msg').style.color = '#f87171';
  }
};

// Notifications + SSE
async function loadNotifications() {
  const data = await api('/api/notifications');
  const list = data.notifications || [];
  state.notifications = list;
  renderNotifs(list);

  const seenId = localStorage.getItem('waffer_last_seen_notif') || '';
  if (list.length > 0 && seenId) {
    const idx = list.findIndex((n) => n.id === seenId);
    const unseen = idx === -1 ? list.length : idx;
    if (unseen > state.unreadNotifs) {
      state.unreadNotifs = unseen;
    }
  } else if (list.length > 0 && !seenId && state.unreadNotifs === 0) {
    state.unreadNotifs = Math.min(list.length, 9);
  }
  const badge = $('notif-badge');
  if (badge) {
    if (state.unreadNotifs > 0) {
      badge.textContent = state.unreadNotifs > 99 ? '99+' : String(state.unreadNotifs);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
  }
}

function markNotificationsSeen() {
  state.unreadNotifs = 0;
  $('notif-badge').classList.add('hidden');
  if (state.notifications && state.notifications.length > 0) {
    localStorage.setItem('waffer_last_seen_notif', state.notifications[0].id);
  }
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
  `).join('') : '<div class="notif-item muted">No notifications yet.</div>';
}

$('btn-notif').onclick = () => {
  $('notif-dropdown').classList.toggle('hidden');
  markNotificationsSeen();
};
$('btn-clear-notif').onclick = () => {
  markNotificationsSeen();
  $('notif-dropdown').classList.add('hidden');
};

function connectSSE() {
  if (state.sse) state.sse.close();
  const es = new EventSource('/api/events/stream');
  es.addEventListener('notification', (e) => {
    const n = JSON.parse(e.data);
    toast(n.title, n.message, n.severity);
    state.unreadNotifs++;
    $('notif-badge').textContent = state.unreadNotifs > 99 ? '99+' : String(state.unreadNotifs);
    $('notif-badge').classList.remove('hidden');
    loadNotifications();
    if (state.view === 'overview') loadOverview();
    if (state.view === 'findings' && state.selectedFindings.size === 0) loadFindings();
    if (state.view === 'traffic') loadTraffic();
    if (state.view === 'hardening') loadHardening();
  });
  state.sse = es;
}

// Floating hover tooltips (avoids overflow clipping in tables/modals)
(function initTooltips() {
  const tip = $('waffer-tip');
  let activeEl = null;

  function showTip(el) {
    const text = el.getAttribute('data-tip');
    if (!text) return;
    activeEl = el;
    tip.textContent = text;
    tip.classList.remove('hidden');
    const r = el.getBoundingClientRect();
    const tr = tip.getBoundingClientRect();
    let top = r.top - tr.height - 8;
    if (top < 8) top = r.bottom + 8;
    let left = r.left + r.width / 2 - tr.width / 2;
    left = Math.max(10, Math.min(window.innerWidth - tr.width - 10, left));
    tip.style.top = `${Math.round(top)}px`;
    tip.style.left = `${Math.round(left)}px`;
  }

  function hideTip() {
    activeEl = null;
    tip.classList.add('hidden');
  }

  document.addEventListener('mouseover', (e) => {
    const target = e.target.closest('[data-tip]');
    if (target) showTip(target);
    else if (activeEl) hideTip();
  });
  document.addEventListener('mouseout', (e) => {
    if (activeEl && (!e.relatedTarget || !activeEl.contains(e.relatedTarget))) hideTip();
  });
  document.addEventListener('click', hideTip);
  window.addEventListener('scroll', hideTip, true);
})();

document.querySelectorAll('.modal').forEach((m) => {
  m.addEventListener('click', (e) => {
    if (e.target === m) m.classList.add('hidden');
  });
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    document.querySelectorAll('.modal:not(.hidden)').forEach((m) => m.classList.add('hidden'));
  }
});

checkAuth();
