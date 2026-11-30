/**
 * AI-Kerberos-SOC  Frontend  v3.0  —  Next-Gen SOC Platform
 *
 * Pages:   Dashboard | Live Monitoring | Threat Intelligence |
 *          AI Detection Pipeline | Alert Center | Explainable AI | System Health
 *
 * API:     All data fetched from real backend (/api/*) — no hardcoded metrics.
 * Docs:    Backend Swagger UI is at /api/docs  (not /docs).
 */

'use strict';

// ═══════════════════════════════════════════════════════
// CONFIG  —  change API.base if backend is on a different host
// ═══════════════════════════════════════════════════════
const API = {
  base: '',                 // Same origin — FastAPI serves both
  POLL_INTERVAL: 8000,      // Live event poll (ms)
  REQUEST_TIMEOUT: 9000,
  DOCS_URL: '/api/docs',    // Actual Swagger UI path
};

const CHART_EVENT_PALETTE = [
  { background: 'rgba(103,188,197,0.68)', border: '#67bcc5' },
  { background: 'rgba(140,164,188,0.68)', border: '#8ca4bc' },
  { background: 'rgba(230,155,99,0.68)', border: '#e69b63' },
];

// ═══════════════════════════════════════════════════════
// STATE
// ═══════════════════════════════════════════════════════
const state = {
  currentPage: 'dashboard',
  health: null,
  stats: null,
  openAlertCount: 0,

  // Live stream
  livePaused: false,
  livePoller: null,
  lastEventId: 0,
  liveNewCount: 0,

  // Alerts
  alertsPage: 1,
  alertsFilter: { risk_level: '', status: 'open', search: '' },

  // Events
  eventsPage: 1,
  eventsFilter: { risk_level: '', is_live: '', search: '' },

  // Pipeline simulation
  pipelineRunning: false,
  pipelineTimer: null,
  pipelineStep: -1,

  // Terminal log lines
  terminalLines: [],
};

// ═══════════════════════════════════════════════════════
// ROUTER
// ═══════════════════════════════════════════════════════
const PAGE_LABELS = {
  dashboard:  'Security Dashboard',
  monitoring: 'Live Monitoring',
  analytics:  'Threat Intelligence',
  pipeline:   'AI Detection Pipeline',
  alerts:     'Alert Center',
  xai:        'Explainable AI',
  health:     'System Health',
};

const PAGES = {
  dashboard:  renderDashboard,
  monitoring: renderMonitoring,
  analytics:  renderAnalytics,
  pipeline:   renderPipeline,
  alerts:     renderAlerts,
  xai:        renderXAI,
  health:     renderHealth,
};

function navigate(page) {
  if (!PAGES[page]) return;
  state.currentPage = page;

  document.querySelectorAll('.nav-item').forEach(el => {
    el.classList.toggle('active', el.dataset.page === page);
  });

  // Stop live poller when leaving monitoring
  if (page !== 'monitoring' && state.livePoller) {
    clearInterval(state.livePoller);
    state.livePoller = null;
  }
  // Stop pipeline sim when leaving pipeline
  if (page !== 'pipeline' && state.pipelineTimer) {
    clearInterval(state.pipelineTimer);
    state.pipelineTimer = null;
    state.pipelineRunning = false;
  }

  closeDrawer();

  const headerLabel = document.getElementById('header-page-label');
  if (headerLabel) headerLabel.textContent = PAGE_LABELS[page] || '';

  const main = document.getElementById('main');
  main.innerHTML = `<div class="state-container"><div class="spinner-ring"></div></div>`;
  PAGES[page]();
}

// ═══════════════════════════════════════════════════════
// API CLIENT
// ═══════════════════════════════════════════════════════
async function api(path, options = {}) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), API.REQUEST_TIMEOUT);
  try {
    const resp = await fetch(API.base + path, {
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      ...options,
    });
    clearTimeout(id);
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ detail: resp.statusText }));
      throw new Error(err.detail || `HTTP ${resp.status}`);
    }
    return await resp.json();
  } catch (e) {
    clearTimeout(id);
    throw e;
  }
}
const get  = path => api(path);
const post = (path, data) => api(path, { method: 'POST', body: JSON.stringify(data) });
const put  = (path, data) => api(path, { method: 'PUT',  body: JSON.stringify(data) });

// ═══════════════════════════════════════════════════════
// CHART REGISTRY
// ═══════════════════════════════════════════════════════
const charts = {};
function destroyChart(id) {
  if (charts[id]) { charts[id].destroy(); delete charts[id]; }
}
function makeChart(id, config) {
  destroyChart(id);
  const ctx = document.getElementById(id);
  if (!ctx) return null;
  charts[id] = new Chart(ctx, config);
  return charts[id];
}

function applyChartDefaults() {
  Chart.defaults.color = '#aab7bf';
  Chart.defaults.borderColor = 'rgba(187,204,215,0.12)';
  Chart.defaults.font.family = "'IBM Plex Sans', sans-serif";
  Chart.defaults.font.size = 11;
  Chart.defaults.scale.ticks.color = '#aab7bf';
  Chart.defaults.scale.ticks.font = { family: "'IBM Plex Sans', sans-serif", size: 10 };
  Chart.defaults.scale.grid.color = 'rgba(187,204,215,0.08)';
  Chart.defaults.plugins.legend.labels.padding = 16;
  Chart.defaults.plugins.legend.labels.color = '#aab7bf';
  Chart.defaults.plugins.legend.labels.font = { family: "'IBM Plex Sans', sans-serif", size: 11 };
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.pointStyleWidth = 8;
  Chart.defaults.plugins.tooltip.backgroundColor = '#1b2832';
  Chart.defaults.plugins.tooltip.titleColor = '#edf2f5';
  Chart.defaults.plugins.tooltip.bodyColor = '#c4cfd6';
  Chart.defaults.plugins.tooltip.borderColor = 'rgba(187,204,215,0.2)';
  Chart.defaults.plugins.tooltip.borderWidth = 1;
  Chart.defaults.plugins.tooltip.padding = 10;
  Chart.defaults.plugins.tooltip.cornerRadius = 5;
  Chart.defaults.plugins.tooltip.titleFont = { family: "'IBM Plex Sans', sans-serif", size: 12, weight: '600' };
  Chart.defaults.plugins.tooltip.bodyFont = { family: "'IBM Plex Sans', sans-serif", size: 11 };
}

// ═══════════════════════════════════════════════════════
// UTILITIES
// ═══════════════════════════════════════════════════════
function riskColor(level) {
  return { CRITICAL: '#ee7075', HIGH: '#e69b63', MEDIUM: '#d7bd69', LOW: '#76bd91' }[level] || '#82919d';
}
function riskBg(level) {
  return {
    CRITICAL: 'rgba(238,112,117,0.15)', HIGH: 'rgba(230,155,99,0.15)',
    MEDIUM: 'rgba(215,189,105,0.15)',   LOW:  'rgba(118,189,145,0.12)',
  }[level] || 'rgba(130,145,157,0.1)';
}
function badge(level, text) {
  return `<span class="badge ${level}">${text || level}</span>`;
}
function num(v) { return v == null ? '—' : Number(v).toLocaleString(); }
function pct(v) { return v == null ? '—' : (Number(v) * 100).toFixed(1) + '%'; }
function scoreStr(v) { return v == null ? '—' : Number(v).toFixed(1); }
function timeAgo(ts) {
  if (!ts) return '—';
  const d = new Date(ts);
  if (isNaN(d)) return ts;
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 60)    return `${Math.round(diff)}s ago`;
  if (diff < 3600)  return `${Math.round(diff/60)}m ago`;
  if (diff < 86400) return `${Math.round(diff/3600)}h ago`;
  return d.toLocaleDateString();
}
function formatTS(ts) {
  if (!ts) return '—';
  const d = new Date(ts);
  if (isNaN(d)) return ts;
  return d.toLocaleString();
}
function esc(s) {
  if (s == null) return '';
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
function eventTypeName(et) {
  return { 4768: '4768 · TGT-REQ', 4769: '4769 · ST-REQ', 4771: '4771 · PRE-AUTH-FAIL' }[et] || String(et);
}
function eventTypeShort(et) {
  return { 4768: 'TGT-REQ', 4769: 'ST-REQ', 4771: 'PRE-AUTH' }[et] || String(et);
}

// Animated counter
function animateCounter(el, target, duration = 600) {
  const start = 0;
  const startTime = performance.now();
  const update = now => {
    const elapsed = now - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(start + (target - start) * eased).toLocaleString();
    if (progress < 1) requestAnimationFrame(update);
  };
  requestAnimationFrame(update);
}

// Toast notifications
function toast(msg, type = 'info') {
  const icons = { info: 'ℹ️', success: '✅', error: '🚨', warning: '⚠️' };
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.innerHTML = `<span class="toast-icon">${icons[type]||'•'}</span><span class="toast-msg">${esc(msg)}</span>`;
  document.getElementById('toast-container').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transform = 'translateX(20px)'; el.style.transition = '0.25s'; setTimeout(() => el.remove(), 260); }, 4000);
}

// ═══════════════════════════════════════════════════════
// PARTICLES
// ═══════════════════════════════════════════════════════
function initParticles() {
  const container = document.getElementById('bg-particles');
  if (!container) return;
  const count = 18;
  for (let i = 0; i < count; i++) {
    const p = document.createElement('div');
    p.className = 'particle';
    const left = Math.random() * 100;
    const duration = 15 + Math.random() * 20;
    const delay = Math.random() * 15;
    const drift = (Math.random() - 0.5) * 100;
    p.style.cssText = `left:${left}%;--drift:${drift}px;animation-duration:${duration}s;animation-delay:-${delay}s;`;
    if (Math.random() > 0.5) p.style.background = 'rgba(139,92,246,0.7)';
    container.appendChild(p);
  }
}

// ═══════════════════════════════════════════════════════
// HEADER CLOCK
// ═══════════════════════════════════════════════════════
function startClock() {
  function tick() {
    const cl = document.getElementById('clock');
    const cd = document.getElementById('clock-date');
    const now = new Date();
    if (cl) cl.textContent = now.toLocaleTimeString([], { hour12: false });
    if (cd) cd.textContent = now.toLocaleDateString([], { weekday:'short', month:'short', day:'numeric' });
  }
  tick();
  setInterval(tick, 1000);
}

// ═══════════════════════════════════════════════════════
// HEADER STATUS  —  polls /api/health
// ═══════════════════════════════════════════════════════
async function refreshHeaderStatus() {
  try {
    const h = await get('/api/health');
    state.health = h;

    // Update sidebar status bar
    const ssb = document.getElementById('ssb-dot');
    const ssbLabel = document.getElementById('ssb-label');
    if (ssb) { ssb.className = 'ssb-dot online pulse'; }
    if (ssbLabel) ssbLabel.textContent = `API Online · v${h.version}`;

    // Pills
    const setP = (id, ok, label) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.className = `status-pill ${ok ? 'online' : 'offline'}`;
      el.innerHTML = `<span class="status-dot ${ok ? 'pulse' : ''}"></span><span>${label}</span>`;
    };
    setP('pill-api', true, 'API');
    setP('pill-db', h.database_ok, `DB`);
    setP('pill-ml', h.ml_available, `ML ${h.ml_available ? 'READY' : 'RULE'}`);

    // Open alert badge
    const stats = await get('/api/statistics');
    state.stats = stats;
    state.openAlertCount = stats.open_alerts || 0;
    const badgeEl = document.getElementById('nav-alert-badge');
    if (badgeEl) {
      badgeEl.textContent = state.openAlertCount;
      badgeEl.style.display = state.openAlertCount > 0 ? 'flex' : 'none';
    }
  } catch {
    ['pill-api','pill-db','pill-ml'].forEach(id => {
      const el = document.getElementById(id);
      if (el) {
        const labels = { 'pill-api': 'API', 'pill-db': 'DB', 'pill-ml': 'ML' };
        el.className = 'status-pill offline';
        el.innerHTML = `<span class="status-dot"></span><span>${labels[id] || id.split('-')[1].toUpperCase()} ERR</span>`;
      }
    });
    const ssb = document.getElementById('ssb-dot');
    const ssbLabel = document.getElementById('ssb-label');
    if (ssb) ssb.className = 'ssb-dot offline';
    if (ssbLabel) ssbLabel.textContent = 'Backend Offline';
  }
}

// ═══════════════════════════════════════════════════════
// DETAIL DRAWER
// ═══════════════════════════════════════════════════════
function openDrawer(html, title = 'Detail') {
  const drawer = document.getElementById('detail-drawer');
  const overlay = document.getElementById('drawer-overlay');
  document.querySelector('.drawer-title').textContent = title;
  document.querySelector('.drawer-body').innerHTML = html;
  drawer.classList.add('open');
  if (overlay) { overlay.style.opacity = '1'; overlay.style.pointerEvents = 'auto'; }
}
function closeDrawer() {
  const drawer = document.getElementById('detail-drawer');
  const overlay = document.getElementById('drawer-overlay');
  drawer.classList.remove('open');
  if (overlay) { overlay.style.opacity = '0'; overlay.style.pointerEvents = 'none'; }
}

// ═══════════════════════════════════════════════════════
// PAGE: SECURITY DASHBOARD
// ═══════════════════════════════════════════════════════
async function renderDashboard() {
  const main = document.getElementById('main');
  main.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Security Command Center</div>
        <div class="page-subtitle">Real-time overview — data fetched live from the backend API</div>
      </div>
      <div class="page-actions">
        <a href="${API.DOCS_URL}" target="_blank" class="btn btn-ghost btn-sm">📄 API Docs</a>
        <button class="btn btn-secondary btn-sm" onclick="renderDashboard()">↻ Refresh</button>
      </div>
    </div>

    <div class="metric-grid" id="kpi-grid">
      ${['A','B','C','D','E','F'].map(() => `
        <div class="metric-card">
          <div class="metric-label"><div class="spinner" style="width:14px;height:14px;border-width:1.5px;"></div></div>
          <div class="metric-value" style="font-size:28px;color:var(--text-muted);">—</div>
        </div>`).join('')}
    </div>

    <div class="grid-2-1" style="margin-bottom:16px;">
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">📈</span>Risk Level Distribution (All Events)</div>
        <div class="chart-container"><canvas id="chart-risk-dist"></canvas></div>
      </div>
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">🔢</span>Event Type Breakdown</div>
        <div class="chart-container"><canvas id="chart-event-types"></canvas></div>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom:16px;">
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">🚨</span>Recent Open Alerts</div>
        <div id="dash-recent-alerts"><div class="state-container"><div class="spinner"></div></div></div>
      </div>
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">📡</span>Latest Events
          <span class="badge live" style="margin-left:auto;font-size:9px;">LIVE FEED</span>
        </div>
        <div id="dash-recent-events"><div class="state-container"><div class="spinner"></div></div></div>
      </div>
    </div>

    <div class="sim-notice">
      ⚠️ <strong>SIMULATION NOTICE</strong> — All data is generated from a synthetic Kerberos-style dataset for demonstration purposes.
      This system does not monitor real corporate networks or live Kerberos deployments.
      API Swagger UI: <a href="${API.DOCS_URL}" target="_blank" style="color:var(--violet-light);font-weight:600;">${API.DOCS_URL}</a>
    </div>`;

  try {
    const [stats, alerts, events] = await Promise.all([
      get('/api/statistics'),
      get('/api/alerts?page_size=8&status=open'),
      get('/api/events/recent?limit=8'),
    ]);
    if (state.currentPage !== 'dashboard') return;
    state.stats = stats;

    // ── KPI Cards ──────────────────────────────────────────
    const kpiDefs = [
      { key: 'total_events',    label: 'Total Events',       val: stats.total_events,    cls: 'cyan',     sub: 'All ingested security events' },
      { key: 'total_alerts',    label: 'Total Alerts',       val: stats.total_alerts,    cls: 'violet',   sub: 'Generated security alerts' },
      { key: 'critical_alerts', label: 'Critical',           val: stats.critical_alerts, cls: 'critical', sub: 'Risk score ≥ 80 (RF+IF+Rules)' },
      { key: 'high_alerts',     label: 'High Risk',          val: stats.high_alerts,     cls: 'high',     sub: 'Risk score ≥ 60' },
      { key: 'open_alerts',     label: 'Open Alerts',        val: stats.open_alerts,     cls: 'critical', sub: 'Requires analyst attention' },
      { key: 'live_events',     label: 'Live Ingested',      val: stats.live_events,     cls: 'blue',     sub: 'From live event simulator' },
    ];

    const grid = document.getElementById('kpi-grid');
    grid.innerHTML = kpiDefs.map(d => `
      <div class="metric-card ${d.cls}">
        <div class="metric-label">${d.label}</div>
        <div class="metric-value" data-target="${d.val}">0</div>
        <div class="metric-sub">${d.sub}</div>
      </div>`).join('');

    // Animate all counters
    grid.querySelectorAll('.metric-value[data-target]').forEach(el => {
      animateCounter(el, parseInt(el.dataset.target || '0'), 700);
    });

    // ── Risk Distribution Chart ─────────────────────────────
    const riskData = stats.risk_distribution || [];
    const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
    const sorted = ORDER.map(lv => {
      const f = riskData.find(r => r.level === lv);
      return f ? f.count : 0;
    });
    makeChart('chart-risk-dist', {
      type: 'bar',
      data: {
        labels: ORDER,
        datasets: [{
          data: sorted,
          backgroundColor: ORDER.map(riskBg),
          borderColor: ORDER.map(riskColor),
          borderWidth: 1.5,
          borderRadius: 8,
          borderSkipped: false,
        }]
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false },
          tooltip: { callbacks: { label: ctx => `  ${num(ctx.parsed.y)} events` } }
        },
        scales: {
          x: { grid: { display: false }, ticks: { color: '#aab7bf', font: { weight: '600' } } },
          y: { grid: { color: 'rgba(187,204,215,0.08)' }, ticks: { color: '#aab7bf' } }
        },
        animation: { duration: 800, easing: 'easeOutQuart' }
      }
    });

    // ── Event Type Pie ──────────────────────────────────────
    const etData = stats.event_type_distribution || [];
    makeChart('chart-event-types', {
      type: 'doughnut',
      data: {
        labels: etData.map(r => eventTypeShort(r.event_type)),
        datasets: [{
          data: etData.map(r => r.count),
          backgroundColor: CHART_EVENT_PALETTE.map(color => color.background),
          borderColor: CHART_EVENT_PALETTE.map(color => color.border),
          borderWidth: 1.5,
          hoverOffset: 8,
        }]
      },
      options: {
        responsive: true, maintainAspectRatio: false, cutout: '65%',
        plugins: {
          legend: { position: 'bottom', labels: { color: '#aab7bf', padding: 12, font: { family: "'IBM Plex Sans', sans-serif", size: 11 }, usePointStyle: true, pointStyleWidth: 8 } },
          tooltip: { callbacks: { label: ctx => `  ${eventTypeName(etData[ctx.dataIndex]?.event_type)}: ${num(ctx.parsed)}` } }
        },
        animation: { animateRotate: true, duration: 800, easing: 'easeOutQuart' }
      }
    });

    // ── Recent Open Alerts ──────────────────────────────────
    const alertList = (alerts.alerts || []).slice(0, 6);
    document.getElementById('dash-recent-alerts').innerHTML = alertList.length
      ? `<div class="event-feed">
          ${alertList.map(a => `
            <div class="feed-item" onclick="showAlertDetail('${esc(a.alert_id)}')">
              <div class="feed-severity-bar ${a.risk_level}"></div>
              <div class="feed-content">
                <div class="feed-row1">
                  ${badge(a.risk_level)}
                  <span class="feed-event-type">${eventTypeName(a.event_type)}</span>
                  <span class="feed-time">${timeAgo(a.timestamp)}</span>
                </div>
                <div class="feed-detail">${esc(a.username || '—')} · ${esc((a.alert_reasons||'').split(';')[0])}</div>
              </div>
              <div class="feed-score ${a.risk_level}">${scoreStr(a.risk_score)}</div>
            </div>`).join('')}
        </div>
        <div style="margin-top:12px;">
          <button class="btn btn-ghost btn-sm" onclick="navigate('alerts')">View all ${num(stats.open_alerts)} open alerts →</button>
        </div>`
      : `<div class="state-container"><div class="state-icon">✅</div><div class="state-title">No open alerts</div></div>`;

    // ── Recent Live Events ──────────────────────────────────
    const evList = (events.events || []).slice(0, 6);
    document.getElementById('dash-recent-events').innerHTML = evList.length
      ? `<div class="event-feed">
          ${evList.map(e => `
            <div class="feed-item" onclick="showEventDetail(${e.event_id})">
              <div class="feed-severity-bar ${e.final_risk_level}"></div>
              <div class="feed-content">
                <div class="feed-row1">
                  ${badge(e.final_risk_level)}
                  <span class="feed-event-type">${eventTypeName(e.event_type)}</span>
                  ${e.is_live ? badge('live','LIVE') : badge('hist','HIST')}
                  <span class="feed-time">${timeAgo(e.timestamp)}</span>
                </div>
                <div class="feed-detail">${esc(e.username)} @ ${esc(e.device_id)} — ${esc((e.alert_reasons||'').split(';')[0])}</div>
              </div>
              <div class="feed-score ${e.final_risk_level}">${scoreStr(e.final_risk_score)}</div>
            </div>`).join('')}
        </div>
        <div style="margin-top:12px;">
          <button class="btn btn-ghost btn-sm" onclick="navigate('monitoring')">Go to Live Monitoring →</button>
        </div>`
      : `<div class="state-container"><div class="state-icon">📡</div><div class="state-title">No events yet</div></div>`;

  } catch (e) {
    if (state.currentPage !== 'dashboard') return;
    document.getElementById('kpi-grid').innerHTML = '';
    document.getElementById('main').innerHTML += `
      <div class="state-container">
        <div class="state-icon">⚠️</div>
        <div class="state-title">Backend unreachable</div>
        <div class="state-detail">${esc(e.message)}</div>
        <button class="btn btn-secondary" style="margin-top:16px;" onclick="renderDashboard()">Retry</button>
      </div>`;
  }
}

// ═══════════════════════════════════════════════════════
// PAGE: LIVE MONITORING  (replaces old Events page)
// ═══════════════════════════════════════════════════════
async function renderMonitoring() {
  const main = document.getElementById('main');
  main.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Live Security Monitoring</div>
        <div class="page-subtitle">Real-time Kerberos authentication event stream — auto-polls every ${API.POLL_INTERVAL/1000}s</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-secondary btn-sm" id="btn-pause" onclick="toggleLivePause()">⏸ Pause</button>
        <span id="live-indicator" style="display:flex;align-items:center;gap:6px;font-size:11px;color:#22c55e;">
          <span class="status-dot pulse" style="background:#22c55e;"></span> LIVE
        </span>
      </div>
    </div>

    <div class="filter-row">
      <input type="text" id="ev-search" placeholder="Search username, device, reason…" style="flex:1;min-width:180px;">
      <select id="ev-risk">
        <option value="">All Risk Levels</option>
        <option value="CRITICAL">Critical</option>
        <option value="HIGH">High</option>
        <option value="MEDIUM">Medium</option>
        <option value="LOW">Low</option>
      </select>
      <select id="ev-source">
        <option value="">All Sources</option>
        <option value="1">Live Only</option>
        <option value="0">Historical Only</option>
      </select>
      <button class="btn btn-secondary btn-sm" onclick="applyEventFilters()">Apply</button>
    </div>

    <div class="grid-2-1">
      <div class="panel" style="padding:0;overflow:hidden;">
        <div style="display:flex;align-items:center;justify-content:space-between;padding:14px 16px;border-bottom:1px solid var(--border);">
          <div class="panel-title" style="margin:0;">Events <span id="event-count" style="color:var(--text-muted);font-weight:400;">(loading…)</span></div>
        </div>
        <div style="padding:12px 16px;" id="event-table-wrap">
          <div class="state-container"><div class="spinner"></div></div>
        </div>
        <div style="padding:8px 16px;border-top:1px solid var(--border);" id="event-pagination"></div>
      </div>
      <div class="panel">
        <div class="panel-title">
          <span class="panel-title-icon">⚡</span>Live Feed
          <span id="live-new-badge" style="display:none;" class="badge live">+0 new</span>
        </div>
        <div id="live-feed" class="event-feed">
          <div class="state-container"><div class="spinner"></div></div>
        </div>
      </div>
    </div>`;

  document.getElementById('ev-search').value  = state.eventsFilter.search;
  document.getElementById('ev-risk').value     = state.eventsFilter.risk_level;
  document.getElementById('ev-source').value   = state.eventsFilter.is_live;

  await loadEventsTable();
  await loadLiveFeed();
  startLivePoller();
}

async function loadEventsTable() {
  const { search, risk_level: riskLevel, is_live: isLiveF } = state.eventsFilter;
  const page = state.eventsPage;

  let url = `/api/events?page=${page}&page_size=20&order_by=event_id&order_dir=desc`;
  if (search)    url += `&search=${encodeURIComponent(search)}`;
  if (riskLevel) url += `&risk_level=${riskLevel}`;
  if (isLiveF !== '')   url += `&is_live=${isLiveF}`;

  const wrap = document.getElementById('event-table-wrap');
  if (!wrap) return;
  wrap.innerHTML = `<div class="state-container"><div class="spinner"></div></div>`;

  try {
    const data = await get(url);
    const events = data.events || [];
    const countEl = document.getElementById('event-count');
    if (countEl) countEl.textContent = `(${num(data.total)} total)`;

    if (!events.length) {
      wrap.innerHTML = `<div class="state-container"><div class="state-icon">📭</div><div class="state-title">No events match filters</div></div>`;
      return;
    }

    wrap.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead><tr>
            <th>ID</th><th>Time</th><th>Type</th><th>Risk</th><th>Score</th>
            <th>User</th><th>Pre-Auth Fail</th><th>Data (MB)</th><th>Src</th>
          </tr></thead>
          <tbody>
            ${events.map(e => `
              <tr onclick="showEventDetail(${e.event_id})" id="ev-row-${e.event_id}">
                <td class="primary" style="font-family:var(--font-mono);">#${e.event_id}</td>
                <td>${timeAgo(e.timestamp)}</td>
                <td style="font-family:var(--font-mono);font-size:11px;">${eventTypeShort(e.event_type)}</td>
                <td>${badge(e.final_risk_level)}</td>
                <td class="primary" style="font-family:var(--font-mono);">${scoreStr(e.final_risk_score)}</td>
                <td>${esc(e.username || '—')}</td>
                <td style="text-align:center;">${num(e.preauth_failures)}</td>
                <td style="text-align:right;">${num(e.data_transfer_mb)}</td>
                <td>${e.is_live ? badge('live','LIVE') : badge('hist','HIST')}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>`;

    // Pagination
    const pag = document.getElementById('event-pagination');
    if (data.pages > 1 && pag) {
      pag.innerHTML = `
        <div class="pagination">
          <span class="pagination-info">Page ${page} of ${data.pages}</span>
          ${page > 1 ? `<button class="page-btn" onclick="gotoEventPage(${page-1})">‹</button>` : ''}
          ${Array.from({length: Math.min(data.pages, 7)}, (_, i) => {
            const p = i + Math.max(1, page - 3);
            if (p > data.pages) return '';
            return `<button class="page-btn ${p===page?'active':''}" onclick="gotoEventPage(${p})">${p}</button>`;
          }).join('')}
          ${page < data.pages ? `<button class="page-btn" onclick="gotoEventPage(${page+1})">›</button>` : ''}
        </div>`;
    } else if (pag) pag.innerHTML = '';

  } catch (e) {
    if (wrap) wrap.innerHTML = `<div class="state-container"><div class="state-icon">⚠️</div><div class="state-title">${esc(e.message)}</div></div>`;
  }
}

async function loadLiveFeed() {
  const feed = document.getElementById('live-feed');
  if (!feed) return;
  try {
    const data = await get('/api/events/recent?limit=15');
    const events = data.events || [];
    if (!events.length) {
      feed.innerHTML = `<div class="state-container"><div class="state-icon">📡</div><div class="state-title">Waiting for events…</div><div class="state-detail">Use POST /api/live-event or /live-event to inject events.</div></div>`;
      return;
    }
    if (events.length) state.lastEventId = Math.max(state.lastEventId, events[0].event_id);
    feed.innerHTML = events.map(e => feedItemHtml(e)).join('');
  } catch {}
}

function feedItemHtml(e, isNew = false) {
  return `
    <div class="feed-item ${isNew ? 'new-item' : ''}" onclick="showEventDetail(${e.event_id})">
      <div class="feed-severity-bar ${e.final_risk_level}"></div>
      <div class="feed-content">
        <div class="feed-row1">
          ${badge(e.final_risk_level)}
          <span class="feed-event-type">${eventTypeShort(e.event_type)}</span>
          ${e.is_live ? badge('live','LIVE') : ''}
          <span class="feed-time">${isNew ? 'just now' : timeAgo(e.timestamp)}</span>
        </div>
        <div class="feed-detail">${esc(e.username)} @ ${esc(e.device_id)} — ${esc((e.alert_reasons||'').split(';')[0])}</div>
      </div>
      <div class="feed-score ${e.final_risk_level}">${scoreStr(e.final_risk_score)}</div>
    </div>`;
}

function startLivePoller() {
  if (state.livePoller) clearInterval(state.livePoller);
  state.livePoller = setInterval(async () => {
    if (state.livePaused) return;
    if (state.currentPage !== 'monitoring') {
      clearInterval(state.livePoller);
      state.livePoller = null;
      return;
    }
    try {
      const data = await get('/api/events/recent?limit=15');
      const events = data.events || [];
      if (!events.length) return;
      const newEvents = events.filter(e => e.event_id > state.lastEventId);
      if (!newEvents.length) return;

      state.liveNewCount += newEvents.length;
      state.lastEventId = events[0].event_id;

      const badgeEl = document.getElementById('live-new-badge');
      if (badgeEl) { badgeEl.textContent = `+${state.liveNewCount} new`; badgeEl.style.display = 'inline-flex'; }

      const feed = document.getElementById('live-feed');
      if (feed) {
        feed.insertAdjacentHTML('afterbegin', newEvents.map(e => feedItemHtml(e, true)).join(''));
        while (feed.children.length > 20) feed.lastChild.remove();
      }

      await loadEventsTable();
      newEvents.forEach(e => {
        const row = document.getElementById(`ev-row-${e.event_id}`);
        if (row) row.classList.add('new-event');
      });

      if (newEvents.some(e => e.final_risk_level === 'CRITICAL')) {
        toast(`🚨 Critical threat detected! Event #${newEvents[0].event_id}`, 'error');
        addTerminalLine('ALERT ENGINE', `Critical event #${newEvents[0].event_id} — user: ${newEvents[0].username}`, 'WARNING');
      }
    } catch {}
  }, API.POLL_INTERVAL);
}

function toggleLivePause() {
  state.livePaused = !state.livePaused;
  const btn = document.getElementById('btn-pause');
  const ind = document.getElementById('live-indicator');
  if (btn) btn.textContent = state.livePaused ? '▶ Resume' : '⏸ Pause';
  if (ind) {
    ind.innerHTML = state.livePaused
      ? `<span class="status-dot" style="background:#eab308;"></span><span style="color:#eab308;">PAUSED</span>`
      : `<span class="status-dot pulse" style="background:#22c55e;"></span><span style="color:#22c55e;">LIVE</span>`;
  }
}

function applyEventFilters() {
  state.eventsPage = 1;
  state.liveNewCount = 0;
  state.eventsFilter.search     = document.getElementById('ev-search').value.trim();
  state.eventsFilter.risk_level = document.getElementById('ev-risk').value;
  state.eventsFilter.is_live    = document.getElementById('ev-source').value;
  loadEventsTable();
}
function gotoEventPage(p) { state.eventsPage = p; loadEventsTable(); }

// ═══════════════════════════════════════════════════════
// PAGE: THREAT ANALYTICS
// ═══════════════════════════════════════════════════════
async function renderAnalytics() {
  const main = document.getElementById('main');
  main.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Threat Intelligence &amp; Analytics</div>
        <div class="page-subtitle">Risk distribution, behavioral trends, ML feature importance, and event analysis</div>
      </div>
      <div class="page-actions"><button class="btn btn-secondary btn-sm" onclick="renderAnalytics()">↻ Refresh</button></div>
    </div>

    <div class="metric-grid" id="analytics-kpis"></div>

    <div class="grid-2" style="margin-bottom:16px;">
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">🎯</span>Alert Risk Distribution</div>
        <div class="chart-container"><canvas id="chart-alert-dist"></canvas></div>
      </div>
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">🔢</span>Event Type Volume</div>
        <div class="chart-container"><canvas id="chart-et-bar"></canvas></div>
      </div>
    </div>

    <div class="panel" style="margin-bottom:16px;">
      <div class="panel-title"><span class="panel-title-icon">📈</span>Risk Score Distribution (Event Population)</div>
      <div class="chart-container tall"><canvas id="chart-score-hist"></canvas></div>
    </div>

    <div class="grid-2" style="margin-bottom:16px;">
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">🧠</span>Top SHAP Feature Importance (Random Forest — Global)</div>
        <div id="shap-bars"><div class="state-container"><div class="spinner"></div></div></div>
      </div>
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">⚠️</span>Behavioral Risk Indicator Distribution</div>
        <div class="chart-container"><canvas id="chart-bri"></canvas></div>
      </div>
    </div>

    <div class="panel" style="background:rgba(0,212,255,0.025);">
      <div class="panel-title"><span class="panel-title-icon">ℹ️</span>Detection Algorithm Notes</div>
      <div style="font-size:12px;color:var(--text-secondary);line-height:2;" id="analytics-notes">Loading…</div>
    </div>`;

  try {
    const [stats, modelInfo, events] = await Promise.all([
      get('/api/statistics'),
      get('/api/model-info'),
      get('/api/events?page_size=500&order_by=event_id&order_dir=asc'),
    ]);

    // KPI mini cards
    const m = stats;
    const kpis = [
      { label: 'Total Events',     val: m.total_events,    cls: 'cyan' },
      { label: 'Critical Alerts',  val: m.critical_alerts, cls: 'critical' },
      { label: 'High Alerts',      val: m.high_alerts,     cls: 'high' },
      { label: 'Medium Events',    val: m.medium_events,   cls: 'medium' },
      { label: 'Low Events',       val: m.low_events,      cls: 'low' },
      { label: 'Open Alerts',      val: m.open_alerts,     cls: 'violet' },
    ];
    const kpiEl = document.getElementById('analytics-kpis');
    kpiEl.innerHTML = kpis.map(d => `
      <div class="metric-card ${d.cls}">
        <div class="metric-label">${d.label}</div>
        <div class="metric-value" data-target="${d.val}">0</div>
      </div>`).join('');
    kpiEl.querySelectorAll('.metric-value[data-target]').forEach(el => {
      animateCounter(el, parseInt(el.dataset.target || '0'), 700);
    });

    // Alert risk dist
    const alertDist = stats.alert_risk_distribution || [];
    makeChart('chart-alert-dist', {
      type: 'bar',
      data: {
        labels: alertDist.map(r => r.level),
        datasets: [{
          label: 'Alerts',
          data: alertDist.map(r => r.count),
          backgroundColor: alertDist.map(r => riskBg(r.level)),
          borderColor: alertDist.map(r => riskColor(r.level)),
          borderWidth: 1.5, borderRadius: 8, borderSkipped: false,
        }]
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { font: { weight: '600' } } },
          y: { grid: { color: 'rgba(187,204,215,0.08)' } }
        },
        animation: { duration: 700, easing: 'easeOutQuart' }
      }
    });

    // Event type bar
    const etDist = stats.event_type_distribution || [];
    makeChart('chart-et-bar', {
      type: 'bar',
      data: {
        labels: etDist.map(r => `${eventTypeShort(r.event_type)}`),
        datasets: [{
          label: 'Events',
          data: etDist.map(r => r.count),
          backgroundColor: CHART_EVENT_PALETTE.map(color => color.background),
          borderColor: CHART_EVENT_PALETTE.map(color => color.border),
          borderWidth: 1, borderRadius: 8, borderSkipped: false,
        }]
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { font: { weight: '600' } } },
          y: { grid: { color: 'rgba(187,204,215,0.08)' } }
        },
        animation: { duration: 700, easing: 'easeOutQuart' }
      }
    });

    // Risk score histogram
    const eventList = events.events || [];
    const scores = eventList.map(e => e.final_risk_score).filter(s => s != null);
    const buckets = Array(10).fill(0);
    scores.forEach(s => { const b = Math.min(Math.floor(s/10), 9); buckets[b]++; });
    const bucketLabels = ['0–10','10–20','20–30','30–40','40–50','50–60','60–70','70–80','80–90','90–100'];
    const bucketColors = buckets.map((_, i) => {
      if (i >= 8) return 'rgba(238,112,117,0.75)';
      if (i >= 6) return 'rgba(230,155,99,0.75)';
      if (i >= 3) return 'rgba(215,189,105,0.75)';
      return 'rgba(118,189,145,0.65)';
    });
    makeChart('chart-score-hist', {
      type: 'bar',
      data: { labels: bucketLabels, datasets: [{ label: 'Events', data: buckets, backgroundColor: bucketColors, borderRadius: 6, borderSkipped: false }] },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: { callbacks: { title: ctx => `Risk Score ${ctx[0].label}` } }
        },
        scales: {
          x: { grid: { display: false }, title: { display: true, text: 'Risk Score Range', color: '#82919d', font: { family: "'IBM Plex Sans', sans-serif", size: 10 } } },
          y: { grid: { color: 'rgba(187,204,215,0.08)' }, title: { display: true, text: 'Number of Events', color: '#82919d', font: { size: 10 } } }
        },
        animation: { duration: 800, easing: 'easeOutQuart' }
      }
    });

    // BRI chart
    const briCounts = {};
    eventList.forEach(e => { const b = e.behavioral_risk_indicator ?? 0; briCounts[b] = (briCounts[b]||0)+1; });
    const briLabels = Object.keys(briCounts).sort((a,b) => +a-+b);
    makeChart('chart-bri', {
      type: 'bar',
      data: {
        labels: briLabels.map(l => `BRI=${l}`),
        datasets: [{
          data: briLabels.map(l => briCounts[l]),
          backgroundColor: briLabels.map(l => riskBg(+l>=3?'CRITICAL':+l>=2?'HIGH':+l>=1?'MEDIUM':'LOW')),
          borderRadius: 6, borderSkipped: false,
        }]
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: { callbacks: { title: ctx => `Behavioral Risk Indicator = ${ctx[0].label.replace('BRI=','')}` } }
        },
        scales: {
          x: { grid: { display: false } },
          y: { grid: { color: 'rgba(187,204,215,0.08)' } }
        },
        animation: { duration: 700 }
      }
    });

    // SHAP importance bars
    const fi = (modelInfo.global_feature_importance || []).filter(f => f.importance > 0);
    const maxImp = fi.length ? fi[0].importance : 1;
    document.getElementById('shap-bars').innerHTML = fi.length
      ? fi.map(f => `
          <div class="importance-bar-row">
            <div class="importance-label" title="${esc(f.label)}">${esc(f.label)}</div>
            <div class="importance-track">
              <div class="importance-fill" style="width:${(f.importance/maxImp*100).toFixed(1)}%"></div>
            </div>
            <div class="importance-val">${f.importance.toFixed(5)}</div>
          </div>`).join('')
      : `<div class="state-container"><div class="state-icon">📊</div><div class="state-title">SHAP data unavailable</div></div>`;

    // Notes
    document.getElementById('analytics-notes').innerHTML = `
      <strong style="color:var(--cyan);">Detection Algorithms:</strong> Random Forest (supervised, binary classification) + Isolation Forest (unsupervised anomaly detection)<br>
      <strong>Hybrid Score Formula:</strong> <code style="background:rgba(0,0,0,0.3);padding:2px 6px;border-radius:4px;font-size:11px;">${esc(modelInfo.hybrid_formula || 'RF×0.40 + IF×0.35 + Behavioral×0.25 (×100 → 0-100)')}</code><br>
      <strong>RF Estimators:</strong> ${modelInfo.rf_n_estimators || '?'} trees &nbsp;·&nbsp;
      <strong>Features:</strong> ${modelInfo.rf_n_features || '?'} engineered (from 7 raw inputs)<br>
      <strong>SHAP:</strong> TreeExplainer, global mean |SHAP|, computed on full training dataset<br>
      <strong>Training Data:</strong> ${esc(modelInfo.training_data || 'Synthetic Kerberos-style dataset')}<br>
      <span style="color:rgba(249,115,22,0.8);">⚠️ ${esc(modelInfo.disclaimer || 'Not evaluated on real-world data.')}</span>`;

  } catch (e) {
    document.getElementById('main').innerHTML += `
      <div class="state-container"><div class="state-icon">⚠️</div><div class="state-title">Analytics load failed</div>
      <div class="state-detail">${esc(e.message)}</div></div>`;
  }
}

// ═══════════════════════════════════════════════════════
// PAGE: AI DETECTION PIPELINE  —  visualization + live terminal
// ═══════════════════════════════════════════════════════

// These steps match the ACTUAL implementation in backend/main.py + ml_pipeline.py
const PIPELINE_STEPS = [
  {
    id: 'receive', icon: '📥', name: 'Receive Kerberos Authentication Event',
    desc: 'Accepts 7 raw fields: event_type (4768/4769/4771), login_hour, tgt_requests, service_ticket_requests, preauth_failures, data_transfer_mb, username, device_id.',
    tags: ['db'], source: 'POST /api/live-event  →  LiveEventPayload (Pydantic)',
  },
  {
    id: 'validate', icon: '✔️', name: 'Input Validation & Sanitization',
    desc: 'Pydantic field validators enforce: event_type ∈ {4768, 4769, 4771}, login_hour 0–23, non-negative counts, NaN/Inf rejection on float fields.',
    tags: ['rule'], source: 'backend/main.py · LiveEventPayload validators',
  },
  {
    id: 'features', icon: '⚙️', name: 'Feature Engineering (15 Features from 7 Inputs)',
    desc: 'Derives: auth_intensity = TGT+ST, ticket_ratio = ST/(TGT+1), failure_rate = preauth/(auth+1), unusual_login, high_ticket_activity, high_failure_activity, large_data_transfer, high_auth_activity, behavioral_risk_indicator (0–5).',
    tags: ['rule'], source: 'backend/ml_pipeline.py · MLPipeline.compute_features()',
  },
  {
    id: 'rf', icon: '🌲', name: 'Random Forest Prediction',
    desc: 'Scikit-learn RandomForestClassifier (100 estimators, 15 features). Outputs P(suspicious) ∈ [0,1]. Binary task: Normal vs Suspicious. Trained on synthetic Kerberos dataset.',
    tags: ['ml'], source: 'models/random_forest_kerberos.pkl  ·  RF weight: 0.40',
    ml: true,
  },
  {
    id: 'if', icon: '🔍', name: 'Isolation Forest Anomaly Detection',
    desc: 'Scikit-learn IsolationForest (unsupervised). Raw score = -score_samples(). Normalized to [0,1] using training-data min/max (or sigmoid fallback). Labels: anomaly (-1) or normal (+1).',
    tags: ['ml'], source: 'models/isolation_forest_kerberos.pkl  ·  IF weight: 0.35',
    ml: true,
  },
  {
    id: 'hybrid', icon: '🧮', name: 'Hybrid Risk Score Calculation',
    desc: 'hybrid = RF_prob×0.40 + IF_norm×0.35 + (BRI/5)×0.25; final_risk_score = hybrid × 100 (0–100 scale). Falls back to rule-based score if ML models unavailable.',
    tags: ['ml', 'rule'], source: 'backend/ml_pipeline.py · run_inference() · hybrid_formula',
    ml: true,
  },
  {
    id: 'rules', icon: '📋', name: 'Rule-Based Risk Scoring (Always Applied)',
    desc: 'Additive rule engine: TGT≥10 (+20), ST≥15 (+20), preauth≥5 (+25), data≥700MB (+25), hour<6 or >22 (+10), composite pattern (+10 if score≥40). Capped at 100.',
    tags: ['rule'], source: 'backend/ml_pipeline.py · MLPipeline.rule_based_score()',
  },
  {
    id: 'classify', icon: '🏷️', name: 'Risk Level Classification',
    desc: 'Score ≥ 80 → CRITICAL; ≥ 60 → HIGH; ≥ 30 → MEDIUM; < 30 → LOW. Alert generated for HIGH/CRITICAL with status = OPEN.',
    tags: ['rule'], source: 'backend/main.py · _process_live_event() · risk_level logic',
  },
  {
    id: 'db', icon: '🗄️', name: 'Persist to SQLite Database',
    desc: 'Inserts into security_events (18 columns incl. rf_probability, if_anomaly_score). Creates alerts row if HIGH/CRITICAL. Event ID assigned via SQLite lastrowid.',
    tags: ['db'], source: 'database/kerberos_soc.db  ·  security_events + alerts tables',
  },
  {
    id: 'api', icon: '📤', name: 'Return Structured Response & Update Dashboard',
    desc: 'Returns full JSON: event_id, final_risk_score, risk_level, alert_status, reasons list, RF/IF/hybrid scores, features dict, ml_available flag.',
    tags: ['output'], source: 'GET /api/events/recent  →  Live feed polled every 8s',
  },
];

async function renderPipeline() {
  const main = document.getElementById('main');
  main.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">AI Detection Pipeline</div>
        <div class="page-subtitle">Interactive visualization of the actual detection algorithm — matching the real source code</div>
      </div>
      <div class="page-actions">
        <button class="btn btn-primary" id="btn-run-pipeline" onclick="runPipelineSimulation()">▶ Run Simulation</button>
        <button class="btn btn-secondary btn-sm" onclick="resetPipeline()">↺ Reset</button>
      </div>
    </div>

    <div class="grid-2-1" style="margin-bottom:16px;">
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">🔄</span>Pipeline Execution Flow</div>

        <div class="pipeline-controls" id="pipeline-controls">
          <div class="pipeline-progress-bar">
            <div class="pipeline-progress-fill" id="pipeline-prog" style="width:0%"></div>
          </div>
          <span id="pipeline-status-label" style="font-size:11px;color:var(--text-muted);min-width:120px;">Ready</span>
        </div>

        <div class="pipeline-container" id="pipeline-container">
          ${PIPELINE_STEPS.map((step, i) => `
            <div class="pipeline-step${step.ml?' ml-step':''}" id="pstep-${step.id}" data-index="${i}">
              <div class="pipeline-left">
                <div class="pipeline-node${step.ml?' ml':''}" id="pnode-${step.id}" title="${esc(step.name)}">
                  ${step.icon}
                </div>
                ${i < PIPELINE_STEPS.length - 1 ? `<div class="pipeline-connector" id="pconn-${step.id}"></div>` : ''}
              </div>
              <div class="pipeline-content">
                <div class="pipeline-step-header">
                  <span class="pipeline-step-num">STEP ${String(i+1).padStart(2,'0')}</span>
                  <span class="pipeline-step-name">${esc(step.name)}</span>
                </div>
                <div class="pipeline-step-desc">${esc(step.desc)}</div>
                <div class="pipeline-step-tags">
                  ${(step.tags||[]).map(t => `<span class="pipeline-tag ${t}">${t.toUpperCase()}</span>`).join('')}
                  <span style="font-size:9px;color:var(--text-muted);margin-left:4px;font-family:var(--font-mono);">${esc(step.source)}</span>
                </div>
              </div>
            </div>`).join('')}
        </div>
      </div>

      <div>
        <!-- Live Execution Terminal -->
        <div style="margin-bottom:16px;">
          <div class="terminal">
            <div class="terminal-header">
              <div class="terminal-dot red"></div>
              <div class="terminal-dot yellow"></div>
              <div class="terminal-dot green"></div>
              <div class="terminal-title">EXECUTION LOG · AI-KERBEROS-SOC</div>
            </div>
            <div class="terminal-body" id="terminal-body">
              <div class="terminal-line">
                <span class="terminal-ts">${new Date().toLocaleTimeString()}</span>
                <span class="terminal-stage">SYSTEM</span>
                <span class="terminal-msg">AI-Kerberos-SOC backend initialized. Click "Run Simulation" to watch the pipeline execute.</span>
                <span class="terminal-status SUCCESS">READY</span>
              </div>
            </div>
          </div>
        </div>

        <!-- ML Model Status -->
        <div class="panel" id="pipeline-model-status">
          <div class="panel-title"><span class="panel-title-icon">🧠</span>Model Status</div>
          <div class="state-container"><div class="spinner"></div></div>
        </div>

        <!-- Inject Live Event -->
        <div class="panel" style="margin-top:16px;">
          <div class="panel-title"><span class="panel-title-icon">⚡</span>Inject Live Event</div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px;">
            <div class="input-group">
              <label class="input-label">Event Type</label>
              <select id="inj-type">
                <option value="4768">4768 · TGT Request</option>
                <option value="4769">4769 · ST Request</option>
                <option value="4771">4771 · Pre-Auth Fail</option>
              </select>
            </div>
            <div class="input-group">
              <label class="input-label">Login Hour (0–23)</label>
              <input type="number" id="inj-hour" value="2" min="0" max="23">
            </div>
            <div class="input-group">
              <label class="input-label">TGT Requests</label>
              <input type="number" id="inj-tgt" value="12" min="0">
            </div>
            <div class="input-group">
              <label class="input-label">ST Requests</label>
              <input type="number" id="inj-st" value="18" min="0">
            </div>
            <div class="input-group">
              <label class="input-label">Pre-Auth Failures</label>
              <input type="number" id="inj-fail" value="8" min="0">
            </div>
            <div class="input-group">
              <label class="input-label">Data Transfer (MB)</label>
              <input type="number" id="inj-data" value="850" min="0">
            </div>
          </div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px;">
            <div class="input-group">
              <label class="input-label">Username</label>
              <input type="text" id="inj-user" value="john.doe">
            </div>
            <div class="input-group">
              <label class="input-label">Device ID</label>
              <input type="text" id="inj-device" value="WKSTN-042">
            </div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn btn-primary btn-sm" onclick="injectLiveEvent()">🚀 Inject &amp; Run Pipeline</button>
            <button class="btn btn-ghost btn-sm" onclick="setHighRiskPreset()">⚠️ High-Risk Preset</button>
            <button class="btn btn-ghost btn-sm" onclick="setNormalPreset()">✅ Normal Preset</button>
          </div>
          <div id="inject-result" style="margin-top:12px;"></div>
        </div>
      </div>
    </div>`;

  // Load model status
  try {
    const info = await get('/api/model-info');
    document.getElementById('pipeline-model-status').innerHTML = `
      <div class="panel-title"><span class="panel-title-icon">🧠</span>Model Status</div>
      ${[
        ['Random Forest',     info.models_loaded ? '✅ Loaded' : '❌ Not loaded', info.models_loaded ? 'ok' : 'err'],
        ['Isolation Forest',  info.models_loaded ? '✅ Loaded' : '❌ Not loaded', info.models_loaded ? 'ok' : 'err'],
        ['Estimators',        info.rf_n_estimators ?? '—', 'ok'],
        ['Features',          `${info.rf_n_features ?? '—'} engineered`, 'ok'],
        ['IF Normalization',  esc(info.if_normalization_source || '—'), 'ok'],
        ['SHAP Features',     (info.global_feature_importance||[]).length, 'ok'],
      ].map(([l,v,s]) => `
        <div class="detail-row">
          <span class="detail-label">${l}</span>
          <span class="detail-value" style="color:var(--${s==='ok'?'low':'critical'})">${v}</span>
        </div>`).join('')}`;
    addTerminalLine('MODEL LOADER', `Random Forest (${info.rf_n_estimators} trees) + Isolation Forest — loaded`, 'SUCCESS');
    if (!info.models_loaded) addTerminalLine('MODEL LOADER', 'ML models unavailable — rule-based fallback active', 'WARNING');
  } catch (e) {
    addTerminalLine('MODEL LOADER', `Failed: ${e.message}`, 'ERROR');
  }
}

function addTerminalLine(stage, msg, status = 'SUCCESS') {
  const body = document.getElementById('terminal-body');
  if (!body) return;
  const ts = new Date().toLocaleTimeString();
  body.insertAdjacentHTML('beforeend', `
    <div class="terminal-line">
      <span class="terminal-ts">${ts}</span>
      <span class="terminal-stage">${esc(stage)}</span>
      <span class="terminal-msg">${esc(msg)}</span>
      <span class="terminal-status ${status}">${status}</span>
    </div>`);
  body.scrollTop = body.scrollHeight;

  // Keep state
  state.terminalLines.push({ ts, stage, msg, status });
  if (state.terminalLines.length > 100) state.terminalLines.shift();
}

function resetPipeline() {
  if (state.pipelineTimer) { clearInterval(state.pipelineTimer); state.pipelineTimer = null; }
  state.pipelineRunning = false;
  state.pipelineStep = -1;
  PIPELINE_STEPS.forEach(step => {
    const node = document.getElementById(`pnode-${step.id}`);
    const conn = document.getElementById(`pconn-${step.id}`);
    const pstep = document.getElementById(`pstep-${step.id}`);
    if (node) node.className = `pipeline-node${step.ml?' ml':''}`;
    if (conn) conn.className = 'pipeline-connector';
    if (pstep) pstep.className = `pipeline-step${step.ml?' ml-step':''}`;
  });
  const prog = document.getElementById('pipeline-prog');
  if (prog) prog.style.width = '0%';
  const label = document.getElementById('pipeline-status-label');
  if (label) label.textContent = 'Ready';
  const btn = document.getElementById('btn-run-pipeline');
  if (btn) btn.textContent = '▶ Run Simulation';
}

function runPipelineSimulation() {
  if (state.pipelineRunning) { resetPipeline(); return; }
  resetPipeline();
  state.pipelineRunning = true;
  state.pipelineStep = 0;
  const btn = document.getElementById('btn-run-pipeline');
  if (btn) btn.textContent = '⏹ Stop';

  addTerminalLine('PIPELINE', 'Starting detection pipeline simulation…', 'RUNNING');

  function advance() {
    if (state.pipelineStep >= PIPELINE_STEPS.length) {
      state.pipelineRunning = false;
      clearInterval(state.pipelineTimer);
      state.pipelineTimer = null;
      const btn2 = document.getElementById('btn-run-pipeline');
      if (btn2) btn2.textContent = '▶ Run Again';
      const label = document.getElementById('pipeline-status-label');
      if (label) label.textContent = 'Complete ✓';
      addTerminalLine('PIPELINE', 'Pipeline execution complete — event processed and stored.', 'SUCCESS');
      return;
    }

    const step = PIPELINE_STEPS[state.pipelineStep];
    const prevStep = state.pipelineStep > 0 ? PIPELINE_STEPS[state.pipelineStep - 1] : null;

    // Mark previous done
    if (prevStep) {
      const prevNode = document.getElementById(`pnode-${prevStep.id}`);
      const prevConn = document.getElementById(`pconn-${prevStep.id}`);
      const prevPStep = document.getElementById(`pstep-${prevStep.id}`);
      if (prevNode) prevNode.className = `pipeline-node${prevStep.ml?' ml':''} done`;
      if (prevConn) prevConn.className = 'pipeline-connector done';
      if (prevPStep) prevPStep.className = `pipeline-step${prevStep.ml?' ml-step':''} done`;
    }

    // Mark current active
    const node = document.getElementById(`pnode-${step.id}`);
    const conn = document.getElementById(`pconn-${step.id}`);
    const pstep = document.getElementById(`pstep-${step.id}`);
    if (node) node.className = `pipeline-node${step.ml?' ml':''} active`;
    if (conn) conn.className = 'pipeline-connector active';
    if (pstep) {
      pstep.className = `pipeline-step${step.ml?' ml-step':''} active`;
      pstep.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    // Update progress
    const pct2 = Math.round((state.pipelineStep / PIPELINE_STEPS.length) * 100);
    const prog = document.getElementById('pipeline-prog');
    if (prog) prog.style.width = `${pct2}%`;
    const label = document.getElementById('pipeline-status-label');
    if (label) label.textContent = `Step ${state.pipelineStep+1}/${PIPELINE_STEPS.length}: ${step.name.substring(0, 30)}…`;

    // Terminal log
    const termStatus = step.ml ? 'RUNNING' : 'SUCCESS';
    addTerminalLine(step.id.toUpperCase().padEnd(10), step.desc.substring(0, 80), termStatus);

    state.pipelineStep++;
  }

  advance();
  state.pipelineTimer = setInterval(advance, 900);
}

function setHighRiskPreset() {
  const f = id => document.getElementById(id);
  if (f('inj-type')) f('inj-type').value = '4771';
  if (f('inj-hour')) f('inj-hour').value = '2';
  if (f('inj-tgt'))  f('inj-tgt').value  = '15';
  if (f('inj-st'))   f('inj-st').value   = '20';
  if (f('inj-fail')) f('inj-fail').value  = '10';
  if (f('inj-data')) f('inj-data').value  = '900';
  if (f('inj-user')) f('inj-user').value  = 'admin.user';
  if (f('inj-device')) f('inj-device').value = 'SERVER-DC01';
}

function setNormalPreset() {
  const f = id => document.getElementById(id);
  if (f('inj-type')) f('inj-type').value = '4768';
  if (f('inj-hour')) f('inj-hour').value = '10';
  if (f('inj-tgt'))  f('inj-tgt').value  = '2';
  if (f('inj-st'))   f('inj-st').value   = '1';
  if (f('inj-fail')) f('inj-fail').value  = '0';
  if (f('inj-data')) f('inj-data').value  = '10';
  if (f('inj-user')) f('inj-user').value  = 'jane.smith';
  if (f('inj-device')) f('inj-device').value = 'LAPTOP-123';
}

async function injectLiveEvent() {
  const payload = {
    event_type: parseInt(document.getElementById('inj-type')?.value || '4768'),
    login_hour:  parseInt(document.getElementById('inj-hour')?.value || '12'),
    tgt_requests: parseInt(document.getElementById('inj-tgt')?.value || '0'),
    service_ticket_requests: parseInt(document.getElementById('inj-st')?.value || '0'),
    preauth_failures: parseInt(document.getElementById('inj-fail')?.value || '0'),
    data_transfer_mb: parseFloat(document.getElementById('inj-data')?.value || '0'),
    username: document.getElementById('inj-user')?.value || 'unknown',
    device_id: document.getElementById('inj-device')?.value || 'unknown',
  };

  const resEl = document.getElementById('inject-result');
  if (resEl) resEl.innerHTML = `<div class="state-container" style="padding:12px;"><div class="spinner"></div></div>`;

  addTerminalLine('INJECTOR', `Sending event: type=${payload.event_type} user=${payload.username} hour=${payload.login_hour}`, 'RUNNING');

  try {
    const result = await post('/api/live-event', payload);

    // Run pipeline visualization
    resetPipeline();
    runPipelineSimulation();

    // Log each stage
    setTimeout(() => addTerminalLine('FEATURES', `auth_intensity=${(payload.tgt_requests+payload.service_ticket_requests)} BRI=${result.behavioral_risk_indicator}`, 'SUCCESS'), 400);
    setTimeout(() => addTerminalLine('RANDOM FOREST', `P(suspicious)=${result.rf_probability != null ? (result.rf_probability*100).toFixed(1)+'%' : 'N/A'}`, result.rf_probability > 0.5 ? 'WARNING' : 'SUCCESS'), 1800);
    setTimeout(() => addTerminalLine('ISOL. FOREST', `Anomaly score=${result.if_anomaly_score != null ? (result.if_anomaly_score*100).toFixed(1)+'%' : 'N/A'} · ${result.if_is_anomaly ? 'ANOMALY FLAGGED' : 'Normal'}`, result.if_is_anomaly ? 'WARNING' : 'SUCCESS'), 2800);
    setTimeout(() => addTerminalLine('HYBRID SCORE', `Final risk score=${result.final_risk_score} → Level: ${result.risk_level}`, result.risk_level === 'CRITICAL' || result.risk_level === 'HIGH' ? 'WARNING' : 'SUCCESS'), 3800);
    setTimeout(() => addTerminalLine('DB INSERT', `Event #${result.event_id} stored. Alert: ${result.alert_created ? result.alert_id?.slice(0,8)+'…' : 'None'}`, 'SUCCESS'), 5000);

    if (resEl) {
      resEl.innerHTML = `
        <div style="padding:14px;background:${riskBg(result.risk_level)};border:1px solid ${riskColor(result.risk_level)}40;border-radius:var(--radius);margin-top:4px;">
          <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;">
            ${badge(result.risk_level)}
            <span style="font-size:22px;font-weight:800;font-family:var(--font-mono);color:${riskColor(result.risk_level)};">${scoreStr(result.final_risk_score)}</span>
            <span style="font-size:11px;color:var(--text-muted);">Event #${result.event_id}</span>
            ${result.alert_created ? badge('CRITICAL','ALERT CREATED') : ''}
          </div>
          ${[
            ['RF Probability',   result.rf_probability != null ? pct(result.rf_probability) : 'Model unavailable'],
            ['IF Anomaly Score', result.if_anomaly_score != null ? pct(result.if_anomaly_score) : 'Model unavailable'],
            ['IF Is Anomaly',    result.if_is_anomaly != null ? (result.if_is_anomaly ? '⚠️ Yes' : '✅ No') : '—'],
            ['Hybrid Score',     result.hybrid_risk_score != null ? scoreStr(result.hybrid_risk_score) : 'N/A (rule-based)'],
            ['Rule Score',       scoreStr(result.rule_risk_score)],
            ['Behavioral Risk',  `${result.behavioral_risk_indicator}/5`],
          ].map(([l,v]) => `<div class="detail-row"><span class="detail-label">${l}</span><span class="detail-value">${v}</span></div>`).join('')}
          ${result.reasons?.length ? `<div style="margin-top:8px;font-size:11px;color:var(--text-muted);">${result.reasons.map(r => `⚑ ${esc(r)}`).join(' · ')}</div>` : ''}
        </div>`;
    }

    toast(`Event #${result.event_id} processed — ${result.risk_level} (${scoreStr(result.final_risk_score)})`,
      result.risk_level === 'CRITICAL' ? 'error' : result.risk_level === 'HIGH' ? 'warning' : 'success');
  } catch (e) {
    if (resEl) resEl.innerHTML = `<div class="state-container" style="padding:12px;"><div class="state-icon">⚠️</div><div class="state-detail">${esc(e.message)}</div></div>`;
    addTerminalLine('INJECTOR', `Failed: ${e.message}`, 'ERROR');
    toast(`Injection failed: ${e.message}`, 'error');
  }
}

// ═══════════════════════════════════════════════════════
// PAGE: ALERT CENTER
// ═══════════════════════════════════════════════════════
async function renderAlerts() {
  const main = document.getElementById('main');
  main.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Alert Center &amp; Incident Investigation</div>
        <div class="page-subtitle">Review, filter, and investigate security alerts. Click any alert to open the investigation panel.</div>
      </div>
      <div class="page-actions"><button class="btn btn-secondary btn-sm" onclick="renderAlerts()">↻ Refresh</button></div>
    </div>

    <div class="metric-grid" id="alert-kpis" style="margin-bottom:16px;"></div>

    <div class="filter-row">
      <input type="text" id="al-search" placeholder="Search alert ID, user, device, reason…" style="flex:1;min-width:200px;">
      <select id="al-risk">
        <option value="">All Severity</option>
        <option value="CRITICAL">Critical</option>
        <option value="HIGH">High</option>
      </select>
      <select id="al-status">
        <option value="open">Open</option>
        <option value="acknowledged">Acknowledged</option>
        <option value="closed">Closed</option>
        <option value="">All</option>
      </select>
      <button class="btn btn-secondary btn-sm" onclick="applyAlertFilters()">Apply</button>
    </div>

    <div class="panel" style="padding:0;overflow:hidden;">
      <div style="padding:14px 16px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px;">
        <div class="panel-title" style="margin:0;">Alerts <span id="alert-count" style="color:var(--text-muted);font-weight:400;">(loading…)</span></div>
      </div>
      <div style="padding:12px 16px;" id="alert-table-wrap">
        <div class="state-container"><div class="spinner"></div></div>
      </div>
      <div style="padding:8px 16px;border-top:1px solid var(--border);" id="alert-pagination"></div>
    </div>`;

  document.getElementById('al-search').value = state.alertsFilter.search;
  document.getElementById('al-risk').value   = state.alertsFilter.risk_level;
  document.getElementById('al-status').value = state.alertsFilter.status;

  // KPI
  try {
    const stats = await get('/api/statistics');
    document.getElementById('alert-kpis').innerHTML = [
      { label: 'Critical',      val: stats.critical_alerts,      cls: 'critical' },
      { label: 'High',          val: stats.high_alerts,          cls: 'high' },
      { label: 'Open',          val: stats.open_alerts,         cls: 'critical' },
      { label: 'Acknowledged',  val: stats.acknowledged_alerts,  cls: 'low' },
      { label: 'Closed',        val: stats.closed_alerts,        cls: 'violet' },
      { label: 'Total',         val: stats.total_alerts,         cls: 'cyan' },
    ].map(d => `
      <div class="metric-card ${d.cls}">
        <div class="metric-label">${d.label}</div>
        <div class="metric-value" data-target="${d.val}">0</div>
      </div>`).join('');
    document.querySelectorAll('#alert-kpis .metric-value[data-target]').forEach(el => {
      animateCounter(el, parseInt(el.dataset.target || '0'), 600);
    });
  } catch {}

  await loadAlertsTable();
}

async function loadAlertsTable() {
  const { search, risk_level: riskLevel, status } = state.alertsFilter;
  const page = state.alertsPage;
  let url = `/api/alerts?page=${page}&page_size=25`;
  if (search)    url += `&search=${encodeURIComponent(search)}`;
  if (riskLevel) url += `&risk_level=${riskLevel}`;
  if (status)    url += `&status=${status}`;

  const wrap = document.getElementById('alert-table-wrap');
  if (!wrap) return;
  wrap.innerHTML = `<div class="state-container"><div class="spinner"></div></div>`;

  try {
    const data = await get(url);
    const alerts = data.alerts || [];
    const countEl = document.getElementById('alert-count');
    if (countEl) countEl.textContent = `(${num(data.total)} total)`;

    if (!alerts.length) {
      wrap.innerHTML = `<div class="state-container"><div class="state-icon">✅</div><div class="state-title">No alerts match current filters</div></div>`;
      return;
    }

    wrap.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead><tr>
            <th>Alert ID</th><th>Time</th><th>Severity</th><th>Score</th>
            <th>Event Type</th><th>Status</th><th>User</th><th>Device</th><th>Top Reason</th><th>Actions</th>
          </tr></thead>
          <tbody>
            ${alerts.map(a => {
              const ackCls = a.closed ? 'closed' : a.acknowledged ? 'acknowledged' : 'OPEN';
              const ackTxt = a.closed ? 'Closed' : a.acknowledged ? "Ack'd" : 'Open';
              return `<tr onclick="showAlertDetail('${esc(a.alert_id)}')" style="cursor:pointer;">
                <td class="primary" style="font-family:var(--font-mono);font-size:11px;">${esc(a.alert_id.slice(0,8))}…</td>
                <td>${timeAgo(a.timestamp)}</td>
                <td>${badge(a.risk_level)}</td>
                <td class="primary" style="font-family:var(--font-mono);">${scoreStr(a.risk_score)}</td>
                <td style="font-family:var(--font-mono);font-size:11px;">${eventTypeShort(a.event_type)}</td>
                <td>${badge(ackCls, ackTxt)}</td>
                <td>${esc(a.username || '—')}</td>
                <td>${esc(a.device_id || '—')}</td>
                <td style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11px;">${esc((a.alert_reasons||'').split(';')[0])}</td>
                <td onclick="event.stopPropagation()" style="white-space:nowrap;">
                  ${!a.acknowledged && !a.closed ? `<button class="btn btn-secondary btn-sm" onclick="ackAlert('${esc(a.alert_id)}')">Ack</button>` : ''}
                  ${!a.closed ? `<button class="btn btn-ghost btn-sm" onclick="closeAlert('${esc(a.alert_id)}')">Close</button>` : ''}
                </td>
              </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>`;

    // Pagination
    const pag = document.getElementById('alert-pagination');
    if (data.pages > 1 && pag) {
      pag.innerHTML = `
        <div class="pagination">
          <span class="pagination-info">Page ${page} of ${data.pages}</span>
          ${page > 1 ? `<button class="page-btn" onclick="gotoAlertPage(${page-1})">‹</button>` : ''}
          ${Array.from({length: Math.min(data.pages, 7)}, (_, i) => {
            const p = i + Math.max(1, page - 3);
            if (p > data.pages) return '';
            return `<button class="page-btn ${p===page?'active':''}" onclick="gotoAlertPage(${p})">${p}</button>`;
          }).join('')}
          ${page < data.pages ? `<button class="page-btn" onclick="gotoAlertPage(${page+1})">›</button>` : ''}
        </div>`;
    } else if (pag) pag.innerHTML = '';

  } catch (e) {
    if (wrap) wrap.innerHTML = `<div class="state-container"><div class="state-icon">⚠️</div><div class="state-title">${esc(e.message)}</div></div>`;
  }
}

function applyAlertFilters() {
  state.alertsPage = 1;
  state.alertsFilter.search     = document.getElementById('al-search').value.trim();
  state.alertsFilter.risk_level = document.getElementById('al-risk').value;
  state.alertsFilter.status     = document.getElementById('al-status').value;
  loadAlertsTable();
}
function gotoAlertPage(p) { state.alertsPage = p; loadAlertsTable(); }

async function ackAlert(id) {
  try {
    await put(`/api/alerts/${id}/status`, { status: 'acknowledged' });
    toast('Alert acknowledged', 'success');
    loadAlertsTable();
    if (document.getElementById('detail-drawer').classList.contains('open')) showAlertDetail(id);
  } catch (e) { toast(`Error: ${e.message}`, 'error'); }
}

async function closeAlert(id) {
  if (!confirm('Mark this alert as closed?')) return;
  try {
    await put(`/api/alerts/${id}/status`, { status: 'closed' });
    toast('Alert closed', 'success');
    loadAlertsTable();
    closeDrawer();
  } catch (e) { toast(`Error: ${e.message}`, 'error'); }
}

async function showAlertDetail(id) {
  openDrawer(`<div class="state-container"><div class="spinner"></div></div>`, 'Alert Investigation');
  try {
    const a = await get(`/api/alerts/${id}`);
    const reasons = (a.alert_reasons || '').split(';').map(r => r.trim()).filter(Boolean);
    const statusCls = a.closed ? 'closed' : a.acknowledged ? 'acknowledged' : 'OPEN';
    const statusTxt = a.closed ? 'Closed' : a.acknowledged ? 'Acknowledged' : 'Open';

    openDrawer(`
      <div style="text-align:center;padding:16px 0;">
        <div class="risk-score-big ${a.risk_level}">${scoreStr(a.risk_score)}</div>
        <div style="margin-top:8px;display:flex;justify-content:center;gap:6px;">${badge(a.risk_level)} ${badge(statusCls, statusTxt)}</div>
      </div>

      <div class="panel-title" style="margin-top:8px;">Alert Details</div>
      ${[
        ['Alert ID',   a.alert_id],
        ['Timestamp',  formatTS(a.timestamp)],
        ['Event Type', eventTypeName(a.event_type)],
        ['Risk Score', scoreStr(a.risk_score)],
        ['Severity',   a.risk_level],
        ['User',       a.username || '—'],
        ['Device',     a.device_id || '—'],
        ['Status',     statusTxt],
      ].map(([l, v]) => `
        <div class="detail-row">
          <span class="detail-label">${l}</span>
          <span class="detail-value">${esc(String(v))}</span>
        </div>`).join('')}

      <div class="panel-title" style="margin-top:16px;">Contributing Risk Factors</div>
      <ul style="list-style:none;display:flex;flex-direction:column;gap:6px;">
        ${reasons.map(r => `
          <li style="display:flex;align-items:flex-start;gap:8px;font-size:12px;color:var(--text-secondary);">
            <span style="color:var(--critical);margin-top:1px;">⚑</span>${esc(r)}
          </li>`).join('')}
      </ul>

      <div style="margin-top:16px;padding:12px;background:rgba(249,115,22,0.04);border:1px solid rgba(249,115,22,0.18);border-radius:var(--radius);font-size:11px;color:var(--text-muted);">
        Risk scoring: Hybrid ML (Random Forest×0.40 + Isolation Forest×0.35 + Behavioral×0.25) + rule-based fallback.
        Trained on synthetic Kerberos dataset — treat as a decision-support indicator.
      </div>`,
      'Alert Investigation'
    );

    document.querySelector('.drawer-footer').innerHTML = `
      ${!a.acknowledged && !a.closed ? `<button class="btn btn-secondary btn-sm" onclick="ackAlert('${esc(id)}')">Acknowledge</button>` : ''}
      ${!a.closed ? `<button class="btn btn-danger btn-sm" onclick="closeAlert('${esc(id)}')">Close Alert</button>` : ''}
      <button class="btn btn-ghost btn-sm" onclick="closeDrawer()">Dismiss</button>`;
  } catch (e) {
    openDrawer(`<div class="state-container"><div class="state-icon">⚠️</div><div class="state-title">${esc(e.message)}</div></div>`, 'Error');
  }
}

// ═══════════════════════════════════════════════════════
// PAGE: EXPLAINABLE AI
// ═══════════════════════════════════════════════════════
async function renderXAI() {
  const main = document.getElementById('main');
  main.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">Explainable AI (XAI)</div>
        <div class="page-subtitle">SHAP feature importance, ML model scores, and per-event risk breakdowns</div>
      </div>
    </div>

    <div class="tab-bar">
      <button class="tab-btn active" onclick="xaiTab('global',this)">📊 Global Feature Importance</button>
      <button class="tab-btn" onclick="xaiTab('event',this)">🔍 Per-Event Explanation</button>
      <button class="tab-btn" onclick="xaiTab('model',this)">🤖 Model Information</button>
    </div>

    <div class="tab-panel active" id="xai-global">
      <div class="grid-2-1">
        <div class="panel">
          <div class="panel-title"><span class="panel-title-icon">📊</span>SHAP Feature Importance (Random Forest — Training Dataset)</div>
          <div id="xai-shap-bars"><div class="state-container"><div class="spinner"></div></div></div>
        </div>
        <div class="panel">
          <div class="panel-title"><span class="panel-title-icon">ℹ️</span>About SHAP &amp; The Models</div>
          <div style="font-size:12px;color:var(--text-secondary);line-height:2;display:flex;flex-direction:column;gap:12px;">
            <p><strong style="color:var(--cyan);">SHAP (SHapley Additive exPlanations)</strong> measures each feature's average contribution to the Random Forest predictions across all training samples.</p>
            <p><strong>Source:</strong> TreeExplainer applied to the trained Random Forest on the full synthetic Kerberos dataset. Global importance = mean |SHAP| per feature.</p>
            <p><strong>Models used:</strong>
              <br>• Random Forest (supervised, binary: Normal vs Suspicious)
              <br>• Isolation Forest (unsupervised anomaly detection)
            </p>
            <p><strong>Hybrid Formula:</strong><br>
              <code style="background:rgba(0,0,0,0.3);padding:4px 8px;border-radius:4px;font-size:11px;display:block;margin-top:4px;">
                RF_prob×0.40 + IF_norm×0.35 + (BRI/5)×0.25
                → ×100 → final_risk_score [0–100]
              </code>
            </p>
            <div style="background:rgba(249,115,22,0.07);border:1px solid rgba(249,115,22,0.22);border-radius:var(--radius);padding:10px;font-size:11px;color:var(--text-muted);">
              ⚠️ All values reflect patterns in <strong>synthetic</strong> training data only. Real-world Kerberos environments may show very different patterns.
            </div>
          </div>
        </div>
      </div>
    </div>

    <div class="tab-panel" id="xai-event" style="display:none;">
      <div class="panel" style="margin-bottom:16px;">
        <div class="panel-title">Enter an Event ID to explain</div>
        <div style="display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap;">
          <div class="input-group" style="flex:1;max-width:240px;">
            <label class="input-label">Event ID</label>
            <input type="number" id="xai-event-id" placeholder="e.g. 42" min="1">
          </div>
          <button class="btn btn-primary" onclick="loadEventExplanation()">🔍 Explain Event</button>
        </div>
        <div style="margin-top:8px;font-size:11px;color:var(--text-muted);">
          ML explanation available for events with RF/IF scores (live events). Rule-based explanation for historical events.
        </div>
      </div>
      <div id="xai-event-result"></div>
    </div>

    <div class="tab-panel" id="xai-model" style="display:none;">
      <div id="xai-model-content"><div class="state-container"><div class="spinner"></div></div></div>
    </div>`;

  loadXAIGlobal();
}

function xaiTab(name, btn) {
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach(p => { p.classList.remove('active'); p.style.display = 'none'; });
  btn.classList.add('active');
  const panel = document.getElementById(`xai-${name}`);
  if (panel) { panel.classList.add('active'); panel.style.display = ''; }
  if (name === 'model') loadXAIModel();
}

async function loadXAIGlobal() {
  try {
    const info = await get('/api/model-info');
    const fi = (info.global_feature_importance || []).filter(f => f.importance > 0);
    const maxImp = fi.length ? fi[0].importance : 1;
    const container = document.getElementById('xai-shap-bars');
    if (!container) return;
    container.innerHTML = fi.length
      ? fi.map(f => `
          <div class="importance-bar-row">
            <div class="importance-label" title="${esc(f.label)}">${esc(f.label)}</div>
            <div class="importance-track">
              <div class="importance-fill" style="width:${(f.importance/maxImp*100).toFixed(1)}%"></div>
            </div>
            <div class="importance-val">${f.importance.toFixed(5)}</div>
          </div>`).join('')
      : `<div class="state-container"><div class="state-icon">📊</div><div class="state-title">SHAP data not available</div><div class="state-detail">Ensure data/processed/shap_feature_importance.csv exists.</div></div>`;
  } catch (e) {
    const c = document.getElementById('xai-shap-bars');
    if (c) c.innerHTML = `<div class="state-container"><div class="state-icon">⚠️</div><div class="state-detail">${esc(e.message)}</div></div>`;
  }
}

async function loadEventExplanation() {
  const idEl = document.getElementById('xai-event-id');
  const id = parseInt(idEl?.value);
  if (!id || id < 1) { toast('Enter a valid Event ID', 'warning'); return; }
  const res = document.getElementById('xai-event-result');
  res.innerHTML = `<div class="state-container"><div class="spinner"></div></div>`;
  try {
    const data = await get(`/api/explain/${id}`);
    const s = data.event_summary;
    const infer = data.ml_inference || {};
    const exp = data.explanation || {};
    const comps = exp.risk_components || {};

    res.innerHTML = `
      <div class="grid-1-2" style="margin-bottom:16px;">
        <div class="panel" style="text-align:center;">
          <div class="metric-label">Final Risk Score</div>
          <div class="risk-score-big ${s.final_risk_level}">${scoreStr(s.final_risk_score)}</div>
          <div style="margin-top:8px;">${badge(s.final_risk_level)}</div>
          <div style="margin-top:12px;font-size:11px;color:var(--text-muted);">Event #${id} — ${eventTypeName(s.event_type)}</div>
          ${s.username ? `<div style="font-size:11px;color:var(--text-muted);">${esc(s.username)} @ ${esc(s.device_id)}</div>` : ''}
        </div>
        <div class="panel">
          <div class="panel-title">ML Model Outputs</div>
          <div style="display:flex;flex-direction:column;gap:12px;">
            <div>
              <div class="risk-bar-label">
                <span>RF Probability (Suspicious) — Random Forest</span>
                <span>${infer.rf_probability != null ? pct(infer.rf_probability) : 'N/A'}</span>
              </div>
              <div class="risk-bar-track"><div class="risk-bar-fill ml-rf" style="width:${((infer.rf_probability||0)*100).toFixed(0)}%"></div></div>
              <div style="font-size:10px;color:var(--text-muted);margin-top:2px;">P(event is suspicious) per Random Forest</div>
            </div>
            <div>
              <div class="risk-bar-label">
                <span>IF Anomaly Score — Isolation Forest</span>
                <span>${infer.if_anomaly_score != null ? pct(infer.if_anomaly_score) : 'N/A'}</span>
              </div>
              <div class="risk-bar-track"><div class="risk-bar-fill ml-if" style="width:${((infer.if_anomaly_score||0)*100).toFixed(0)}%"></div></div>
              <div style="font-size:10px;color:var(--text-muted);margin-top:2px;">
                Normalized IF score (${esc(infer.if_normalization||'—')}) — ${infer.if_is_anomaly ? '⚠️ Flagged as anomaly' : '✅ Not flagged'}
              </div>
            </div>
            <div>
              <div class="risk-bar-label"><span>Behavioral Risk Score — Rule-based</span><span>${data.features ? `${data.features.behavioral_risk_indicator||0}/5` : '—'}</span></div>
              <div class="risk-bar-track"><div class="risk-bar-fill rule" style="width:${((data.features?.behavioral_risk_indicator||0)/5*100).toFixed(0)}%"></div></div>
            </div>
          </div>
          <div style="margin-top:12px;font-size:11px;color:var(--text-muted);background:rgba(0,212,255,0.03);border:1px solid var(--border);border-radius:var(--radius-sm);padding:8px;font-family:var(--font-mono);">
            ${esc(infer.hybrid_formula || 'Rule-based score only (ML unavailable)')}
          </div>
        </div>
      </div>

      <div class="panel" style="margin-bottom:16px;">
        <div class="panel-title">Risk Component Breakdown</div>
        ${Object.entries(comps).map(([k, c]) => `
          <div style="margin-bottom:14px;">
            <div style="display:flex;justify-content:space-between;margin-bottom:4px;">
              <div>
                <span style="font-size:14px;color:var(--text-primary);font-weight:700;">${c.value}/${c.max}</span>
                <span style="font-size:12px;color:var(--text-muted);margin-left:8px;">${esc(k.replace(/_/g,' '))}</span>
              </div>
              <span style="font-size:10px;padding:2px 7px;border-radius:4px;font-weight:700;
                ${c.source.startsWith('ML') ? 'background:rgba(139,92,246,0.1);color:#a78bfa;border:1px solid rgba(139,92,246,0.3);' : 'background:rgba(234,179,8,0.08);color:#eab308;border:1px solid rgba(234,179,8,0.25);'}">
                ${esc(c.source)}
              </span>
            </div>
            <div class="risk-bar-track">
              <div style="height:100%;width:${(c.value/c.max*100).toFixed(0)}%;background:${c.source.startsWith('ML')?'linear-gradient(90deg,var(--violet),var(--cyan))':'linear-gradient(90deg,var(--high),var(--medium))'};border-radius:3px;transition:width 0.5s;"></div>
            </div>
            <div style="font-size:10px;color:var(--text-muted);margin-top:2px;">${esc(c.description)}</div>
          </div>`).join('')}
        <div style="border-top:1px solid var(--border);padding-top:12px;display:flex;justify-content:space-between;align-items:center;">
          <span style="font-size:12px;color:var(--text-muted);">Component Total → Final Score</span>
          <span style="font-size:20px;font-weight:800;color:var(--text-primary);font-family:var(--font-mono);">${exp.component_total} → ${exp.final_risk_score}</span>
        </div>
      </div>

      <div class="sim-notice">⚠️ ${esc(exp.disclaimer||'')}</div>`;
  } catch (e) {
    res.innerHTML = `<div class="state-container"><div class="state-icon">⚠️</div><div class="state-title">${esc(e.message)}</div><div class="state-detail">Ensure the backend ML models are loaded and the event ID is valid (use /api/events to find IDs).</div></div>`;
  }
}

async function loadXAIModel() {
  const c = document.getElementById('xai-model-content');
  if (!c) return;
  try {
    const info = await get('/api/model-info');
    c.innerHTML = `
      <div class="grid-2" style="margin-bottom:16px;">
        <div class="panel">
          <div class="panel-title">🌲 Random Forest</div>
          ${[
            ['Status',       info.models_loaded ? '✅ Loaded' : '❌ Not loaded'],
            ['Estimators',   info.rf_n_estimators ?? '—'],
            ['Features',     info.rf_n_features ?? '—'],
            ['Feature Set',  'Engineered (15 from 7 raw inputs)'],
            ['Task',         'Binary: Normal vs Suspicious'],
            ['Training',     'Synthetic Kerberos-style dataset'],
          ].map(([l,v]) => `<div class="detail-row"><span class="detail-label">${l}</span><span class="detail-value">${esc(String(v))}</span></div>`).join('')}
        </div>
        <div class="panel">
          <div class="panel-title">🔍 Isolation Forest</div>
          ${[
            ['Status',           info.models_loaded ? '✅ Loaded' : '❌ Not loaded'],
            ['Task',             'Unsupervised anomaly detection'],
            ['IF Normalization', esc(info.if_normalization_source || '—')],
            ['Score Range',      '0.0 (normal) → 1.0 (highly anomalous)'],
            ['Prediction',       'anomaly (−1) or normal (+1)'],
          ].map(([l,v]) => `<div class="detail-row"><span class="detail-label">${l}</span><span class="detail-value">${v}</span></div>`).join('')}
        </div>
      </div>
      <div class="panel" style="margin-bottom:16px;">
        <div class="panel-title">🧮 Hybrid Score Formula</div>
        <pre style="background:var(--bg-input);padding:16px;border-radius:var(--radius);font-size:12px;color:var(--cyan);overflow-x:auto;font-family:var(--font-mono);line-height:2;">${esc(info.hybrid_formula||'—')}</pre>
        <div style="margin-top:8px;font-size:11px;color:var(--text-muted);">
          The hybrid score combines RF probability (40%), normalized IF anomaly score (35%), and behavioral indicator (25%).<br>
          Result is scaled 0–100. Formula from <code>notebooks/day9_hybrid_detection.py</code>.
        </div>
      </div>
      <div class="panel">
        <div class="panel-title">📋 Feature Columns (Exact Training Order — 15 features)</div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:4px 16px;">
          ${(info.feature_columns||[]).map((col, i) => `
            <div style="display:flex;gap:8px;padding:5px 0;border-bottom:1px solid rgba(255,255,255,0.03);">
              <span style="color:var(--text-muted);font-size:10px;width:24px;font-family:var(--font-mono);">${String(i+1).padStart(2,'0')}.</span>
              <span style="font-size:12px;color:var(--cyan);font-family:var(--font-mono);">${col}</span>
            </div>`).join('')}
        </div>
        <div style="margin-top:16px;font-size:11px;color:var(--text-muted);">
          <strong>Training data:</strong> ${esc(info.training_data||'—')}<br>
          <strong>Disclaimer:</strong> ${esc(info.disclaimer||'—')}
        </div>
      </div>`;
  } catch (e) {
    c.innerHTML = `<div class="state-container"><div class="state-icon">⚠️</div><div class="state-title">${esc(e.message)}</div></div>`;
  }
}

// ═══════════════════════════════════════════════════════
// PAGE: SYSTEM HEALTH
// ═══════════════════════════════════════════════════════
async function renderHealth() {
  const main = document.getElementById('main');
  main.innerHTML = `
    <div class="page-header">
      <div>
        <div class="page-title">System Health &amp; Diagnostics</div>
        <div class="page-subtitle">API connectivity, database status, model availability, and ingestion diagnostics</div>
      </div>
      <div class="page-actions">
        <a href="${API.DOCS_URL}" target="_blank" class="btn btn-primary btn-sm">📄 Open API Docs</a>
        <button class="btn btn-secondary btn-sm" onclick="renderHealth()">↻ Refresh</button>
      </div>
    </div>

    <div class="health-grid" id="health-cards">
      <div class="state-container"><div class="spinner"></div></div>
    </div>

    <div class="grid-2" style="margin-bottom:16px;">
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">📊</span>Database Statistics</div>
        <div id="health-db-stats"><div class="state-container"><div class="spinner"></div></div></div>
      </div>
      <div class="panel">
        <div class="panel-title"><span class="panel-title-icon">🧠</span>Model Status</div>
        <div id="health-model-stats"><div class="state-container"><div class="spinner"></div></div></div>
      </div>
    </div>

    <div class="panel" style="margin-bottom:16px;">
      <div class="panel-title"><span class="panel-title-icon">🔗</span>API Endpoints Reference</div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Method</th><th>Path</th><th>Description</th></tr></thead>
          <tbody>
            ${[
              ['GET',  '/api/health',           'Health check + DB + ML status'],
              ['GET',  '/api/statistics',        'Full event & alert statistics + distributions'],
              ['GET',  '/api/events',            'Paginated events (filtering, search)'],
              ['GET',  '/api/events/recent',     'Latest N events — used by live feed'],
              ['GET',  '/api/events/{id}',       'Single event detail + ML explanation'],
              ['GET',  '/api/alerts',            'Paginated alerts (filtering, status)'],
              ['GET',  '/api/alerts/{id}',       'Single alert detail'],
              ['PUT',  '/api/alerts/{id}/status','Acknowledge or close an alert'],
              ['POST', '/api/live-event',        'Inject a live event through the ML pipeline'],
              ['GET',  '/api/model-info',        'RF + IF model metadata + SHAP importance'],
              ['GET',  '/api/explain/{id}',      'Per-event XAI breakdown (requires ML models)'],
              ['GET',  '/api/docs',              'Swagger UI — interactive API documentation'],
              ['GET',  '/api/redoc',             'ReDoc — alternative API documentation'],
              ['GET',  '/health',                'Legacy health (Streamlit-compatible)'],
              ['GET',  '/events',                'Legacy events endpoint'],
              ['GET',  '/alerts',                'Legacy alerts endpoint'],
              ['POST', '/live-event',            'Legacy live event endpoint'],
            ].map(([m, p, d]) => `
              <tr>
                <td><span class="badge ${m === 'POST' ? 'live' : m === 'PUT' ? 'info' : 'hist'}">${m}</span></td>
                <td class="primary" style="font-family:var(--font-mono);font-size:11px;">${p}</td>
                <td style="font-size:11px;">${d}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </div>

    <div class="terminal">
      <div class="terminal-header">
        <div class="terminal-dot red"></div>
        <div class="terminal-dot yellow"></div>
        <div class="terminal-dot green"></div>
        <div class="terminal-title">HEALTH CHECK LOG</div>
      </div>
      <div class="terminal-body" id="health-log"></div>
    </div>`;

  const log = (stage, msg, status = 'SUCCESS') => {
    const el = document.getElementById('health-log');
    if (!el) return;
    const ts = new Date().toLocaleTimeString();
    el.insertAdjacentHTML('beforeend', `
      <div class="terminal-line">
        <span class="terminal-ts">${ts}</span>
        <span class="terminal-stage">${esc(stage.padEnd(14))}</span>
        <span class="terminal-msg">${esc(msg)}</span>
        <span class="terminal-status ${status}">${status}</span>
      </div>`);
    el.scrollTop = el.scrollHeight;
  };

  try {
    log('API HEALTH', 'Checking /api/health…', 'RUNNING');
    const h = await get('/api/health');
    log('API HEALTH', `Online · v${h.version} · DB: ${h.database} · Events: ${num(h.event_count)} · Alerts: ${num(h.alert_count)}`, 'SUCCESS');
    log('ML STATUS', `Models: ${h.ml_models}`, h.ml_available ? 'SUCCESS' : 'WARNING');

    document.getElementById('health-cards').innerHTML = [
      { icon: '🌐', label: 'API Server',      status: 'ONLINE', val: `FastAPI v${h.version}`, ok: true },
      { icon: '🗄️', label: 'SQLite Database', status: h.database_ok ? 'ONLINE' : 'ERROR', val: h.database, ok: h.database_ok },
      { icon: '🌲', label: 'Random Forest',   status: h.ml_available ? 'LOADED' : 'UNAVAIL', val: h.ml_available ? '100 estimators' : 'unavailable', ok: h.ml_available },
      { icon: '🔍', label: 'Isolation Forest',status: h.ml_available ? 'LOADED' : 'UNAVAIL', val: h.ml_available ? 'Anomaly detection' : 'unavailable', ok: h.ml_available },
      { icon: '📡', label: 'Live Ingestion',  status: 'ACTIVE', val: `${num(h.event_count)} events total`, ok: true },
      { icon: '🕐', label: 'Last Health Check',status: 'OK', val: formatTS(h.timestamp), ok: true },
    ].map(c => `
      <div class="health-card">
        <div class="health-card-icon">${c.icon}</div>
        <div class="health-card-label">${c.label}</div>
        <div class="health-card-status ${c.ok ? 'ok' : (c.status === 'UNAVAIL' ? 'warn' : 'err')}">${c.status}</div>
        <div class="health-card-detail">${esc(c.val)}</div>
      </div>`).join('');

    log('STATISTICS', 'Loading /api/statistics…', 'RUNNING');
    const stats = await get('/api/statistics');
    log('STATISTICS', `Events: ${num(stats.total_events)} (live: ${num(stats.live_events)}, hist: ${num(stats.historical_events)}) · Alerts: ${num(stats.total_alerts)}`, 'SUCCESS');

    document.getElementById('health-db-stats').innerHTML = `
      <div style="display:flex;flex-direction:column;gap:2px;">
        ${[
          ['Total Events',    stats.total_events],
          ['Live (Ingested)', stats.live_events],
          ['Historical',      stats.historical_events],
          ['Total Alerts',    stats.total_alerts],
          ['Open Alerts',     stats.open_alerts],
          ['Acknowledged',    stats.acknowledged_alerts],
          ['Closed Alerts',   stats.closed_alerts],
          ['Critical Alerts', stats.critical_alerts],
          ['High Risk',       stats.high_alerts],
        ].map(([l, v]) => `
          <div class="detail-row">
            <span class="detail-label">${l}</span>
            <span class="detail-value" style="color:var(--text-primary);font-weight:600;">${num(v)}</span>
          </div>`).join('')}
      </div>
      <div style="margin-top:12px;font-size:11px;color:var(--text-muted);">${esc(stats.data_note||'')}</div>`;

    log('MODEL INFO', 'Loading /api/model-info…', 'RUNNING');
    const info = await get('/api/model-info');
    log('MODEL INFO', `RF estimators: ${info.rf_n_estimators || '?'} · Features: ${info.rf_n_features || '?'} · IF norm: ${info.if_normalization_source || '?'}`, 'SUCCESS');

    document.getElementById('health-model-stats').innerHTML = `
      <div style="display:flex;flex-direction:column;gap:2px;">
        ${[
          ['Models Loaded',    info.models_loaded ? '✅ Yes' : '❌ No'],
          ['RF Estimators',    info.rf_n_estimators ?? '—'],
          ['RF Features',      info.rf_n_features ?? '—'],
          ['IF Normalization', info.if_normalization_source || '—'],
          ['SHAP Features',    (info.global_feature_importance||[]).length],
          ['Load Error',       info.load_error || 'None ✓'],
        ].map(([l, v]) => `
          <div class="detail-row">
            <span class="detail-label">${l}</span>
            <span class="detail-value">${esc(String(v))}</span>
          </div>`).join('')}
      </div>
      <div style="margin-top:12px;font-size:11px;color:var(--text-muted);">${esc(info.disclaimer||'')}</div>`;

    log('API DOCS', `Swagger UI available at ${API.DOCS_URL} · ReDoc at /api/redoc`, 'SUCCESS');
    log('HEALTH', 'All health checks complete ✓', 'SUCCESS');
  } catch (e) {
    log('HEALTH', `Check failed: ${e.message}`, 'ERROR');
    const cards = document.getElementById('health-cards');
    if (cards) cards.innerHTML = `
      <div class="state-container">
        <div class="state-icon">⚠️</div>
        <div class="state-title">Backend unreachable</div>
        <div class="state-detail">${esc(e.message)}</div>
        <div style="margin-top:12px;font-size:11px;color:var(--text-muted);">
          Start the backend: <code style="background:rgba(0,0,0,0.3);padding:2px 6px;border-radius:4px;">uvicorn backend.main:app --host 127.0.0.1 --port 8000</code>
        </div>
      </div>`;
  }
}

// ═══════════════════════════════════════════════════════
// SHARED: SHOW EVENT DETAIL
// ═══════════════════════════════════════════════════════
async function showEventDetail(id) {
  openDrawer(`<div class="state-container"><div class="spinner"></div></div>`, `Event #${id}`);
  try {
    const e = await get(`/api/events/${id}`);
    const reasons = (e.alert_reasons || '').split(';').map(r => r.trim()).filter(Boolean);

    openDrawer(`
      <div style="text-align:center;padding:16px 0;">
        <div class="risk-score-big ${e.final_risk_level}">${scoreStr(e.final_risk_score)}</div>
        <div style="margin-top:8px;display:flex;justify-content:center;gap:6px;">
          ${badge(e.final_risk_level)}
          ${e.is_live ? badge('live','LIVE') : badge('hist','HISTORICAL')}
        </div>
      </div>

      <div class="panel-title" style="margin-top:8px;">Event Details</div>
      ${[
        ['Event ID',      `#${e.event_id}`],
        ['Timestamp',     formatTS(e.timestamp)],
        ['Event Type',    eventTypeName(e.event_type)],
        ['User',          e.username || '—'],
        ['Device',        e.device_id || '—'],
        ['Login Hour',    `${e.login_hour}:00`],
        ['TGT Requests',  num(e.tgt_requests)],
        ['ST Requests',   num(e.service_ticket_requests)],
        ['Pre-Auth Fail', num(e.preauth_failures)],
        ['Data Transfer', `${num(e.data_transfer_mb)} MB`],
        ['Beh. Risk Idx', `${num(e.behavioral_risk_indicator)}/5`],
      ].map(([l, v]) => `
        <div class="detail-row">
          <span class="detail-label">${l}</span>
          <span class="detail-value">${esc(String(v))}</span>
        </div>`).join('')}

      ${(e.rf_probability != null || e.if_anomaly_score != null) ? `
        <div class="panel-title" style="margin-top:16px;">ML Inference Results</div>
        <div class="detail-row"><span class="detail-label">RF Probability</span><span class="detail-value">${pct(e.rf_probability)}</span></div>
        <div class="detail-row"><span class="detail-label">IF Anomaly Score</span><span class="detail-value">${pct(e.if_anomaly_score)}</span></div>
        <div style="font-size:10px;color:var(--text-muted);margin-top:4px;padding:6px;background:rgba(0,212,255,0.03);border-radius:var(--radius-sm);">
          RF and IF scores are ML-based indicators from synthetic-trained models.
        </div>` : ''}

      ${reasons.length ? `
        <div class="panel-title" style="margin-top:16px;">Risk Factors</div>
        <ul style="list-style:none;display:flex;flex-direction:column;gap:6px;">
          ${reasons.map(r => `<li style="display:flex;gap:8px;font-size:12px;color:var(--text-secondary);"><span style="color:var(--high);">⚑</span>${esc(r)}</li>`).join('')}
        </ul>` : ''}

      <button class="btn btn-ghost btn-sm" style="margin-top:16px;" onclick="navigate('xai');setTimeout(()=>{const el=document.getElementById('xai-event-id');if(el){el.value=${id};document.querySelectorAll('.tab-btn')[1]?.click();}},200);">
        🧠 Explain in XAI →
      </button>`,
      `Event #${id} Details`
    );
    document.querySelector('.drawer-footer').innerHTML = `<button class="btn btn-ghost btn-sm" onclick="closeDrawer()">Close</button>`;
  } catch (e) {
    openDrawer(`<div class="state-container"><div class="state-icon">⚠️</div><div class="state-title">${esc(e.message)}</div></div>`, 'Error');
  }
}

// ═══════════════════════════════════════════════════════
// APP INIT
// ═══════════════════════════════════════════════════════
function initApp() {
  applyChartDefaults();
  startClock();
  initParticles();

  // Nav click handlers
  document.querySelectorAll('.nav-item[data-page]').forEach(el => {
    el.addEventListener('click', () => navigate(el.dataset.page));
  });

  // Drawer close
  const drawerCloseBtn = document.getElementById('drawer-close-btn');
  if (drawerCloseBtn) drawerCloseBtn.addEventListener('click', closeDrawer);

  // Initial header status + periodic refresh
  refreshHeaderStatus();
  setInterval(refreshHeaderStatus, 30000);

  // Navigate to dashboard
  navigate('dashboard');
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}
