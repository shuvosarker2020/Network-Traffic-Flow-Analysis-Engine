/**
 * AegisFlow Main Application Frontend Logic
 */

let currentTab = 'overview';
let currentUser = null;
let authBootstrapped = false;
let autoRefreshTimer = null;
let adminUsersCache = [];
let adminOptionsCache = { tabs: [], devices: [], interfaces: [], sites: [], upstreams: [] };
let editingUsername = null;
let leafletMap = null;
let leafletFlowLayer = null;
let ws = null;
let lastHiddenAt = 0;

// Ensure all /api/ calls carry session cookie & handle 401/403 globally
const _nativeFetch = window.fetch.bind(window);
window.fetch = async function(input, init = {}) {
  const urlStr = typeof input === 'string' ? input : (input && input.url ? input.url : '');
  const isApi = urlStr.startsWith('/api/') || urlStr.includes('/api/v1/');
  const opts = isApi ? { credentials: 'same-origin', ...init } : init;
  const res = await _nativeFetch(input, opts);
  if (isApi && !urlStr.includes('/api/v1/auth/login') && !urlStr.includes('/api/v1/auth/me')) {
    if (res.status === 401) {
      currentUser = null;
      showLoginOverlay('Session expired. Please sign in again.');
    } else if (res.status === 403 && !urlStr.includes('/api/v1/auth/')) {
      showToast('Access denied by your account permissions.', 'error');
    }
  }
  return res;
};

async function fetchWithTimeout(url, options = {}, timeoutMs = 20000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function setQueryStatus(state, message = '', elapsedSec = null) {
  const pill = document.getElementById('query-status-pill');
  const patStatus = document.getElementById('pat-query-status');
  const filterBtn = document.getElementById('btn-pat-filter');

  if (state === 'working') {
    const html = `<i class="fa-solid fa-spinner fa-spin text-cyan-400"></i><span class="text-cyan-300">${message || 'Working...'}</span>`;
    if (pill) {
      pill.className = 'px-2.5 py-1 rounded-lg bg-cyan-950/60 border border-cyan-500/40 text-xs font-mono flex items-center space-x-1.5';
      pill.innerHTML = html;
    }
    if (patStatus) {
      patStatus.className = 'mt-1.5 text-[11px] font-mono flex items-center space-x-1.5';
      patStatus.innerHTML = html;
    }
    if (filterBtn) {
      filterBtn.disabled = true;
      filterBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i><span>Working...</span>';
    }
  } else if (state === 'complete') {
    const timeStr = elapsedSec !== null ? ` (${elapsedSec.toFixed(2)}s)` : '';
    const html = `<i class="fa-solid fa-circle-check text-emerald-400"></i><span class="text-emerald-300">${message || 'Complete'}${timeStr}</span>`;
    if (pill) {
      pill.className = 'px-2.5 py-1 rounded-lg bg-emerald-950/50 border border-emerald-500/40 text-xs font-mono flex items-center space-x-1.5';
      pill.innerHTML = html;
    }
    if (patStatus) {
      patStatus.className = 'mt-1.5 text-[11px] font-mono flex items-center space-x-1.5';
      patStatus.innerHTML = html;
    }
    if (filterBtn) {
      filterBtn.disabled = false;
      filterBtn.innerHTML = '<i class="fa-solid fa-magnifying-glass-chart"></i><span>Filter</span>';
    }
  } else if (state === 'error') {
    const html = `<i class="fa-solid fa-triangle-exclamation text-rose-400"></i><span class="text-rose-300">${message || 'Query failed or timed out'}</span>`;
    if (pill) {
      pill.className = 'px-2.5 py-1 rounded-lg bg-rose-950/50 border border-rose-500/40 text-xs font-mono flex items-center space-x-1.5';
      pill.innerHTML = html;
    }
    if (patStatus) {
      patStatus.className = 'mt-1.5 text-[11px] font-mono flex items-center space-x-1.5';
      patStatus.innerHTML = html;
    }
    if (filterBtn) {
      filterBtn.disabled = false;
      filterBtn.innerHTML = '<i class="fa-solid fa-magnifying-glass-chart"></i><span>Filter</span>';
    }
  }
}

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') {
    lastHiddenAt = Date.now();
  } else if (document.visibilityState === 'visible') {
    // Reconnect WebSocket if dropped while laptop was locked/asleep
    if (!ws || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING) {
      initWebSocket();
    }
    if (lastHiddenAt && (Date.now() - lastHiddenAt) > 10000) {
      refreshCurrentTab();
    }
  }
});

const UI_STATE_KEY = 'aegisflow_ui_state_v1';
const PERSISTED_INPUT_IDS = [
  'pat-src-as', 'pat-dst-as', 'pat-src-country', 'pat-dst-country',
  'pat-src-prefix', 'pat-dst-prefix', 'pat-prefix-mask', 'pat-ip-version', 'pat-min-mbps', 'pat-in-if',
  'pat-device', 'pat-device-name', 'pat-if-desc', 'pat-app', 'pat-dscp',
  'pat-direction', 'pat-upstream', 'pat-service', 'pat-time',
  'pat-start-datetime', 'pat-end-datetime',
  'if-filter-hostname', 'if-filter-desc'
];

function saveUIState() {
  try {
    const inputs = {};
    PERSISTED_INPUT_IDS.forEach(id => {
      const el = document.getElementById(id);
      if (el) inputs[id] = el.value;
    });
    const state = {
      currentTab,
      currentPatternViewMode: typeof currentPatternViewMode !== 'undefined' ? currentPatternViewMode : 'sankey',
      currentBarCategory: typeof currentBarCategory !== 'undefined' ? currentBarCategory : 'providers',
      currentIfStatusFilter: typeof currentIfStatusFilter !== 'undefined' ? currentIfStatusFilter : '',
      inputs
    };
    sessionStorage.setItem(UI_STATE_KEY, JSON.stringify(state));
  } catch (e) {}
}

function restoreUIStateInputs() {
  try {
    const raw = sessionStorage.getItem(UI_STATE_KEY);
    if (!raw) return null;
    const state = JSON.parse(raw);
    if (state.inputs) {
      Object.entries(state.inputs).forEach(([id, val]) => {
        const el = document.getElementById(id);
        if (el && val !== undefined && val !== null && val !== '') {
          el.value = val;
        }
      });
    }
    if (state.currentPatternViewMode && typeof currentPatternViewMode !== 'undefined') {
      currentPatternViewMode = state.currentPatternViewMode;
    }
    if (state.currentBarCategory && typeof currentBarCategory !== 'undefined') {
      currentBarCategory = state.currentBarCategory;
    }
    if (state.currentIfStatusFilter !== undefined && typeof currentIfStatusFilter !== 'undefined') {
      currentIfStatusFilter = state.currentIfStatusFilter;
    }
    return state;
  } catch (e) {
    return null;
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  initCharts();
  initClock();
  registerPWA();
  await initAuthSession();
});

function startAuthenticatedApp(user) {
  currentUser = user;
  hideLoginOverlay();
  applyUserPermissionsUI(user);

  if (!authBootstrapped) {
    authBootstrapped = true;
    initWebSocket();
    loadRetentionStatus();
    if (user.role === 'admin') {
      pollAttackStatus();
    }
    autoRefreshTimer = setInterval(() => {
      if (currentUser && document.visibilityState === 'visible' && currentTab !== 'pattern' && currentTab !== 'admin') {
        refreshCurrentTab();
      }
    }, 15000);
  }

  const saved = restoreUIStateInputs();
  let startTab = (saved && saved.currentTab) ? saved.currentTab : 'overview';
  if (!isTabAllowedForCurrentUser(startTab)) {
    const allowed = (user.scope && user.scope.allowed_tabs && user.scope.allowed_tabs.length) ? user.scope.allowed_tabs : ['overview'];
    startTab = allowed[0];
  }
  switchTab(startTab);

  if (user.must_change_password) {
    showToast('Security notice: Please change the default administrator password using the key icon in the top bar.', 'warning');
  }
}

function isTabAllowedForCurrentUser(tabId) {
  if (!currentUser) return false;
  if (currentUser.role === 'admin') return true;
  if (tabId === 'admin') return false;
  const allowed = (currentUser.scope && currentUser.scope.allowed_tabs) ? currentUser.scope.allowed_tabs : [];
  return allowed.length === 0 || allowed.includes(tabId);
}

function showLoginOverlay(errMsg = '') {
  const ov = document.getElementById('auth-login-overlay');
  if (ov) ov.classList.remove('hidden');
  const errBox = document.getElementById('login-error-box');
  if (errBox) {
    if (errMsg) {
      errBox.innerText = errMsg;
      errBox.classList.remove('hidden');
    } else {
      errBox.classList.add('hidden');
    }
  }
}

function hideLoginOverlay() {
  const ov = document.getElementById('auth-login-overlay');
  if (ov) ov.classList.add('hidden');
  const errBox = document.getElementById('login-error-box');
  if (errBox) errBox.classList.add('hidden');
}

async function initAuthSession() {
  try {
    const res = await fetch('/api/v1/auth/me');
    const data = await res.json();
    if (data && data.authenticated && data.user) {
      startAuthenticatedApp(data.user);
    } else {
      showLoginOverlay('');
    }
  } catch (e) {
    showLoginOverlay('Unable to reach authentication service.');
  }
}

async function submitLogin(event) {
  event.preventDefault();
  const u = (document.getElementById('login-username')?.value || '').trim();
  const p = document.getElementById('login-password')?.value || '';
  const btn = document.getElementById('btn-login-submit');
  const errBox = document.getElementById('login-error-box');
  if (errBox) errBox.classList.add('hidden');
  if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i><span>Signing in...</span>'; }
  try {
    const res = await fetch('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p })
    });
    const data = await res.json();
    if (!res.ok) {
      showLoginOverlay(data.error || 'Invalid username or password');
      return;
    }
    const pwEl = document.getElementById('login-password');
    if (pwEl) pwEl.value = '';
    startAuthenticatedApp(data.user);
    showToast(`Signed in as ${data.user.username} (${data.user.role.toUpperCase()})`, 'success');
  } catch (e) {
    showLoginOverlay('Login request failed. Please try again.');
  } finally {
    if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-right-to-bracket"></i><span>Sign In</span>'; }
  }
}

async function logoutUser() {
  try {
    await fetch('/api/v1/auth/logout', { method: 'POST' });
  } catch (e) {}
  currentUser = null;
  authBootstrapped = false;
  if (autoRefreshTimer) { clearInterval(autoRefreshTimer); autoRefreshTimer = null; }
  if (ws) { try { ws.close(); } catch (e) {} ws = null; }
  document.getElementById('header-user-bar')?.classList.add('hidden');
  showLoginOverlay('');
  showToast('Signed out successfully', 'info');
}

function applyUserPermissionsUI(user) {
  const isAdmin = user && user.role === 'admin';
  const userBar = document.getElementById('header-user-bar');
  if (userBar) userBar.classList.remove('hidden');
  const unameEl = document.getElementById('header-username');
  if (unameEl) unameEl.innerText = user.username;
  const roleBadge = document.getElementById('header-role-badge');
  if (roleBadge) {
    roleBadge.innerText = isAdmin ? 'ADMIN' : 'USER';
    roleBadge.className = isAdmin
      ? 'px-1.5 py-0.2 rounded text-[9px] font-bold uppercase bg-cyan-500/20 text-cyan-300 border border-cyan-500/30'
      : 'px-1.5 py-0.2 rounded text-[9px] font-bold uppercase bg-amber-500/20 text-amber-300 border border-amber-500/30';
  }

  // Scope summary badge for restricted users
  const scopeBadge = document.getElementById('header-scope-badge');
  if (scopeBadge) {
    const sc = user.scope || {};
    const parts = [];
    if ((sc.allowed_devices || []).length) parts.push(`${sc.allowed_devices.length} dev`);
    if ((sc.allowed_interfaces || []).length) parts.push(`${sc.allowed_interfaces.length} if`);
    if ((sc.allowed_asns || []).length) parts.push(`${sc.allowed_asns.length} AS`);
    if ((sc.allowed_prefixes || []).length) parts.push(`${sc.allowed_prefixes.length} pfx`);
    if ((sc.allowed_sites || []).length) parts.push(`${sc.allowed_sites.length} site`);
    if ((sc.allowed_upstreams || []).length) parts.push(`${sc.allowed_upstreams.length} up`);
    if (sc.allowed_ip_versions) parts.push(`IPv${sc.allowed_ip_versions}`);
    if (!isAdmin && parts.length) {
      scopeBadge.innerText = `Limited: ${parts.join(' · ')}`;
      scopeBadge.classList.remove('hidden');
    } else {
      scopeBadge.classList.add('hidden');
    }
  }

  // Show/hide admin-only controls
  document.querySelectorAll('[data-admin-only="true"]').forEach(el => {
    if (isAdmin) el.classList.remove('hidden');
    else el.classList.add('hidden');
  });

  // Show/hide sidebar tabs based on allowed_tabs
  document.querySelectorAll('.nav-btn[data-tab-id]').forEach(btn => {
    const tid = btn.getAttribute('data-tab-id');
    if (tid === 'admin') {
      if (isAdmin) btn.classList.remove('hidden');
      else btn.classList.add('hidden');
    } else if (isTabAllowedForCurrentUser(tid)) {
      btn.classList.remove('hidden');
    } else {
      btn.classList.add('hidden');
    }
  });
}

function registerPWA() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/static/sw.js').catch(() => {});
  }
}

function toggleMobileSidebar() {
  const sidebar = document.getElementById('app-sidebar');
  if (sidebar) {
    sidebar.classList.toggle('-translate-x-full');
  }
}

function initClock() {
  const clockEl = document.getElementById('live-clock');
  const update = () => {
    const now = new Date();
    const offsetMin = -now.getTimezoneOffset();
    const sign = offsetMin >= 0 ? '+' : '-';
    const hrs = Math.floor(Math.abs(offsetMin) / 60);
    const mins = Math.abs(offsetMin) % 60;
    const tz = `Local (GMT${sign}${hrs}${mins ? ':' + String(mins).padStart(2, '0') : ''})`;
    clockEl.innerText = `${now.toLocaleTimeString([], { hour12: false })} ${tz}`;
  };
  update();
  setInterval(update, 1000);
}

function initWebSocket() {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${protocol}//${window.location.host}/ws/live`;
  try {
    ws = new WebSocket(wsUrl);
    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'KPI_TICK') {
          updateKpis(msg.data);
        } else if (msg.type === 'ATTACK_TICK') {
          updateAttackStatusUI(msg.data);
        } else if (msg.type === 'FLOWSPEC_EVENT') {
          const ev = msg.data || {};
          const act = ev.action || 'UPDATED';
          const dst = ev.rule?.match?.destination_prefix || '';
          showToast(`FlowSpec ${act}${dst ? ': ' + dst : ''}`, act === 'FAILED' ? 'error' : 'success');
          if (currentTab === 'flowspec') loadFlowSpec();
          else if (currentTab === 'security') loadSecurity();
          refreshFlowSpecBadge();
        }
      } catch (e) { }
    };
    ws.onclose = () => {
      setTimeout(initWebSocket, 5000);
    };
  } catch (e) { }
}

function switchTab(tabId) {
  if (currentUser && !isTabAllowedForCurrentUser(tabId)) {
    showToast(`Access to '${tabId}' is restricted for your account.`, 'error');
    return;
  }
  currentTab = tabId;
  saveUIState();

  // Update nav buttons
  document.querySelectorAll('.nav-btn').forEach(btn => {
    btn.className = "nav-btn w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-sm font-medium transition text-slate-400 hover:text-white hover:bg-slate-800/60";
  });
  const activeBtn = document.getElementById(`nav-${tabId}`);
  if (activeBtn) {
    activeBtn.className = "nav-btn w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-sm font-medium transition text-white bg-cyan-600/20 border border-cyan-500/30";
  }

  // Hide all tabs, show selected
  document.querySelectorAll('.tab-pane').forEach(el => el.classList.add('hidden'));
  const activePane = document.getElementById(`tab-${tabId}`);
  if (activePane) activePane.classList.remove('hidden');

  // Close mobile sidebar on tab selection
  const sidebar = document.getElementById('app-sidebar');
  if (sidebar && !sidebar.classList.contains('-translate-x-full')) {
    sidebar.classList.add('-translate-x-full');
  }

  // Trigger tab-specific loaders and resize charts
  setTimeout(() => {
    if (tabId === 'overview') loadOverview();
    else if (tabId === 'upstreams') { loadUpstreamData(); loadMultiParameterFlows('IP_TO_IP'); }
    else if (tabId === 'pattern') loadPatternStudio();
    else if (tabId === 'top-talkers') loadTopTalkers();
    else if (tabId === 'peering') loadPeering();
    else if (tabId === 'interfaces') loadInterfaces();
    else if (tabId === 'geomap') loadGeoMap();
    else if (tabId === 'security') loadSecurity();
    else if (tabId === 'flowspec') loadFlowSpec();
    else if (tabId === 'qos') loadQoS();
    else if (tabId === 'capacity') loadCapacityForecast();
    else if (tabId === 'billing') loadBilling();
    else if (tabId === 'reports') loadReports();
    else if (tabId === 'devices') loadDevicesList();
    else if (tabId === 'explorer') queryRawFlows();
    else if (tabId === 'admin') { loadAdminUsers(); loadAdminConfig(); }

    window.dispatchEvent(new Event('resize'));
  }, 50);
}

function refreshCurrentTab() {
  switchTab(currentTab);
}

// ================= LOADERS =================

async function loadOverview() {
  try {
    const results = await Promise.allSettled([
      fetchWithTimeout('/api/v1/overview?minutes=60', {}, 20000).then(r => r.json()),
      fetchWithTimeout('/api/v1/throughput-timeseries?minutes=60', {}, 20000).then(r => r.json()),
      fetchWithTimeout('/api/v1/applications?limit=6&minutes=60', {}, 20000).then(r => r.json()),
      fetchWithTimeout('/api/v1/directions?minutes=60', {}, 20000).then(r => r.json())
    ]);

    if (results[0].status === 'fulfilled') updateKpis(results[0].value);
    if (results[1].status === 'fulfilled') updateThroughputChart(results[1].value);
    if (results[2].status === 'fulfilled') updateAppPieChart(results[2].value);
    if (results[3].status === 'fulfilled') updateDirectionPieChart(results[3].value);
  } catch (e) {
    console.error('Failed to load overview:', e);
  }
}

function updateKpis(kpi) {
  if (!kpi) return;
  const gbps = (kpi.avg_gbps || 0).toFixed(2);
  document.getElementById('kpi-mbps').innerText = `${gbps} Gbps`;
  const splitEl = document.getElementById('kpi-ip-split');
  if (splitEl) {
    const v4Pct = Number(kpi.ipv4_pct ?? 0).toFixed(1);
    const v6Pct = Number(kpi.ipv6_pct ?? 0).toFixed(1);
    const v4G = (Number(kpi.ipv4_mbps || 0) / 1000).toFixed(2);
    const v6G = (Number(kpi.ipv6_mbps || 0) / 1000).toFixed(2);
    const v6Cls = Number(kpi.ipv6_mbps || 0) > 0 ? 'text-purple-400 font-semibold' : 'text-slate-500';
    splitEl.innerHTML = `<span class="text-cyan-400">v4</span> ${v4Pct}% (${v4G}G) · <span class="${v6Cls}">v6 ${v6Pct}% (${v6G}G)</span>`;
  }
  document.getElementById('kpi-pps').innerText = `${Math.round((kpi.avg_pps || 0) / 1000)} kpps`;
  document.getElementById('kpi-flows').innerText = (kpi.total_flows || 0).toLocaleString();
  document.getElementById('kpi-devices').innerText = (kpi.active_devices || 0).toLocaleString();
}

async function loadTopTalkers() {
  try {
    const [srcRes, dstRes, convRes] = await Promise.all([
      fetch('/api/v1/top-talkers/sources?limit=8&minutes=60'),
      fetch('/api/v1/top-talkers/destinations?limit=8&minutes=60'),
      fetch('/api/v1/conversations?limit=12&minutes=60')
    ]);

    const sources = await srcRes.json();
    const destinations = await dstRes.json();
    const convs = await convRes.json();

    // Render Sources
    const srcTbody = document.getElementById('table-top-sources');
    srcTbody.innerHTML = sources.map(s => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2 text-cyan-400 font-semibold">${s.src_ip}</td>
        <td class="py-2 text-slate-300">${s.src_country} · ${s.src_as_name || 'AS'}</td>
        <td class="py-2 text-slate-400">${s.src_cloud}</td>
        <td class="py-2 text-right text-emerald-400 font-bold">${s.mbps} Mbps</td>
        <td class="py-2 text-right text-slate-400">${formatBytes(s.bytes)}</td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="py-3 text-center text-slate-500">No data</td></tr>';

    // Render Destinations
    const dstTbody = document.getElementById('table-top-destinations');
    dstTbody.innerHTML = destinations.map(d => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2 text-blue-400 font-semibold">${d.dst_ip}</td>
        <td class="py-2 text-slate-300">${d.dst_country} · ${d.dst_as_name || 'AS'}</td>
        <td class="py-2 text-slate-400">${d.dst_cloud}</td>
        <td class="py-2 text-right text-emerald-400 font-bold">${d.mbps} Mbps</td>
        <td class="py-2 text-right text-slate-400">${formatBytes(d.bytes)}</td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="py-3 text-center text-slate-500">No data</td></tr>';

    // Render Conversations
    const convTbody = document.getElementById('table-conversations');
    convTbody.innerHTML = convs.map(c => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2 text-cyan-400">${c.src_ip} <span class="text-slate-500">(${c.src_country})</span></td>
        <td class="py-2 text-blue-400">${c.dst_ip} <span class="text-slate-500">(${c.dst_country})</span></td>
        <td class="py-2 text-slate-200"><span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-[11px]">${c.application}</span></td>
        <td class="py-2 text-slate-400">${c.protocol === 6 ? 'TCP' : (c.protocol === 17 ? 'UDP' : 'ICMP')} / ${c.dst_port}</td>
        <td class="py-2"><span class="text-[10px] px-1.5 py-0.5 rounded ${c.flow_direction.includes('East-West') ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30' : 'bg-slate-800 text-slate-400'}">${c.flow_direction}</span></td>
        <td class="py-2 text-right text-emerald-400 font-semibold">${c.mbps} Mbps</td>
        <td class="py-2 text-right text-slate-400">${(c.packets || 0).toLocaleString()}</td>
      </tr>
    `).join('') || '<tr><td colspan="7" class="py-3 text-center text-slate-500">No data</td></tr>';

  } catch (e) {
    console.error('Failed to load top talkers:', e);
  }
}

async function loadPeering() {
  try {
    const [matrixRes, summaryRes] = await Promise.all([
      fetch('/api/v1/peering/matrix?limit=15&minutes=60'),
      fetch('/api/v1/peering/summary?minutes=60')
    ]);

    const matrix = await matrixRes.json();
    const summary = await summaryRes.json();

    updatePeeringRatioChart(summary.categories || []);

    const tbody = document.getElementById('table-asn-matrix');
    tbody.innerHTML = matrix.map(m => {
      const isCandidate = m.peering_candidate;
      return `
        <tr class="hover:bg-slate-800/40 font-mono">
          <td class="py-2.5 text-slate-300">AS${m.src_as} <span class="text-slate-500">(${m.src_as_name})</span></td>
          <td class="py-2.5 text-cyan-400 font-semibold">AS${m.dst_as} <span class="text-slate-400">(${m.dst_as_name})</span></td>
          <td class="py-2.5"><span class="px-2 py-0.5 rounded text-[10px] ${m.dst_as_category.includes('Peering') ? 'bg-emerald-500/20 text-emerald-400' : 'bg-amber-500/20 text-amber-400'}">${m.dst_as_category}</span></td>
          <td class="py-2.5 text-right font-semibold">${m.mbps} Mbps</td>
          <td class="py-2.5 text-right text-slate-300">$${(m.monthly_transit_cost_usd || 0).toLocaleString()} /mo</td>
          <td class="py-2.5 text-center">
            ${isCandidate ? `
              <span class="px-2 py-1 rounded bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-[11px] font-semibold">
                <i class="fa-solid fa-handshake mr-1"></i> Peer via IXP
              </span>
            ` : `
              <span class="text-slate-500 text-[11px]">Transit Required</span>
            `}
          </td>
        </tr>
      `;
    }).join('') || '<tr><td colspan="6" class="py-4 text-center text-slate-500">No ASN traffic recorded</td></tr>';

  } catch (e) {
    console.error('Failed to load peering:', e);
  }
}

let currentIfStatusFilter = '';
let activeIfHistoryCtx = null;
let chartInterfaceHistory = null;
let activeSubnetHistoryCtx = null;
let chartSubnetHistory = null;

function formatRateMbps(mbps) {
  const v = Number(mbps || 0);
  if (v >= 1000) {
    return `${v.toLocaleString()} Mbps<div class="text-[10px] text-slate-400">${(v / 1000).toFixed(2)} Gbps</div>`;
  }
  return `${v.toLocaleString()} Mbps`;
}

function filterInterfacesByStatus(status) {
  currentIfStatusFilter = (currentIfStatusFilter === status && status !== '') ? '' : status;
  ['', 'SATURATED', 'WARNING', 'HEALTHY'].forEach(st => {
    const id = st === '' ? 'btn-if-status-all' : `btn-if-status-${st}`;
    const btn = document.getElementById(id);
    if (!btn) return;
    if (st === currentIfStatusFilter) {
      btn.classList.add('ring-2', 'ring-cyan-400');
    } else {
      btn.classList.remove('ring-2', 'ring-cyan-400');
    }
  });
  loadInterfaces();
}

async function loadInterfaces() {
  const t0 = performance.now();
  setQueryStatus('working', 'Loading interface utilization...');
  try {
    const devFilter = document.getElementById('if-filter-hostname')?.value.trim() || '';
    const descFilter = document.getElementById('if-filter-desc')?.value.trim() || '';
    const params = new URLSearchParams({ limit: '100', minutes: '15' });
    if (devFilter) params.set('device_name', devFilter);
    if (descFilter) params.set('if_description', descFilter);
    if (currentIfStatusFilter) params.set('status', currentIfStatusFilter);

    const [utilRes, sites] = await Promise.all([
      fetchWithTimeout(`/api/v1/interfaces/utilization?${params.toString()}`),
      fetchWithTimeout('/api/v1/site-to-site?minutes=60')
        .then(r => r.ok ? r.json() : [])
        .catch(() => [])
    ]);

    const utils = await utilRes.json();

    updateSiteToSiteChart(sites);

    const tbody = document.getElementById('table-interface-util');
    if (!utils || !utils.length) {
      tbody.innerHTML = '<tr><td colspan="10" class="py-6 text-center text-slate-500">No interface utilization telemetry matching filter.</td></tr>';
      return;
    }
    tbody.innerHTML = utils.map(u => {
      const pct = u.utilization_pct;
      const isSaturated = u.status === 'SATURATED';
      const isWarning = u.status === 'WARNING';
      const barColor = isSaturated ? 'bg-red-500' : (isWarning ? 'bg-amber-500' : 'bg-cyan-500');
      const badgeClass = isSaturated ? 'bg-red-500/20 text-red-400 border-red-500/30' : (isWarning ? 'bg-amber-500/20 text-amber-400 border-amber-500/30' : 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30');
      const safeIf = (u.if_name || '').replace(/'/g, "\\'");
      const safeAlias = (u.if_alias || '').replace(/'/g, "\\'");
      const safeDev = (u.device_name || '').replace(/'/g, "\\'");
      const inVal = u.in_mbps !== undefined ? u.in_mbps : (u.current_in_mbps || 0);
      const outVal = u.out_mbps !== undefined ? u.out_mbps : (u.snmp_out_mbps || 0);

      return `
        <tr class="hover:bg-slate-800/40">
          <td class="py-2.5 pr-3 font-semibold">
            <button onclick="openDeviceDetailsModal('${u.device_id}')" class="text-slate-200 hover:text-cyan-400 underline decoration-slate-600 hover:decoration-cyan-400 text-left">${u.device_name}</button>
          </td>
          <td class="py-2.5 pr-3"><span class="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] text-slate-300">${u.vendor}</span></td>
          <td class="py-2.5 pr-3 text-slate-400">${u.site}</td>
          <td class="py-2.5 pr-3">
            <button onclick="openInterfaceHistoryModal('${u.device_id}', ${u.if_index}, '${safeIf}', '${safeAlias}', '${safeDev}', '${u.speed_readable}')" class="text-cyan-400 hover:text-cyan-300 underline decoration-cyan-500/40 font-semibold text-left" title="Click to view traffic utilization history">${u.if_name}</button>
          </td>
          <td class="py-2.5 pr-3 text-slate-300 text-[11px] truncate max-w-xs" title="${u.if_alias || ''}">${u.if_alias || '-'}</td>
          <td class="py-2.5 pr-3 font-bold text-slate-300">${u.speed_readable}</td>
          <td class="py-2.5 pr-4 text-right font-semibold text-cyan-300">${formatRateMbps(inVal)}</td>
          <td class="py-2.5 pr-4 text-right font-semibold text-emerald-300">${formatRateMbps(outVal)}</td>
          <td class="py-2.5 pr-3">
            <div class="flex items-center space-x-2">
              <div class="flex-1 bg-slate-800 rounded-full h-2 overflow-hidden">
                <div class="${barColor} h-2 rounded-full transition-all" style="width: ${Math.min(100, pct)}%"></div>
              </div>
              <span class="text-[11px] font-bold w-12 text-right">${pct}%</span>
            </div>
          </td>
          <td class="py-2.5 text-center">
            <span class="px-2 py-0.5 rounded text-[10px] font-bold border ${badgeClass}">${u.status}</span>
          </td>
        </tr>
      `;
    }).join('') || '<tr><td colspan="10" class="py-4 text-center text-slate-500">No interface flows</td></tr>';
    setQueryStatus('complete', 'Interfaces loaded', (performance.now() - t0) / 1000);

  } catch (e) {
    console.error('Failed to load interfaces:', e);
    setQueryStatus('error', 'Interface query failed / timed out');
    const tbody = document.getElementById('table-interface-util');
    if (tbody) tbody.innerHTML = '<tr><td colspan="10" class="py-6 text-center text-rose-400">Query failed or timed out. Click Refresh or Apply Filter to retry.</td></tr>';
  }
}

async function loadGeoMap() {
  if (!leafletMap) {
    leafletMap = L.map('leaflet-map').setView([25, 10], 2);
    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
      attribution: '&copy; OpenStreetMap contributors &copy; CARTO',
      subdomains: 'abcd',
      maxZoom: 19
    }).addTo(leafletMap);
    leafletFlowLayer = L.layerGroup().addTo(leafletMap);
  }

  try {
    const res = await fetch('/api/v1/geomap?minutes=30');
    const flows = await res.json();
    leafletFlowLayer.clearLayers();

    flows.forEach(f => {
      if (f.src_lat && f.src_lon && f.dst_lat && f.dst_lon) {
        // Source Marker
        L.circleMarker([f.src_lat, f.src_lon], {
          radius: 5,
          color: '#06b6d4',
          fillColor: '#06b6d4',
          fillOpacity: 0.8
        }).bindPopup(`<b>${f.src_city}, ${f.src_country}</b><br/>Transmitted: ${formatBytes(f.bytes)}`).addTo(leafletFlowLayer);

        // Destination Marker
        L.circleMarker([f.dst_lat, f.dst_lon], {
          radius: 6,
          color: '#3b82f6',
          fillColor: '#3b82f6',
          fillOpacity: 0.8
        }).bindPopup(`<b>${f.dst_city}, ${f.dst_country}</b>`).addTo(leafletFlowLayer);

        // Flow Line Arc
        L.polyline([[f.src_lat, f.src_lon], [f.dst_lat, f.dst_lon]], {
          color: '#06b6d4',
          weight: 1.5,
          opacity: 0.5,
          dashArray: '5, 8'
        }).addTo(leafletFlowLayer);
      }
    });

    leafletMap.invalidateSize();
  } catch (e) {
    console.error('Failed to load geomap:', e);
  }
}

async function loadSecurity() {
  try {
    const [ddosRes, anomRes] = await Promise.all([
      fetch('/api/v1/security/ddos?window_minutes=15'),
      fetch('/api/v1/security/anomalies?window_minutes=15')
    ]);

    const attacks = await ddosRes.json();
    const anomalies = await anomRes.json();

    document.getElementById('sec-ddos-count').innerText = attacks.length;
    const lateralCount = anomalies.filter(a => a.category.includes('Lateral')).length;
    const scanCount = anomalies.filter(a => a.category.includes('Scan')).length;
    document.getElementById('sec-lateral-count').innerText = lateralCount;
    document.getElementById('sec-scan-count').innerText = scanCount;

    // Active Attack Cards
    window._lastSecurityAttacks = attacks;
    const cardsEl = document.getElementById('ddos-attack-cards');
    if (attacks.length === 0) {
      cardsEl.innerHTML = `
        <div class="p-6 text-center text-slate-500 font-mono text-xs rounded-lg border border-slate-800 bg-slate-900/30">
          <i class="fa-solid fa-circle-check text-emerald-400 text-lg mb-2"></i>
          <div>NO VOLUMETRIC ATTACKS DETECTED</div>
          <div class="text-[11px] text-slate-600 mt-1">Normal baseline traffic thresholds intact</div>
        </div>
      `;
    } else {
      const mBadge = (st) => {
        if (st === 'ACTIVE') return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
        if (st === 'PENDING_APPROVAL') return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
        if (st === 'DRY_RUN') return 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40';
        if (st === 'WHITELISTED') return 'bg-blue-500/20 text-blue-300 border-blue-500/40';
        return 'bg-slate-800 text-slate-400 border-slate-700';
      };
      cardsEl.innerHTML = attacks.map((att, idx) => `
        <div class="p-4 rounded-xl border border-red-500/40 bg-red-950/20 space-y-3">
          <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div class="space-y-1">
              <div class="flex flex-wrap items-center gap-2">
                <span class="px-2 py-0.5 rounded text-[10px] font-bold bg-red-500/30 text-red-400 border border-red-500/50">${att.severity}</span>
                <span class="px-2 py-0.5 rounded text-[10px] font-bold border ${mBadge(att.mitigation_state)}">${att.mitigation_state || 'UNMITIGATED'}</span>
                ${att.ip_version === 6 ? '<span class="px-1.5 py-0.5 rounded text-[10px] font-bold bg-purple-500/20 text-purple-300 border border-purple-500/40">IPv6</span>' : ''}
                <span class="text-sm font-bold text-white">${att.attack_type}</span>
                <span class="text-xs text-slate-400">Target: <strong class="text-cyan-400 font-mono">${att.target_ip}</strong></span>
              </div>
              <p class="text-xs text-slate-300 font-mono">${att.description}</p>
              <div class="text-[11px] text-slate-400">
                Metric: <strong class="text-red-400">${att.metric_value} ${att.unit}</strong> (Threshold: ${att.threshold} ${att.unit})
              </div>
            </div>
            <div class="flex flex-wrap items-center gap-2" data-admin-only="true">
              <button onclick="deployMitigationFromAttack(${idx}, 'discard')" class="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-bold text-xs flex items-center space-x-1.5 shadow-lg shadow-red-600/30 transition">
                <i class="fa-solid fa-shield"></i><span>Deploy FlowSpec</span>
              </button>
              <button onclick="deployMitigationFromAttack(${idx}, 'rate-limit')" class="px-3 py-1.5 rounded-lg bg-amber-600/80 hover:bg-amber-600 text-white text-xs font-bold transition">
                <span>Rate-Limit</span>
              </button>
              <button onclick="deployMitigationFromAttack(${idx}, 'rtbh')" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold border border-slate-700 transition">
                <span>RTBH</span>
              </button>
              <button onclick="customizeAttackFlowSpec(${idx})" class="px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 text-xs font-semibold border border-cyan-500/40 transition">
                <i class="fa-solid fa-sliders mr-1"></i><span>Customize Rule</span>
              </button>
            </div>
          </div>
          <div class="bg-black/40 border border-slate-800 p-3 rounded-lg text-[11px] font-mono text-emerald-400 overflow-x-auto">
            <div class="flex items-center justify-between mb-1.5">
              <span class="text-slate-500 text-[10px]">// Generated RFC 8955/8956 BGP FlowSpec Filter</span>
              <select onchange="switchAttackVendorPreview(${idx}, this.value)" class="bg-slate-900 border border-slate-700 rounded px-2 py-0.5 text-[10px] text-cyan-300">
                <option value="exabgp">ExaBGP</option>
                <option value="huawei_vrp">Huawei NE8000 VRP</option>
                <option value="cisco_iosxr">Cisco IOS-XR</option>
                <option value="juniper_junos">Juniper Junos</option>
                <option value="gobgp">GoBGP CLI</option>
                <option value="nokia_sros">Nokia SR OS</option>
              </select>
            </div>
            <pre id="att-fs-preview-${idx}" class="whitespace-pre-wrap">${_fsEsc(att.bgp_flowspec_rule || '')}</pre>
          </div>
        </div>
      `).join('');
    }

    // Anomalies Table
    const tbody = document.getElementById('table-security-anomalies');
    tbody.innerHTML = anomalies.map(a => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2.5 text-slate-400">${new Date(a.timestamp * 1000).toLocaleTimeString()}</td>
        <td class="py-2.5 text-slate-200"><span class="px-2 py-0.5 rounded text-[10px] bg-slate-800 border border-slate-700">${a.category}</span></td>
        <td class="py-2.5"><span class="px-1.5 py-0.5 rounded text-[10px] font-bold ${a.severity === 'HIGH' ? 'bg-amber-500/20 text-amber-400' : 'bg-red-500/20 text-red-400'}">${a.severity}</span></td>
        <td class="py-2.5 text-cyan-400 font-semibold">${a.source_ip}</td>
        <td class="py-2.5 text-blue-400 font-semibold">${a.target_ip}</td>
        <td class="py-2.5 text-slate-300 text-[11px]">${a.description}</td>
        <td class="py-2.5 text-center"><span class="px-2 py-0.5 rounded bg-red-500/20 text-red-400 text-[10px] font-bold">DETECTED</span></td>
      </tr>
    `).join('') || '<tr><td colspan="7" class="py-4 text-center text-slate-500">No anomalies detected</td></tr>';

  } catch (e) {
    console.error('Failed to load security:', e);
  }
}

async function deployMitigation(alertId, action) {
  try {
    const res = await fetch(`/api/v1/security/mitigate?alert_id=${encodeURIComponent(alertId)}&action=${encodeURIComponent(action)}`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Mitigation dispatch failed', 'error');
      return;
    }
    showToast(data.message || 'Mitigation dispatched', data.status === 'FAILED' ? 'error' : 'success');
    refreshFlowSpecBadge();
    refreshCurrentTab();
  } catch (e) {
    showToast('Mitigation dispatch failed', 'error');
  }
}

function switchAttackVendorPreview(idx, vendor) {
  const att = (window._lastSecurityAttacks || [])[idx];
  const el = document.getElementById(`att-fs-preview-${idx}`);
  if (!att || !el) return;
  const vr = att.vendor_rules?.[vendor];
  el.textContent = vr ? (typeof vr === 'object' ? (vr.announce || '') : String(vr)) : (att.bgp_flowspec_rule || '');
}

async function deployMitigationFromAttack(idx, actionType) {
  const att = (window._lastSecurityAttacks || [])[idx];
  if (!att) return;
  try {
    const payload = {
      alert_id: att.alert_id,
      target_ip: att.target_ip,
      attack_type: att.attack_type,
      match: att.recommended_match || { destination_prefix: att.target_ip },
      action: { type: actionType }
    };
    if (actionType === 'rate-limit') payload.rate_limit_mbps = 100;
    const res = await fetch('/api/v1/security/mitigate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Mitigation failed', 'error');
      return;
    }
    showToast(data.message || 'FlowSpec rule processed', data.status === 'FAILED' ? 'error' : 'success');
    refreshFlowSpecBadge();
    loadSecurity();
  } catch (e) {
    showToast('Mitigation dispatch failed', 'error');
  }
}

function customizeAttackFlowSpec(idx) {
  const att = (window._lastSecurityAttacks || [])[idx];
  if (!att) return;
  openFlowSpecRuleModal(att.recommended_match || { destination_prefix: att.target_ip }, att.recommended_action || { type: 'discard' });
}

// ================= CYBER THREAT & DDOS ATTACK SIMULATOR =================

let currentAttackStatus = { active: false };

async function pollAttackStatus() {
  try {
    const res = await fetch('/api/v1/simulate/attack/status');
    const data = await res.json();
    updateAttackStatusUI(data);
  } catch (e) { }
}

function updateAttackStatusUI(status) {
  currentAttackStatus = status || { active: false };
  const isActive = !!currentAttackStatus.active;

  // 1. Top Header button
  const btnHeaderStart = document.getElementById('btn-header-attack');
  const btnHeaderStop = document.getElementById('btn-header-stop-attack');
  if (btnHeaderStart && btnHeaderStop) {
    if (isActive) {
      btnHeaderStart.classList.add('hidden');
      btnHeaderStop.classList.remove('hidden');
      btnHeaderStop.innerHTML = `<i class="fa-solid fa-circle-stop mr-1.5 animate-pulse"></i><span>Stop Attack (${Number(currentAttackStatus.current_mbps || 0).toLocaleString()} Mbps)</span>`;
    } else {
      btnHeaderStart.classList.remove('hidden');
      btnHeaderStop.classList.add('hidden');
    }
  }

  // 2. Security Tab Console Controls
  const badgeSecStatus = document.getElementById('sec-attack-badge');
  const btnStart = document.getElementById('btn-sec-start-attack');
  const btnStop = document.getElementById('btn-sec-stop-attack');
  const liveBanner = document.getElementById('sec-attack-live-banner');

  if (badgeSecStatus) {
    if (isActive) {
      badgeSecStatus.className = "px-2.5 py-1 rounded bg-red-600/30 text-red-400 border border-red-500/50 text-xs font-mono font-bold flex items-center space-x-1.5 animate-pulse";
      badgeSecStatus.innerHTML = `<span class="w-2 h-2 rounded-full bg-red-500"></span><span>● ATTACK ACTIVE: ${currentAttackStatus.target_ip} (${currentAttackStatus.protocol})</span>`;
    } else {
      badgeSecStatus.className = "px-2.5 py-1 rounded bg-slate-800 text-slate-400 text-xs font-mono font-bold";
      badgeSecStatus.innerText = "● SYSTEM IDLE";
    }
  }

  if (btnStart) {
    btnStart.disabled = isActive;
    if (isActive) {
      btnStart.className = "px-4 py-2 rounded-lg bg-slate-800 text-slate-500 cursor-not-allowed text-xs font-bold flex items-center space-x-1.5";
    } else {
      btnStart.className = "px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white font-bold text-xs flex items-center space-x-1.5 shadow-lg shadow-red-600/30 transition cursor-pointer";
    }
  }

  if (btnStop) {
    btnStop.disabled = !isActive;
    if (isActive) {
      btnStop.className = "px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-bold text-xs flex items-center space-x-1.5 shadow-lg shadow-amber-600/30 transition cursor-pointer";
    } else {
      btnStop.className = "px-4 py-2 rounded-lg bg-slate-800 text-slate-600 cursor-not-allowed text-xs font-bold flex items-center space-x-1.5 border border-slate-700/50";
    }
  }

  // 3. Live metrics banner
  if (liveBanner) {
    if (isActive) {
      liveBanner.classList.remove('hidden');
      const elTarget = document.getElementById('live-atk-target');
      if (elTarget) elTarget.innerText = currentAttackStatus.target_ip;
      const elProto = document.getElementById('live-atk-proto');
      if (elProto) elProto.innerText = `${currentAttackStatus.protocol} (Port ${currentAttackStatus.target_port})`;
      const elRate = document.getElementById('live-atk-rate');
      if (elRate) elRate.innerText = `${Number(currentAttackStatus.current_mbps || 0).toLocaleString()} Mbps`;
      const elPps = document.getElementById('live-atk-pps');
      if (elPps) elPps.innerText = `${(currentAttackStatus.current_pps || 0).toLocaleString()} PPS`;
      const elPkts = document.getElementById('live-atk-pkts');
      if (elPkts) elPkts.innerText = `${(currentAttackStatus.total_packets || 0).toLocaleString()}`;
      const elTime = document.getElementById('live-atk-time');
      if (elTime) elTime.innerText = formatAttackTimer(currentAttackStatus.elapsed_seconds || 0);
    } else {
      liveBanner.classList.add('hidden');
    }
  }

  // 4. Modal controls (if open)
  const modalBtnStart = document.getElementById('btn-modal-start-attack');
  const modalBtnStop = document.getElementById('btn-modal-stop-attack');
  if (modalBtnStart && modalBtnStop) {
    modalBtnStart.disabled = isActive;
    modalBtnStop.disabled = !isActive;
    if (isActive) {
      modalBtnStart.className = "px-4 py-2 rounded-lg bg-slate-800 text-slate-500 cursor-not-allowed text-xs font-bold";
      modalBtnStop.className = "px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-bold text-xs shadow-lg transition";
    } else {
      modalBtnStart.className = "px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white font-bold text-xs shadow-lg shadow-red-600/30 transition";
      modalBtnStop.className = "px-4 py-2 rounded-lg bg-slate-800 text-slate-600 cursor-not-allowed text-xs font-bold";
    }
  }
}

function formatAttackTimer(sec) {
  const m = Math.floor(sec / 60).toString().padStart(2, '0');
  const s = Math.floor(sec % 60).toString().padStart(2, '0');
  return `${m}:${s}`;
}

function setAttackTarget(ip, label) {
  const input = document.getElementById('atk-target-ip');
  if (input) input.value = ip;
  const modalInput = document.getElementById('modal-atk-target-ip');
  if (modalInput) modalInput.value = ip;
  showToast(`Selected target victim: ${ip} (${label})`, 'info');
}

function onAttackProtocolChange(proto) {
  const portInput = document.getElementById('atk-target-port');
  const modalPortInput = document.getElementById('modal-atk-target-port');
  let defaultPort = 443;
  if (proto === 'UDP_DNS') defaultPort = 53;
  else if (proto === 'UDP_NTP') defaultPort = 123;
  else if (proto === 'HTTP') defaultPort = 80;
  else if (proto === 'LATERAL') defaultPort = 445;
  else if (proto === 'ICMP') defaultPort = 0;

  if (portInput) portInput.value = defaultPort;
  if (modalPortInput) modalPortInput.value = defaultPort;
}

async function startSimulatedAttack(fromModal = false) {
  const targetIp = (fromModal ? document.getElementById('modal-atk-target-ip')?.value : document.getElementById('atk-target-ip')?.value) || '10.0.1.50';
  const protocol = (fromModal ? document.getElementById('modal-atk-protocol')?.value : document.getElementById('atk-protocol')?.value) || 'TCP_SYN';
  const targetPort = (fromModal ? document.getElementById('modal-atk-target-port')?.value : document.getElementById('atk-target-port')?.value) || 443;
  const intensity = (fromModal ? document.getElementById('modal-atk-intensity')?.value : document.getElementById('atk-intensity')?.value) || 'high';

  try {
    const res = await fetch('/api/v1/simulate/attack/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target_ip: targetIp,
        protocol: protocol,
        target_port: parseInt(targetPort),
        intensity: intensity
      })
    });
    const data = await res.json();
    updateAttackStatusUI(data.campaign);
    showToast(data.message, 'warning');
    if (fromModal) closeAttackConsoleModal();
    switchTab('security');
  } catch (e) {
    showToast('Failed to start attack campaign', 'error');
  }
}

async function stopSimulatedAttack() {
  try {
    const res = await fetch('/api/v1/simulate/attack/stop', { method: 'POST' });
    const data = await res.json();
    updateAttackStatusUI(data.campaign);
    showToast(data.message, 'success');
    if (currentTab === 'security') {
      setTimeout(loadSecurity, 600);
    }
  } catch (e) {
    showToast('Failed to stop attack campaign', 'error');
  }
}

function openAttackConsoleModal() {
  const modal = document.getElementById('modal-attack-console');
  if (modal) modal.classList.remove('hidden');
}

function closeAttackConsoleModal() {
  const modal = document.getElementById('modal-attack-console');
  if (modal) modal.classList.add('hidden');
}

// Legacy alias
function triggerSimulatedAttack() {
  openAttackConsoleModal();
}

async function loadQoS() {
  try {
    const [breakdownRes, complianceRes] = await Promise.all([
      fetch('/api/v1/qos/breakdown?minutes=60'),
      fetch('/api/v1/qos/compliance?minutes=60')
    ]);

    const breakdown = await breakdownRes.json();
    const compliance = await complianceRes.json();

    updateQosChart(breakdown);

    const badge = document.getElementById('badge-qos-status');
    if (compliance.compliant) {
      badge.className = "px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-xs font-semibold border border-emerald-500/20";
      badge.innerText = "All CBQoS Policies Compliant";
    } else {
      badge.className = "px-2 py-0.5 rounded bg-amber-500/20 text-amber-400 text-xs font-semibold border border-amber-500/30";
      badge.innerText = "Voice/BGP Tagging Violations Detected";
    }

    const tbody = document.getElementById('table-qos-breakdown');
    tbody.innerHTML = breakdown.map(q => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2.5 text-cyan-400 font-semibold">${q.dscp_name} (DSCP ${q.dscp})</td>
        <td class="py-2.5 text-slate-300">${q.qos_class}</td>
        <td class="py-2.5 text-slate-400">${q.dscp === 46 ? 'Mission Critical Voice (EF)' : (q.dscp === 34 ? 'Interactive Video (AF41)' : 'General Traffic')}</td>
        <td class="py-2.5 text-right font-bold text-slate-200">${q.mbps} Mbps</td>
        <td class="py-2.5 text-right text-emerald-400 font-semibold">${q.percentage}%</td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="py-4 text-center text-slate-500">No QoS data</td></tr>';

  } catch (e) {
    console.error('Failed to load QoS:', e);
  }
}

async function loadCapacityForecast() {
  const devSelect = document.getElementById('select-capacity-device');
  const devId = devSelect ? devSelect.value : 'dev-0001';

  try {
    const res = await fetch(`/api/v1/capacity/forecast?device_id=${devId}&in_ifindex=1`);
    const forecast = await res.json();

    document.getElementById('cap-speed').innerText = `${forecast.speed_mbps / 1000} Gbps`;
    document.getElementById('cap-current-peak').innerText = `${(forecast.current_peak_mbps / 1000).toFixed(2)} Gbps`;
    document.getElementById('cap-days-85').innerText = `${forecast.estimated_days_to_85_pct} Days`;
    document.getElementById('cap-exhaust-date').innerText = forecast.exhaustion_forecast_date;

    updateCapacityChart(forecast);
  } catch (e) {
    console.error('Failed to load capacity:', e);
  }
}

async function loadBilling() {
  try {
    const [p95Res, cbRes] = await Promise.all([
      fetch('/api/v1/billing/p95?days=30'),
      fetch('/api/v1/billing/chargebacks?days=30')
    ]);

    const p95 = await p95Res.json();
    const chargebacks = await cbRes.json();

    document.getElementById('bill-p95').innerText = `${(p95.p95_mbps / 1000).toFixed(2)} Gbps`;
    document.getElementById('bill-total-tb').innerText = `${p95.total_transfer_tb} TB`;
    document.getElementById('bill-invoice-usd').innerText = `$${(p95.estimated_invoice_usd || 0).toLocaleString()}`;

    const tbody = document.getElementById('table-chargebacks');
    tbody.innerHTML = chargebacks.map(cb => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2.5 text-cyan-400 font-semibold">${cb.tenant_or_group}</td>
        <td class="py-2.5 text-right text-slate-300 font-bold">${cb.transfer_tb} TB</td>
        <td class="py-2.5 text-right text-slate-400">$${cb.rate_per_tb_usd} / TB</td>
        <td class="py-2.5 text-right text-emerald-400 font-bold">$${(cb.chargeback_cost_usd || 0).toLocaleString()}</td>
      </tr>
    `).join('') || '<tr><td colspan="4" class="py-4 text-center text-slate-500">No chargebacks</td></tr>';

  } catch (e) {
    console.error('Failed to load billing:', e);
  }
}

async function loadDevicesList() {
  const vendorFilter = document.getElementById('filter-device-vendor').value;
  try {
    const url = `/api/v1/devices?limit=150${vendorFilter ? '&vendor=' + vendorFilter : ''}`;
    const res = await fetch(url);
    const data = await res.json();

    const tbody = document.getElementById('table-devices-list');
    tbody.innerHTML = data.devices.map(d => {
      const snmpStatus = d.snmp_status || (d.snmp_configured ? 'PENDING_POLL' : 'NOT_CONFIGURED');
      const snmpBadgeClass = snmpStatus === 'OK'
        ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30'
        : (snmpStatus.startsWith('ERROR') ? 'bg-red-500/20 text-red-400 border-red-500/30' : 'bg-slate-800 text-slate-400 border-slate-700');
      const safeHost = (d.hostname || '').replace(/'/g, "\\'");
      const safeSite = (d.site || '').replace(/'/g, "\\'");
      const safeVendor = (d.vendor || '').replace(/'/g, "\\'");
      return `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2 text-cyan-400">${d.device_id}</td>
        <td class="py-2 font-semibold">
          <button onclick="openDeviceDetailsModal('${d.device_id}')" class="text-slate-200 hover:text-cyan-400 underline decoration-slate-600 hover:decoration-cyan-400 text-left">${d.hostname}</button>
        </td>
        <td class="py-2">
          <button onclick="openDeviceDetailsModal('${d.device_id}')" class="text-cyan-300 hover:text-cyan-200 underline decoration-cyan-500/40 text-left font-mono">${d.ip}</button>
        </td>
        <td class="py-2"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${getVendorBadgeClass(d.vendor)}">${d.vendor}</span></td>
        <td class="py-2 text-slate-400">${d.site}</td>
        <td class="py-2 text-slate-300 font-semibold">${d.flow_protocol}</td>
        <td class="py-2 text-slate-300">${d.snmp_configured ? `<span class="text-emerald-400">${d.snmp_community_masked}</span>` : '<span class="text-slate-500">Not Set</span>'}</td>
        <td class="py-2 text-center"><span class="px-2 py-0.5 rounded text-[10px] font-bold border ${snmpBadgeClass}">${snmpStatus}</span></td>
        <td class="py-2 text-center space-x-1">
          <button onclick="openDeviceSnmpModal('${d.device_id}', '${d.ip}', '${safeHost}', '${safeVendor}', '${safeSite}', ${d.snmp_port || 161}, ${d.sampling_rate || 1})" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 border border-slate-700 text-[10px] font-semibold">SNMP Config</button>
          ${d.snmp_configured ? `<button onclick="pollDeviceSnmpNow('${d.device_id}')" class="px-2 py-1 rounded bg-cyan-600/20 hover:bg-cyan-600/40 text-cyan-300 border border-cyan-500/40 text-[10px] font-semibold">Poll Now</button>` : ''}
        </td>
      </tr>
    `;
    }).join('') || '<tr><td colspan="9" class="py-4 text-center text-slate-500">No devices found</td></tr>';

  } catch (e) {
    console.error('Failed to load devices:', e);
  }
}

window._autoDiscoveredDevicesMap = {};

async function openDeviceSnmpModal(deviceId = '', ip = '', hostname = '', vendor = 'Auto-Discovered', site = 'Auto-Discovered Site', port = 161, samplingRate = 1) {
  const modal = document.getElementById('modal-device-snmp');
  const pickerWrap = document.getElementById('dev-snmp-auto-picker-wrapper');
  const fieldsWrap = document.getElementById('dev-snmp-fields-container');
  const saveBtn = document.getElementById('btn-save-device-snmp');
  const selectEl = document.getElementById('dev-snmp-auto-select');
  const emptyEl = document.getElementById('dev-snmp-auto-empty');

  modal.classList.remove('hidden');

  if (!deviceId) {
    // Mode: Add Device / SNMP -> Show ONLY auto-discovered device IPs first
    document.getElementById('dev-snmp-modal-title').innerText = 'Select Auto-Discovered Device & Add SNMP Community';
    document.getElementById('dev-snmp-id').value = '';
    document.getElementById('dev-snmp-ip').value = '';
    document.getElementById('dev-snmp-community').value = '';
    if (document.getElementById('dev-snmp-sampling')) document.getElementById('dev-snmp-sampling').value = 1;
    pickerWrap.classList.remove('hidden');
    fieldsWrap.classList.add('hidden');
    saveBtn.classList.add('hidden');
    emptyEl.classList.add('hidden');
    selectEl.innerHTML = '<option value="">Loading auto-discovered devices...</option>';

    try {
      const res = await fetch('/api/v1/devices?auto_discovered=true&limit=200');
      const data = await res.json();
      const devs = data.devices || [];
      window._autoDiscoveredDevicesMap = {};
      if (!devs.length) {
        selectEl.innerHTML = '<option value="">-- No auto-discovered devices --</option>';
        emptyEl.classList.remove('hidden');
      } else {
        selectEl.innerHTML = '<option value="">-- Select Auto-Discovered Device IP --</option>' +
          devs.map(d => {
            window._autoDiscoveredDevicesMap[d.device_id] = d;
            const snmpTag = d.snmp_configured ? ' [SNMP Set]' : ' [No SNMP]';
            return `<option value="${d.device_id}">${d.ip} — ${d.hostname}${snmpTag}</option>`;
          }).join('');
      }
    } catch (e) {
      selectEl.innerHTML = '<option value="">Failed to load auto-discovered devices</option>';
    }
    return;
  }

  // Mode: Direct row "SNMP Config"
  pickerWrap.classList.add('hidden');
  fieldsWrap.classList.remove('hidden');
  saveBtn.classList.remove('hidden');
  document.getElementById('dev-snmp-id').value = deviceId;
  document.getElementById('dev-snmp-ip').value = ip;
  document.getElementById('dev-snmp-hostname').value = hostname;
  document.getElementById('dev-snmp-vendor').value = vendor || 'Auto-Discovered';
  document.getElementById('dev-snmp-site').value = site || 'Auto-Discovered Site';
  document.getElementById('dev-snmp-community').value = '';
  document.getElementById('dev-snmp-port').value = port || 161;
  if (document.getElementById('dev-snmp-sampling')) document.getElementById('dev-snmp-sampling').value = samplingRate || 1;
  document.getElementById('dev-snmp-modal-title').innerText = `Configure SNMP for ${hostname || ip}`;
}

function onAutoDiscoveredDeviceSelected(deviceId) {
  const fieldsWrap = document.getElementById('dev-snmp-fields-container');
  const saveBtn = document.getElementById('btn-save-device-snmp');
  const dev = window._autoDiscoveredDevicesMap[deviceId];
  if (!deviceId || !dev) {
    fieldsWrap.classList.add('hidden');
    saveBtn.classList.add('hidden');
    document.getElementById('dev-snmp-id').value = '';
    document.getElementById('dev-snmp-ip').value = '';
    return;
  }
  document.getElementById('dev-snmp-id').value = dev.device_id;
  document.getElementById('dev-snmp-ip').value = dev.ip;
  document.getElementById('dev-snmp-hostname').value = dev.hostname || '';
  document.getElementById('dev-snmp-vendor').value = dev.vendor || 'Auto-Discovered';
  document.getElementById('dev-snmp-site').value = dev.site || 'Auto-Discovered Site';
  document.getElementById('dev-snmp-community').value = '';
  document.getElementById('dev-snmp-port').value = dev.snmp_port || 161;
  if (document.getElementById('dev-snmp-sampling')) document.getElementById('dev-snmp-sampling').value = dev.sampling_rate || 1;
  fieldsWrap.classList.remove('hidden');
  saveBtn.classList.remove('hidden');
  document.getElementById('dev-snmp-community').focus();
}

function closeDeviceSnmpModal() {
  document.getElementById('modal-device-snmp').classList.add('hidden');
}

async function submitDeviceSnmpConfig() {
  const deviceId = document.getElementById('dev-snmp-id').value.trim();
  const ip = document.getElementById('dev-snmp-ip').value.trim();
  const hostname = document.getElementById('dev-snmp-hostname').value.trim();
  const vendor = document.getElementById('dev-snmp-vendor').value;
  const site = document.getElementById('dev-snmp-site').value.trim();
  const community = document.getElementById('dev-snmp-community').value.trim();
  const port = parseInt(document.getElementById('dev-snmp-port').value || '161', 10);
  const samplingRate = parseInt(document.getElementById('dev-snmp-sampling')?.value || '1', 10);
  const pollNow = document.getElementById('dev-snmp-poll-now').checked;

  if (!ip) {
    showToast('Router Management IP is required', 'warning');
    return;
  }

  try {
    const endpoint = deviceId ? `/api/v1/devices/${deviceId}/snmp` : '/api/v1/devices';
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ip, hostname, vendor, site,
        snmp_community: community,
        snmp_port: port,
        sampling_rate: samplingRate,
        snmp_enabled: Boolean(community),
        poll_now: pollNow && Boolean(community)
      })
    });
    const data = await res.json();
    if (data.status === 'SUCCESS') {
      closeDeviceSnmpModal();
      if (data.poll_result && data.poll_result.status === 'SUCCESS') {
        showToast(`Saved & polled ${data.poll_result.interface_count} interfaces from ${data.poll_result.hostname}`, 'success');
      } else if (data.poll_result && data.poll_result.status === 'ERROR') {
        showToast(`SNMP saved, but poll failed: ${data.poll_result.message}`, 'warning');
      } else {
        showToast('Device & SNMP configuration saved', 'success');
      }
      loadDevicesList();
    } else {
      showToast(data.error || 'Failed to save device SNMP settings', 'error');
    }
  } catch (e) {
    console.error('Save SNMP failed:', e);
    showToast('Error saving device SNMP config', 'error');
  }
}

async function pollDeviceSnmpNow(deviceId) {
  showToast(`Polling SNMP on ${deviceId}...`, 'info');
  try {
    const res = await fetch(`/api/v1/devices/${deviceId}/snmp/poll`, { method: 'POST' });
    const data = await res.json();
    if (data.status === 'SUCCESS') {
      showToast(`Polled ${data.interface_count} interfaces (${data.hostname})`, 'success');
      loadDevicesList();
    } else {
      showToast(`SNMP poll failed: ${data.message || 'Unreachable'}`, 'error');
      loadDevicesList();
    }
  } catch (e) {
    showToast('SNMP poll request failed', 'error');
  }
}

function openInterfaceUtilizationReportModal() {
  const devName = document.getElementById('if-filter-hostname')?.value.trim() || '';
  const ifDesc = document.getElementById('if-filter-desc')?.value.trim() || '';
  if (document.getElementById('rep-form-device-name')) document.getElementById('rep-form-device-name').value = devName;
  if (document.getElementById('rep-form-if-desc')) document.getElementById('rep-form-if-desc').value = ifDesc;
  const parts = [];
  if (devName) parts.push(`Device ${devName}`);
  if (ifDesc) parts.push(`Interface "${ifDesc}"`);
  document.getElementById('rep-form-name').value = parts.length
    ? `Interface Utilization Report (${parts.join(' / ')})`
    : 'Interface Traffic Utilization Report';
  document.getElementById('rep-form-desc').value = 'Automated interface-wise traffic utilization & SNMP description report.';
  openCreateReportModal();
}

function exportInterfaceUtilizationCSV() {
  const devName = document.getElementById('if-filter-hostname')?.value.trim() || '';
  const ifDesc = document.getElementById('if-filter-desc')?.value.trim() || '';
  const params = new URLSearchParams({ minutes: '60' });
  if (devName) params.set('device_name', devName);
  if (ifDesc) params.set('if_description', ifDesc);
  window.location.href = `/api/v1/interfaces/utilization/export?${params.toString()}`;
}

function getVendorBadgeClass(vendor) {
  if (vendor === 'Auto-Discovered') return 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold';
  if (vendor === 'Cisco') return 'bg-blue-500/20 text-blue-400 border border-blue-500/30';
  if (vendor === 'Juniper') return 'bg-purple-500/20 text-purple-400 border border-purple-500/30';
  if (vendor === 'Huawei') return 'bg-red-500/20 text-red-400 border border-red-500/30';
  if (vendor === 'Nokia') return 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30';
  if (vendor === 'ZTE') return 'bg-amber-500/20 text-amber-400 border border-amber-500/30';
  if (vendor === 'MikroTik') return 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30';
  return 'bg-slate-800 text-slate-400';
}

async function queryRawFlows() {
  const src = document.getElementById('filter-src-ip')?.value.trim() || '';
  const dst = document.getElementById('filter-dst-ip')?.value.trim() || '';
  const devices = document.getElementById('filter-devices')?.value.trim() || '';
  const interfaces = document.getElementById('filter-interfaces')?.value.trim() || '';
  const logic = document.getElementById('filter-logic')?.value || 'AND';
  const proto = document.getElementById('filter-proto')?.value || '';
  const dscp = document.getElementById('filter-dscp')?.value || '';
  const minutes = parseInt(document.getElementById('filter-minutes')?.value || '60', 10);
  const limit = parseInt(document.getElementById('filter-limit')?.value || '50', 10);

  const payload = { minutes, limit, root_logic: logic };
  if (logic === 'OR') {
    const conds = [];
    if (src) conds.push({ field: 'src_ip', op: 'in', values: src });
    if (dst) conds.push({ field: 'dst_ip', op: 'in', values: dst });
    if (devices) conds.push({ field: 'device_name', op: 'in', values: devices });
    if (interfaces) conds.push({ field: 'interface', op: 'in', values: interfaces });
    if (conds.length) payload.filter_groups = [{ logic: 'OR', negate: false, conditions: conds }];
    if (proto) payload.protocol = proto;
    if (dscp !== '') payload.dscp = dscp;
  } else {
    if (src) payload.src_ip = src;
    if (dst) payload.dst_ip = dst;
    if (devices) payload.device_name = devices;
    if (interfaces) payload.interface = interfaces;
    if (proto) payload.protocol = proto;
    if (dscp !== '') payload.dscp = dscp;
  }

  try {
    const res = await fetch('/api/v1/raw-flows/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const flows = await res.json();
    if (!res.ok) {
      showToast(flows.error || 'Raw flow query failed', 'error');
      return;
    }

    const tbody = document.getElementById('table-raw-flows');
    tbody.innerHTML = (Array.isArray(flows) ? flows : []).map(f => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2 text-slate-400">${f.timestamp ? f.timestamp.split('T')[1].slice(0, 8) : '--'}</td>
        <td class="py-2 text-slate-300">${_fsEsc(f.device_name || '')}</td>
        <td class="py-2 text-cyan-300/90">${_fsEsc(f.in_if_name || f.out_if_name || '--')}</td>
        <td class="py-2 text-cyan-400 font-semibold">${_fsEsc(f.src_ip || '')}</td>
        <td class="py-2 text-slate-400">${_fsEsc(f.src_as_name || 'AS')}</td>
        <td class="py-2 text-blue-400 font-semibold">${_fsEsc(f.dst_ip || '')}</td>
        <td class="py-2 text-slate-400">${_fsEsc(f.dst_as_name || 'AS')}</td>
        <td class="py-2 text-slate-300">${f.protocol === 6 ? 'TCP' : (f.protocol === 17 ? 'UDP' : (f.protocol === 58 ? 'ICMPv6' : (f.protocol === 1 ? 'ICMP' : `P/${f.protocol}`)))}</td>
        <td class="py-2 text-slate-400">${f.dst_port}</td>
        <td class="py-2 text-slate-200"><span class="px-1.5 py-0.5 rounded bg-slate-800 text-[10px]">${_fsEsc(f.application || '')}</span></td>
        <td class="py-2 text-slate-400">${_fsEsc(f.dscp_name || '')}</td>
        <td class="py-2 text-right font-mono">${(f.packets || 0).toLocaleString()}</td>
        <td class="py-2 text-right font-mono text-emerald-400">${formatBytes(f.bytes || 0)}</td>
      </tr>
    `).join('') || '<tr><td colspan="13" class="py-4 text-center text-slate-500">No records matching query</td></tr>';

  } catch (e) {
    console.error('Failed to query raw flows:', e);
  }
}

// ================= TRAFFIC PATTERN STUDIO =================

let patternOptionsLoaded = false;
let currentPatternViewMode = 'sankey';
let currentBarCategory = 'providers';
let activePatternMultiviewData = null;
let currentPatternPreset = 'DYNAMIC';
let patDevicesCache = [];
let patInterfaceDetailsCache = [];
let patSelectedDeviceIds = new Set();
let patSelectedInterfaces = new Set();
let patRootLogic = 'AND';
let patLogicGroups = [];

async function loadPatternStudio() {
  loadRetentionStatus();
  try {
    const res = await fetch('/api/v1/pattern/options');
    const opts = await res.json();
    patDevicesCache = opts.devices || [];
    patInterfaceDetailsCache = opts.interface_details || [];

    const devSelect = document.getElementById('pat-device');
    if (devSelect && opts.devices) {
      const prevDev = devSelect.value;
      devSelect.innerHTML = `<option value="">All Active Devices (${opts.devices.length} Routers)</option>` +
        opts.devices.map(d => `<option value="${d.device_id}">${d.device_name} (${d.vendor} - ${d.site})</option>`).join('');
      if (prevDev && opts.devices.some(d => d.device_id === prevDev)) {
        devSelect.value = prevDev;
      }
    }
    renderPatMultiDevList('');
    renderPatMultiIfList('');

    if (!patternOptionsLoaded) {
      const upSelect = document.getElementById('pat-upstream');
      if (upSelect && opts.upstream_providers) {
        upSelect.innerHTML = '<option value="">All Providers (Transit & Peering)</option>' +
          opts.upstream_providers.map(p => `<option value="${p}">${p}</option>`).join('');
      }

      const svcSelect = document.getElementById('pat-service');
      if (svcSelect && opts.services) {
        svcSelect.innerHTML = '<option value="">All Services (IPT, PNI, CDN...)</option>' +
          opts.services.map(s => `<option value="${s}">${s}</option>`).join('');
      }

      // Default target day for Day-to-Day comparison
      const targetDayInput = document.getElementById('cmp-target-date');
      if (targetDayInput && !targetDayInput.value) {
        targetDayInput.value = new Date().toISOString().slice(0, 10);
      }

      patternOptionsLoaded = true;
      restoreUIStateInputs();
    }
  } catch (e) {
    console.error('Failed to load pattern options:', e);
  }

  // Execute initial pattern query
  executePatternQuery();
}

function onPatternDeviceChange(val) {
  const devNameEl = document.getElementById('pat-device-name');
  if (devNameEl) devNameEl.value = '';
  if (!val) {
    const inIfEl = document.getElementById('pat-in-if');
    const ifDescEl = document.getElementById('pat-if-desc');
    if (inIfEl) inIfEl.value = '';
    if (ifDescEl) ifDescEl.value = '';
  }
  updateDrilldownBanner();
  executePatternQuery();
}

function switchGraphView(viewMode) {
  currentPatternViewMode = viewMode;
  saveUIState();
  
  const viewBtns = ['sankey', 'bar', 'table', 'area', 'treemap', 'sunburst'];
  viewBtns.forEach(m => {
    const btn = document.getElementById(`btn-view-${m}`);
    const container = document.getElementById(`view-${m}-container`);
    if (btn) {
      if (m === viewMode) {
        btn.className = "px-3 py-1.5 rounded-lg bg-cyan-600/30 text-cyan-300 border border-cyan-500/50 text-xs font-bold flex items-center space-x-1.5 shadow-sm shadow-cyan-500/20";
      } else {
        btn.className = "px-3 py-1.5 rounded-lg bg-slate-900/80 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-700/60 text-xs font-medium flex items-center space-x-1.5 transition";
      }
    }
    if (container) {
      if (m === viewMode) {
        container.classList.remove('hidden');
      } else {
        container.classList.add('hidden');
      }
    }
  });

  renderActiveGraphView();
}

function renderActiveGraphView() {
  if (!activePatternMultiviewData) return;

  if (currentPatternViewMode === 'sankey') {
    if (activePatternMultiviewData.sankey) {
      renderSankeyChart(
        activePatternMultiviewData.sankey.nodes,
        activePatternMultiviewData.sankey.links,
        activePatternMultiviewData.view_name
      );
    }
  } else if (currentPatternViewMode === 'bar') {
    if (activePatternMultiviewData.bars) {
      renderRankedBarChart(activePatternMultiviewData.bars, currentBarCategory);
    }
  } else if (currentPatternViewMode === 'table') {
    renderPatternTable(activePatternMultiviewData.table || []);
  } else if (currentPatternViewMode === 'area') {
    if (activePatternMultiviewData.timeseries) {
      renderAreaTrendChart(activePatternMultiviewData.timeseries);
    }
  } else if (currentPatternViewMode === 'treemap') {
    if (activePatternMultiviewData.treemap) {
      renderTreemapChart(activePatternMultiviewData.treemap);
    }
  } else if (currentPatternViewMode === 'sunburst') {
    if (activePatternMultiviewData.sunburst) {
      renderSunburstChart(activePatternMultiviewData.sunburst);
    }
  }

  setTimeout(() => {
    if (currentPatternViewMode === 'sankey' && chartSankey) chartSankey.resize();
    else if (currentPatternViewMode === 'bar' && chartRankedBar) chartRankedBar.resize();
    else if (currentPatternViewMode === 'area' && chartPatternTimeseries) chartPatternTimeseries.resize();
    else if (currentPatternViewMode === 'treemap' && chartTreemap) chartTreemap.resize();
    else if (currentPatternViewMode === 'sunburst' && chartSunburst) chartSunburst.resize();
  }, 60);
}

function switchBarSubcategory(subcat) {
  currentBarCategory = subcat;
  ['providers', 'prefixes', 'interconnects', 'interfaces'].forEach(c => {
    const el = document.getElementById(`btn-bar-${c}`);
    if (el) {
      if (c === subcat) {
        el.className = "px-2.5 py-1 rounded bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 text-xs font-bold";
      } else {
        el.className = "px-2.5 py-1 rounded bg-slate-800 text-slate-400 hover:text-slate-200 text-xs";
      }
    }
  });
  if (activePatternMultiviewData && activePatternMultiviewData.bars) {
    renderRankedBarChart(activePatternMultiviewData.bars, currentBarCategory);
  }
}

function renderPatternTable(rows) {
  const tbody = document.getElementById('view-table-body');
  if (!tbody) return;

  tbody.innerHTML = rows.map(r => {
    const isLongTail = String(r.dst_prefix || '').startsWith('Other ');
    const safePfx = String(r.dst_prefix || '').replace(/'/g, "\\'");
    const isV6 = String(r.dst_prefix || '').includes(':');
    const v6Tag = isV6 ? `<span class="px-1 py-0.2 rounded bg-purple-600/30 text-purple-200 text-[9px] font-bold">v6</span>` : '';
    const pfxCell = isLongTail
      ? `<span class="text-slate-400">${r.dst_prefix}</span>`
      : `<button onclick="openSubnetHistoryModal('${safePfx}')" class="px-2 py-0.5 rounded bg-purple-500/15 hover:bg-purple-500/30 border border-purple-500/30 text-purple-300 hover:text-purple-200 font-semibold inline-flex items-center space-x-1 transition" title="View historical BW utilization for ${r.dst_prefix}"><i class="fa-solid fa-chart-area text-[10px]"></i><span>${r.dst_prefix}</span>${v6Tag}</button>`;
    return `
    <tr class="hover:bg-slate-800/40 transition">
      <td class="py-2.5 px-3 text-slate-500 font-mono text-[11px]">${r.rank}</td>
      <td class="py-2.5 px-3 font-semibold text-cyan-400 font-mono">${r.src_entity}</td>
      <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${getInterconnectBadge(r.interconnect)}">${r.interconnect}</span></td>
      <td class="py-2.5 px-3 text-slate-300 font-mono font-semibold">${r.ingress_site}</td>
      <td class="py-2.5 px-3 text-slate-400 font-mono">${r.egress_site}</td>
      <td class="py-2.5 px-3 font-mono">${pfxCell}</td>
      <td class="py-2.5 px-3 text-slate-300">${r.application}</td>
      <td class="py-2.5 px-3 text-right font-mono font-bold text-cyan-400">${Number(r.mbps).toLocaleString()} Mbps</td>
      <td class="py-2.5 px-3 text-right font-mono text-emerald-400 font-bold">${r.total_gb} GB</td>
      <td class="py-2.5 px-3 text-right font-mono text-slate-400">${(r.pps || 0).toLocaleString()}</td>
      <td class="py-2.5 px-3">
        <div class="flex items-center space-x-2">
          <div class="flex-1 bg-slate-800 rounded-full h-1.5 overflow-hidden">
            <div class="bg-gradient-to-r from-cyan-500 to-blue-500 h-1.5 rounded-full" style="width: ${Math.min(100, r.share_pct)}%"></div>
          </div>
          <span class="text-[11px] font-mono text-slate-300 w-10 text-right">${r.share_pct}%</span>
        </div>
      </td>
    </tr>`;
  }).join('') || '<tr><td colspan="11" class="py-6 text-center text-slate-500">No flow paths found</td></tr>';
}

function getInterconnectBadge(type) {
  const t = (type || '').toLowerCase();
  if (t.includes('free')) return 'bg-teal-500/20 text-teal-300 border border-teal-500/30';
  if (t.includes('paid')) return 'bg-orange-500/20 text-orange-300 border border-orange-500/30';
  if (t.includes('transit')) return 'bg-slate-700 text-slate-300 border border-slate-600';
  if (t.includes('customer')) return 'bg-sky-500/20 text-sky-300 border border-sky-500/30';
  return 'bg-slate-800 text-slate-400';
}

function filterPatternTable(term) {
  if (!activePatternMultiviewData || !activePatternMultiviewData.table) return;
  const q = term.toLowerCase().trim();
  if (!q) {
    renderPatternTable(activePatternMultiviewData.table);
    return;
  }
  const filtered = activePatternMultiviewData.table.filter(r => 
    String(r.src_entity).toLowerCase().includes(q) ||
    String(r.interconnect).toLowerCase().includes(q) ||
    String(r.ingress_site).toLowerCase().includes(q) ||
    String(r.egress_site).toLowerCase().includes(q) ||
    String(r.dst_prefix).toLowerCase().includes(q) ||
    String(r.application).toLowerCase().includes(q)
  );
  renderPatternTable(filtered);
}

function exportPatternDataToCSV() {
  if (!activePatternMultiviewData || !activePatternMultiviewData.table) {
    showToast('No active dataset to export', 'error');
    return;
  }
  const rows = activePatternMultiviewData.table;
  const headers = ["Rank", "Source Entity", "Interconnect", "Ingress Site", "Egress Site", "Destination Prefix", "Application", "Throughput (Mbps)", "Total Data (GB)", "Packets (PPS)", "Share (%)"];
  const csvContent = [
    headers.join(","),
    ...rows.map(r => `"${r.rank}","${r.src_entity}","${r.interconnect}","${r.ingress_site}","${r.egress_site}","${r.dst_prefix}","${r.application}",${r.mbps},${r.total_gb},${r.pps},${r.share_pct}`)
  ].join("\n");

  const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `aegisflow_traffic_flow_${Date.now()}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  showToast('Exported CSV dataset successfully', 'success');
}

function onPresetSelected(presetId) {
  currentPatternPreset = 'DYNAMIC';
  const badge = document.getElementById('active-view-badge');
  if (badge) badge.innerHTML = '<i class="fa-solid fa-diagram-project text-cyan-400"></i><span>Dynamic Multi-Condition Flow Visualization</span>';
  executePatternQuery();
}

function jumpToCdnSankey() {
  switchTab('pattern');
  currentPatternPreset = 'DYNAMIC';
  const badge = document.getElementById('active-view-badge');
  if (badge) badge.innerHTML = '<i class="fa-solid fa-diagram-project text-cyan-400"></i><span>Dynamic Multi-Condition Flow Visualization</span>';
  switchPatternStudioMode('multiview');
  switchGraphView('sankey');
  
  // Highlight sidebar item
  document.querySelectorAll('.nav-btn').forEach(btn => {
    btn.className = "nav-btn w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-sm font-medium transition text-slate-400 hover:text-white hover:bg-slate-800/60";
  });
  const navBtn = document.getElementById('nav-cdn-sankey');
  if (navBtn) {
    navBtn.className = "nav-btn w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-sm font-medium transition text-white bg-cyan-600/20 border border-cyan-500/30";
  }

  executePatternQuery();
}

function jumpToPrefixPeakBW() {
  switchTab('pattern');
  setTimeout(() => {
    switchPatternStudioMode('prefix-bw');
    document.querySelectorAll('.nav-btn').forEach(btn => {
      btn.className = "nav-btn w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-sm font-medium transition text-slate-400 hover:text-white hover:bg-slate-800/60";
    });
    const navBtn = document.getElementById('nav-prefix-bw');
    if (navBtn) {
      navBtn.className = "nav-btn w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-sm font-medium transition text-white bg-emerald-600/20 border border-emerald-500/30";
    }
  }, 80);
}

function onPatternTimeChange(val) {
  const customContainer = document.getElementById('pat-custom-date-container');
  if (val === 'CUSTOM') {
    customContainer?.classList.remove('hidden');
  } else {
    customContainer?.classList.add('hidden');
    clearPatternDatePreset(false);
  }
}

function toggleCustomDatePicker() {
  const customContainer = document.getElementById('pat-custom-date-container');
  if (customContainer) {
    customContainer.classList.toggle('hidden');
    if (!customContainer.classList.contains('hidden')) {
      const timeSelect = document.getElementById('pat-time');
      if (timeSelect) timeSelect.value = 'CUSTOM';
    }
  }
}

function _fmtLocalDatetimeInput(d) {
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function setPatternDatePreset(preset) {
  const startEl = document.getElementById('pat-start-datetime');
  const endEl = document.getElementById('pat-end-datetime');
  const badgeEl = document.getElementById('pat-date-badge');
  const timeSelect = document.getElementById('pat-time');
  const customContainer = document.getElementById('pat-custom-date-container');

  if (timeSelect) timeSelect.value = 'CUSTOM';
  if (customContainer) customContainer.classList.remove('hidden');
  if (badgeEl) badgeEl.classList.remove('hidden');

  const now = new Date();
  const startOfDay = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate(), 0, 0, 0);
  const endOfDay = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate(), 23, 59, 0);

  if (preset === 'today') {
    startEl.value = _fmtLocalDatetimeInput(startOfDay(now));
    endEl.value = _fmtLocalDatetimeInput(endOfDay(now));
  } else if (preset === 'yesterday') {
    const y = new Date(now.getTime() - 86400000);
    startEl.value = _fmtLocalDatetimeInput(startOfDay(y));
    endEl.value = _fmtLocalDatetimeInput(endOfDay(y));
  } else if (preset === 'last7d') {
    const s = new Date(now.getTime() - 7 * 86400000);
    startEl.value = _fmtLocalDatetimeInput(startOfDay(s));
    endEl.value = _fmtLocalDatetimeInput(now);
  } else if (preset === 'last15d') {
    const s = new Date(now.getTime() - 15 * 86400000);
    startEl.value = _fmtLocalDatetimeInput(startOfDay(s));
    endEl.value = _fmtLocalDatetimeInput(now);
  } else if (preset === 'last30d') {
    const s = new Date(now.getTime() - 30 * 86400000);
    startEl.value = _fmtLocalDatetimeInput(startOfDay(s));
    endEl.value = _fmtLocalDatetimeInput(now);
  } else if (preset === 'last90d') {
    const s = new Date(now.getTime() - 90 * 86400000);
    startEl.value = _fmtLocalDatetimeInput(startOfDay(s));
    endEl.value = _fmtLocalDatetimeInput(now);
  }
}

function clearPatternDatePreset(resetDropdown = true) {
  const startEl = document.getElementById('pat-start-datetime');
  const endEl = document.getElementById('pat-end-datetime');
  const badgeEl = document.getElementById('pat-date-badge');
  const timeSelect = document.getElementById('pat-time');
  const customContainer = document.getElementById('pat-custom-date-container');

  if (startEl) startEl.value = '';
  if (endEl) endEl.value = '';
  if (badgeEl) badgeEl.classList.add('hidden');
  if (customContainer) customContainer.classList.add('hidden');
  if (resetDropdown && timeSelect && timeSelect.value === 'CUSTOM') {
    timeSelect.value = '60';
  }
}

async function executePatternQuery() {
  saveUIState();
  const t0 = performance.now();
  setQueryStatus('working', 'Working... Analyzing flow pattern');
  const startDt = document.getElementById('pat-start-datetime')?.value;
  const endDt = document.getElementById('pat-end-datetime')?.value;
  const timeVal = document.getElementById('pat-time')?.value;
  const timeMinutes = timeVal === 'CUSTOM' ? 60 : parseInt(timeVal || 60);

  const devIdSingle = document.getElementById('pat-device')?.value || '';
  const mergedDevIds = patSelectedDeviceIds.size > 0
    ? Array.from(patSelectedDeviceIds)
    : (devIdSingle ? [devIdSingle] : []);
  const inIfText = document.getElementById('pat-in-if')?.value.trim() || '';
  const mergedIfs = patSelectedInterfaces.size > 0
    ? Array.from(new Set([...Array.from(patSelectedInterfaces), ...(inIfText ? _splitCsv(inIfText) : [])]))
    : null;
  const activeLogicGroups = _getActivePatLogicGroups();

  const reqBody = {
    src_as: document.getElementById('pat-src-as')?.value.trim() || null,
    dst_as: document.getElementById('pat-dst-as')?.value.trim() || null,
    src_country: document.getElementById('pat-src-country')?.value.trim() || null,
    dst_country: document.getElementById('pat-dst-country')?.value.trim() || null,
    src_ip: document.getElementById('pat-src-ip')?.value.trim() || null,
    dst_ip: document.getElementById('pat-dst-ip')?.value.trim() || null,
    src_prefix: document.getElementById('pat-src-prefix')?.value.trim() || null,
    dst_prefix: document.getElementById('pat-dst-prefix')?.value.trim() || null,
    prefix_mask: parseInt(document.getElementById('pat-prefix-mask')?.value || '24', 10),
    ip_version: document.getElementById('pat-ip-version')?.value || null,
    min_prefix_mbps: parseFloat(document.getElementById('pat-min-mbps')?.value ?? '100'),
    in_if_name: mergedIfs ? null : (inIfText || null),
    interfaces: mergedIfs,
    device_id: mergedDevIds.length === 1 ? mergedDevIds[0] : null,
    device_ids: mergedDevIds.length > 1 ? mergedDevIds : null,
    device_name: document.getElementById('pat-device-name')?.value.trim() || null,
    if_description: document.getElementById('pat-if-desc')?.value.trim() || null,
    application: document.getElementById('pat-app')?.value || null,
    dscp: document.getElementById('pat-dscp')?.value !== "" ? parseInt(document.getElementById('pat-dscp').value) : null,
    flow_direction: document.getElementById('pat-direction')?.value || null,
    upstream_provider: document.getElementById('pat-upstream')?.value || null,
    service_name: document.getElementById('pat-service')?.value || null,
    root_logic: patRootLogic,
    filter_groups: activeLogicGroups.length ? activeLogicGroups : null,
    time_window_minutes: timeMinutes,
    start_time: startDt || null,
    end_time: endDt || null,
    preset: currentPatternPreset
  };
  updateDrilldownBanner();

  try {
    const [queryRes, multiRes] = await Promise.all([
      fetchWithTimeout('/api/v1/pattern/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...reqBody, lightweight: true })
      }, 120000),
      fetchWithTimeout('/api/v1/pattern/multiview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(reqBody)
      }, 120000)
    ]);

    if (!queryRes.ok || !multiRes.ok) {
      const badRes = !multiRes.ok ? multiRes : queryRes;
      let errDetail = `HTTP ${badRes.status}`;
      try {
        const errJson = await badRes.json();
        if (errJson.error || errJson.detail) errDetail += `: ${errJson.error || errJson.detail}`;
      } catch (_) {}
      setQueryStatus('error', `Pattern query failed (${errDetail})`);
      showToast(`Pattern query failed (${errDetail})`, 'error');
      return;
    }

    const data = await queryRes.json();
    const multiview = await multiRes.json();
    activePatternMultiviewData = multiview;

    // Update combined prefixes pill
    const combPill = document.getElementById('btn-combined-prefixes-pill');
    if (combPill) {
      const cp = multiview.combined_prefixes;
      if (cp && cp.count > 0) {
        const threshTxt = cp.threshold_mbps > 0 ? `<${cp.threshold_mbps}M` : 'Long-Tail';
        combPill.innerHTML = `<i class="fa-solid fa-layer-group mr-1"></i>${cp.count} Combined (${threshTxt} · ${Number(cp.total_mbps || 0).toLocaleString()} Mbps)`;
        combPill.classList.remove('hidden');
      } else {
        combPill.classList.add('hidden');
      }
    }

    // Update Pattern KPIs
    const sm = multiview.summary || data.summary || {};
    document.getElementById('pat-kpi-mbps').innerText = `${Number(sm.total_mbps || sm.avg_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('pat-kpi-bytes').innerText = formatBytes((sm.total_gb ? sm.total_gb * 1024 * 1024 * 1024 : sm.total_bytes) || 0);
    document.getElementById('pat-kpi-flows').innerText = (sm.total_flows || sm.flow_count || 0).toLocaleString();
    document.getElementById('pat-kpi-endpoints').innerText = sm.top_talker ? sm.top_talker : `${sm.unique_sources || 0} Src / ${sm.unique_destinations || 0} Dst`;

    // Render Active Graph View (Sankey, Bar, Table, Area, Treemap, Sunburst)
    renderActiveGraphView();

    // Update Matched ASNs (clickable to filter)
    const asnTbody = document.getElementById('table-pattern-asns');
    if (asnTbody) {
      asnTbody.innerHTML = (data.top_asns || []).map(a => `
        <tr onclick="drilldownByFilter('pat-src-as', '${a.src_as}')" class="hover:bg-slate-800/60 cursor-pointer transition" title="Click to filter by AS${a.src_as}">
          <td class="py-2 text-slate-300">AS${a.src_as} (${a.src_as_name})</td>
          <td class="py-2 text-cyan-400 font-bold">AS${a.dst_as} (${a.dst_as_name})</td>
          <td class="py-2 text-right text-emerald-400 font-bold">${Number(a.mbps || 0).toLocaleString()} Mbps</td>
        </tr>
      `).join('') || '<tr><td colspan="3" class="py-3 text-center text-slate-500">No matching ASNs in filter</td></tr>';
    }

    // Update Matched Interfaces (clickable to filter)
    const ifTbody = document.getElementById('table-pattern-interfaces');
    if (ifTbody) {
      ifTbody.innerHTML = (data.top_interfaces || []).map(i => {
        const safeDev = String(i.device_name || '').replace(/'/g, "\\'");
        const safeIf = String(i.in_if_name || '').replace(/'/g, "\\'");
        return `
        <tr onclick="drilldownDeviceInterface('${safeDev}', '${safeIf}')" class="hover:bg-slate-800/60 cursor-pointer transition" title="Click to drill down to ${i.device_name} / ${i.in_if_name}">
          <td class="py-2 text-slate-200">${i.device_name}</td>
          <td class="py-2 text-cyan-400 font-bold">${i.in_if_name || 'N/A'} <span class="text-slate-400 text-[10px]">${i.if_alias ? '(' + i.if_alias + ')' : ''}</span></td>
          <td class="py-2 text-right text-emerald-400 font-bold">${Number(i.mbps || 0).toLocaleString()} Mbps</td>
        </tr>`;
      }).join('') || '<tr><td colspan="3" class="py-3 text-center text-slate-500">No matching interfaces in filter</td></tr>';
    }

    // Update Prefix-to-Prefix Matrix (src filters src-prefix, dst opens historical BW modal)
    const p2pTbody = document.getElementById('table-pattern-prefix-matrix');
    if (p2pTbody) {
      p2pTbody.innerHTML = (data.top_prefix_to_prefix || []).map(p => {
        const safeSrc = String(p.src_prefix || '').replace(/'/g, "\\'");
        const safeDst = String(p.dst_prefix || '').replace(/'/g, "\\'");
        return `
        <tr class="hover:bg-slate-800/60 transition">
          <td onclick="drilldownByFilter('pat-src-prefix', '${safeSrc}')" class="py-2 text-cyan-400 hover:underline cursor-pointer" title="Click to filter by source prefix ${p.src_prefix}">${p.src_prefix}</td>
          <td onclick="openSubnetHistoryModal('${safeDst}')" class="py-2 text-purple-400 hover:text-purple-300 font-bold hover:underline cursor-pointer" title="Click to view historical BW for ${p.dst_prefix}"><i class="fa-solid fa-chart-area text-[10px] mr-1"></i>${p.dst_prefix}</td>
          <td class="py-2 text-right text-emerald-400 font-bold">${Number(p.mbps || 0).toLocaleString()} Mbps</td>
        </tr>`;
      }).join('') || '<tr><td colspan="3" class="py-3 text-center text-slate-500">No matching prefix-to-prefix flows</td></tr>';
    }

    // Update Prefix -> Interface -> Device Matrix (dst opens historical BW modal, interface drills down)
    const p2ifTbody = document.getElementById('table-pattern-prefix-iface');
    if (p2ifTbody) {
      p2ifTbody.innerHTML = (data.top_prefix_to_interface || []).map(pif => {
        const safeDst = String(pif.dst_prefix || '').replace(/'/g, "\\'");
        const safeDev = String(pif.device_name || '').replace(/'/g, "\\'");
        const safeIf = String(pif.in_if_name || '').replace(/'/g, "\\'");
        return `
        <tr class="hover:bg-slate-800/60 transition">
          <td onclick="openSubnetHistoryModal('${safeDst}')" class="py-2 text-purple-400 hover:text-purple-300 font-bold hover:underline cursor-pointer" title="Click to view historical BW for ${pif.dst_prefix}"><i class="fa-solid fa-chart-area text-[10px] mr-1"></i>${pif.dst_prefix}</td>
          <td onclick="drilldownDeviceInterface('${safeDev}', '${safeIf}')" class="py-2 text-cyan-400 hover:underline cursor-pointer" title="Click to drill down to ${pif.device_name} / ${pif.in_if_name}">${pif.in_if_name} <span class="text-slate-400 text-[10px]">${pif.if_alias ? '(' + pif.if_alias + ')' : ''}</span></td>
          <td onclick="drilldownDeviceInterface('${safeDev}', '')" class="py-2 text-slate-200 hover:underline cursor-pointer">${pif.device_name}</td>
          <td class="py-2 text-right text-emerald-400 font-bold">${Number(pif.mbps || 0).toLocaleString()} Mbps</td>
        </tr>`;
      }).join('') || '<tr><td colspan="4" class="py-3 text-center text-slate-500">No matching prefix-to-interface flows</td></tr>';
    }

    updateDrilldownBanner();

    // Update Conversations
    const convTbody = document.getElementById('table-pattern-conversations');
    if (convTbody) {
      convTbody.innerHTML = (data.top_conversations || []).map(c => `
        <tr class="hover:bg-slate-800/40">
          <td class="py-2 text-cyan-400 font-bold">${c.src_ip} <span class="text-slate-400 text-[10px]">(${c.src_country} · ${c.src_as_name})</span></td>
          <td class="py-2 text-blue-400 font-bold">${c.dst_ip} <span class="text-slate-400 text-[10px]">(${c.dst_country} · ${c.dst_as_name})</span></td>
          <td class="py-2 text-slate-300"><span class="px-2 py-0.5 rounded bg-slate-800 text-[10px] border border-slate-700">${c.application}</span></td>
          <td class="py-2 text-slate-400">${c.protocol === 6 ? 'TCP' : (c.protocol === 17 ? 'UDP' : (c.protocol === 58 ? 'ICMPv6' : (c.protocol === 1 ? 'ICMP' : `P/${c.protocol}`)))}/${c.dst_port}</td>
          <td class="py-2"><span class="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">${c.flow_direction}</span></td>
          <td class="py-2 text-right text-emerald-400 font-bold">${c.mbps} Mbps</td>
        </tr>
      `).join('') || '<tr><td colspan="6" class="py-4 text-center text-slate-500">No matching flows for current criteria</td></tr>';
    }
    const tierSrc = multiview.data_source || data.data_source || '';
    const tierLabel = tierSrc === 'flows_1h_agg' ? ' · 1h Rollup' : (tierSrc === 'flows_1m_agg' ? ' · 1m Rollup' : (tierSrc === 'raw_flows' ? ' · Raw Flows' : ''));
    setQueryStatus('complete', `Pattern analysis complete${tierLabel}`, (performance.now() - t0) / 1000);

  } catch (e) {
    console.error('Pattern query failed:', e);
    const reason = (e && e.name === 'AbortError') ? 'timed out (>120s)' : (e && e.message ? e.message : 'network/server error');
    setQueryStatus('error', `Pattern query failed: ${reason}`);
    showToast(`Failed to execute pattern query: ${reason}`, 'error');
  }
}

function resetPatternFilterFields() {
  document.getElementById('pat-src-as').value = '';
  document.getElementById('pat-dst-as').value = '';
  document.getElementById('pat-src-country').value = '';
  document.getElementById('pat-dst-country').value = '';
  if (document.getElementById('pat-src-ip')) document.getElementById('pat-src-ip').value = '';
  if (document.getElementById('pat-dst-ip')) document.getElementById('pat-dst-ip').value = '';
  document.getElementById('pat-src-prefix').value = '';
  document.getElementById('pat-dst-prefix').value = '';
  if (document.getElementById('pat-prefix-mask')) document.getElementById('pat-prefix-mask').value = '24';
  if (document.getElementById('pat-ip-version')) document.getElementById('pat-ip-version').value = '';
  if (document.getElementById('pat-min-mbps')) document.getElementById('pat-min-mbps').value = '100';
  document.getElementById('pat-in-if').value = '';
  document.getElementById('pat-device').value = '';
  if (document.getElementById('pat-device-name')) document.getElementById('pat-device-name').value = '';
  if (document.getElementById('pat-if-desc')) document.getElementById('pat-if-desc').value = '';
  document.getElementById('pat-app').value = '';
  document.getElementById('pat-dscp').value = '';
  document.getElementById('pat-direction').value = '';
  if (document.getElementById('pat-upstream')) document.getElementById('pat-upstream').value = '';
  if (document.getElementById('pat-service')) document.getElementById('pat-service').value = '';
  patSelectedDeviceIds.clear();
  patSelectedInterfaces.clear();
  patLogicGroups = [];
  patRootLogic = 'AND';
  if (document.getElementById('pat-root-logic')) document.getElementById('pat-root-logic').value = 'AND';
  _updatePatMultiBadges();
  renderPatLogicGroups();
  renderPatMultiDevList('');
  renderPatMultiIfList('');
  document.getElementById('pat-time').value = '60';
  clearPatternDatePreset(true);
}

function resetPatternFilters() {
  resetPatternFilterFields();
  currentPatternPreset = 'DYNAMIC';
  const badge = document.getElementById('active-view-badge');
  if (badge) badge.innerHTML = '<i class="fa-solid fa-diagram-project text-cyan-400"></i><span>Dynamic Multi-Condition Flow Visualization</span>';
  updateDrilldownBanner();
  executePatternQuery();
}

function applySankeyStageFilter(depth, rawDisplay) {
  if (!rawDisplay) return false;
  const val = String(rawDisplay).trim();
  if (val.startsWith('Other ') || val.startsWith('⊕ Combined') || val === 'Mixed / Long-Tail') return false;

  if (depth === 0) {
    const el = document.getElementById('pat-src-as');
    if (el) el.value = val;
    return true;
  }
  if (depth === 1) {
    const devClean = val.replace(/\s*\([\d,.]+\s*Mbps\)\s*$/i, '').trim();
    const sel = document.getElementById('pat-device');
    let matchedId = '';
    if (sel) {
      Array.from(sel.options).forEach(opt => {
        if (opt.value && opt.text.toLowerCase().includes(devClean.toLowerCase())) {
          matchedId = opt.value;
        }
      });
    }
    const nameEl = document.getElementById('pat-device-name');
    if (sel && matchedId) {
      sel.value = matchedId;
      if (nameEl) nameEl.value = '';
    } else if (nameEl) {
      nameEl.value = devClean;
    }
    return true;
  }
  if (depth === 2) {
    const ifName = val.includes(' (') ? val.split(' (')[0].trim() : val;
    const el = document.getElementById('pat-in-if');
    if (el) el.value = ifName;
    return true;
  }
  if (depth === 3) {
    const el = document.getElementById('pat-dst-prefix');
    if (el) el.value = val;
    return true;
  }
  if (depth === 4) {
    const appSel = document.getElementById('pat-app');
    if (appSel) {
      const target = val.toLowerCase();
      let matched = '';
      Array.from(appSel.options).forEach(opt => {
        if (opt.value && (opt.value.toLowerCase() === target || opt.text.toLowerCase().includes(target) || target.includes(opt.value.toLowerCase()))) {
          matched = opt.value;
        }
      });
      if (matched) appSel.value = matched;
    }
    return true;
  }
  return false;
}

window.handleSankeyDrilldown = function(payload) {
  if (!payload) return;
  const dispStr = String(payload.display || '').trim();
  if (payload.type === 'node' && (payload.isCombinedPrefixes || (dispStr.startsWith('⊕ Combined') && payload.depth === 3))) {
    openCombinedEntitiesModal('prefixes');
    return;
  }
  if (payload.type === 'node' && (payload.isCombinedSources || (dispStr.startsWith('⊕ Combined') && payload.depth === 0))) {
    openCombinedEntitiesModal('sources');
    return;
  }
  if (payload.type === 'node' && payload.depth === 3) {
    if (dispStr && !dispStr.startsWith('Other ')) {
      openSubnetHistoryModal(dispStr);
    }
    return;
  }
  let applied = false;
  if (payload.type === 'node') {
    applied = applySankeyStageFilter(payload.depth, payload.display);
  } else if (payload.type === 'edge') {
    const a = applySankeyStageFilter(payload.sourceDepth, payload.sourceDisplay);
    const b = applySankeyStageFilter(payload.targetDepth, payload.targetDisplay);
    applied = a || b;
  }
  if (applied) {
    showToast('Sankey drilldown filter applied — loading ASN, Prefix & Interface details');
    executePatternQuery();
  }
};

function drilldownByFilter(inputId, value) {
  const el = document.getElementById(inputId);
  if (el) el.value = value || '';
  executePatternQuery();
}

function drilldownDeviceInterface(deviceName, ifName) {
  const devEl = document.getElementById('pat-device-name');
  const ifEl = document.getElementById('pat-in-if');
  if (devEl && deviceName) devEl.value = deviceName;
  if (ifEl && ifName) ifEl.value = ifName;
  executePatternQuery();
}

function drilldownPrefixIface(dstPrefix, deviceName, ifName) {
  const pfxEl = document.getElementById('pat-dst-prefix');
  const devEl = document.getElementById('pat-device-name');
  const ifEl = document.getElementById('pat-in-if');
  if (pfxEl && dstPrefix) pfxEl.value = dstPrefix;
  if (devEl && deviceName) devEl.value = deviceName;
  if (ifEl && ifName) ifEl.value = ifName;
  executePatternQuery();
}

function updateDrilldownBanner() {
  const banner = document.getElementById('pat-drilldown-banner');
  const chipsEl = document.getElementById('pat-drilldown-chips');
  if (!banner || !chipsEl) return;

  const fields = [
    ['Src AS', 'pat-src-as'],
    ['Dst AS', 'pat-dst-as'],
    ['Src IP', 'pat-src-ip'],
    ['Dst IP', 'pat-dst-ip'],
    ['Src Prefix', 'pat-src-prefix'],
    ['Dst Prefix', 'pat-dst-prefix'],
    ['Device', 'pat-device-name'],
    ['Interface', 'pat-in-if'],
    ['ifAlias', 'pat-if-desc'],
    ['App', 'pat-app'],
    ['IP Ver', 'pat-ip-version'],
  ];
  const active = fields
    .map(([label, id]) => ({ label, id, val: document.getElementById(id)?.value.trim() || '' }))
    .filter(x => x.val);

  const chipHtml = active.map(x => `
    <span class="px-2 py-0.5 rounded bg-slate-900 border border-cyan-500/40 text-cyan-200 flex items-center space-x-1">
      <span class="text-slate-400">${x.label}:</span>
      <b>${_fsEsc(x.val)}</b>
      <button onclick="drilldownByFilter('${x.id}', '')" class="ml-1 text-slate-400 hover:text-rose-400" title="Remove filter">&times;</button>
    </span>
  `);

  if (patSelectedDeviceIds.size > 0) {
    chipHtml.push(`
      <span class="px-2 py-0.5 rounded bg-slate-900 border border-purple-500/40 text-purple-200 flex items-center space-x-1">
        <span class="text-slate-400">Devices:</span><b>${patSelectedDeviceIds.size} selected</b>
        <button onclick="patSelectedDeviceIds.clear(); _updatePatMultiBadges(); renderPatMultiDevList(''); executePatternQuery();" class="ml-1 text-slate-400 hover:text-rose-400">&times;</button>
      </span>
    `);
  }
  if (patSelectedInterfaces.size > 0) {
    chipHtml.push(`
      <span class="px-2 py-0.5 rounded bg-slate-900 border border-emerald-500/40 text-emerald-200 flex items-center space-x-1">
        <span class="text-slate-400">Interfaces:</span><b>${patSelectedInterfaces.size} selected</b>
        <button onclick="patSelectedInterfaces.clear(); _updatePatMultiBadges(); renderPatMultiIfList(''); executePatternQuery();" class="ml-1 text-slate-400 hover:text-rose-400">&times;</button>
      </span>
    `);
  }
  const logicDesc = _buildPatLogicPreviewText();
  if (logicDesc) {
    chipHtml.push(`
      <span class="px-2 py-0.5 rounded bg-slate-900 border border-amber-500/40 text-amber-200 flex items-center space-x-1">
        <span class="text-slate-400">Logic:</span><b>${_fsEsc(logicDesc.slice(0, 80))}${logicDesc.length > 80 ? '…' : ''}</b>
        <button onclick="clearPatLogicGroups(); executePatternQuery();" class="ml-1 text-slate-400 hover:text-rose-400">&times;</button>
      </span>
    `);
  }

  if (!chipHtml.length) {
    banner.classList.add('hidden');
    chipsEl.innerHTML = '';
    return;
  }

  chipsEl.innerHTML = chipHtml.join('');
  banner.classList.remove('hidden');
}

function clearSankeyDrilldown() {
  resetPatternFilters();
}

// ================= MULTI-DEVICE, MULTI-INTERFACE & BOOLEAN LOGIC BUILDER =================

function _updatePatMultiBadges() {
  const dc = document.getElementById('pat-multi-dev-count');
  if (dc) {
    dc.innerText = String(patSelectedDeviceIds.size);
    dc.classList.toggle('hidden', patSelectedDeviceIds.size === 0);
  }
  const ic = document.getElementById('pat-multi-if-count');
  if (ic) {
    ic.innerText = String(patSelectedInterfaces.size);
    ic.classList.toggle('hidden', patSelectedInterfaces.size === 0);
  }
  const lc = document.getElementById('pat-logic-count-badge');
  const activeConds = _getActivePatLogicGroups().reduce((acc, g) => acc + g.conditions.length, 0);
  if (lc) {
    lc.innerText = String(activeConds);
    lc.classList.toggle('hidden', activeConds === 0);
  }
}

function togglePatMultiDevPopover(ev) {
  ev?.stopPropagation();
  document.getElementById('pat-multi-if-popover')?.classList.add('hidden');
  const pop = document.getElementById('pat-multi-dev-popover');
  if (pop) {
    pop.classList.toggle('hidden');
    if (!pop.classList.contains('hidden')) renderPatMultiDevList(document.getElementById('pat-multi-dev-search')?.value || '');
  }
}

function renderPatMultiDevList(query) {
  const el = document.getElementById('pat-multi-dev-list');
  if (!el) return;
  const q = String(query || '').trim().toLowerCase();
  const rows = patDevicesCache.filter(d => !q || String(d.device_name || '').toLowerCase().includes(q) || String(d.device_id || '').toLowerCase().includes(q) || String(d.site || '').toLowerCase().includes(q));
  el.innerHTML = rows.map(d => `
    <label class="flex items-center space-x-2 px-1.5 py-1 rounded hover:bg-slate-800/80 cursor-pointer text-slate-200">
      <input type="checkbox" class="rounded bg-slate-800 border-slate-600" ${patSelectedDeviceIds.has(d.device_id) ? 'checked' : ''} onchange="onPatMultiDevCheck('${_fsEsc(d.device_id)}', this.checked)">
      <span class="truncate" title="${_fsEsc(d.device_name)} (${_fsEsc(d.site || '')})">${_fsEsc(d.device_name)}</span>
    </label>
  `).join('') || '<div class="text-slate-500 px-1 py-2">No devices match.</div>';
}

function filterPatMultiDevList(val) { renderPatMultiDevList(val); }

function onPatMultiDevCheck(devId, checked) {
  if (checked) patSelectedDeviceIds.add(devId);
  else patSelectedDeviceIds.delete(devId);
  _updatePatMultiBadges();
  renderPatMultiIfList(document.getElementById('pat-multi-if-search')?.value || '');
}

function selectAllPatMultiDevs(flag) {
  patSelectedDeviceIds.clear();
  if (flag) patDevicesCache.forEach(d => patSelectedDeviceIds.add(d.device_id));
  _updatePatMultiBadges();
  renderPatMultiDevList(document.getElementById('pat-multi-dev-search')?.value || '');
  renderPatMultiIfList(document.getElementById('pat-multi-if-search')?.value || '');
}

function applyPatMultiDevSelection() {
  document.getElementById('pat-multi-dev-popover')?.classList.add('hidden');
  if (patSelectedDeviceIds.size > 0 && document.getElementById('pat-device')) {
    document.getElementById('pat-device').value = patSelectedDeviceIds.size === 1 ? Array.from(patSelectedDeviceIds)[0] : '';
  }
  executePatternQuery();
}

function togglePatMultiIfPopover(ev) {
  ev?.stopPropagation();
  document.getElementById('pat-multi-dev-popover')?.classList.add('hidden');
  const pop = document.getElementById('pat-multi-if-popover');
  if (pop) {
    pop.classList.toggle('hidden');
    if (!pop.classList.contains('hidden')) renderPatMultiIfList(document.getElementById('pat-multi-if-search')?.value || '');
  }
}

function renderPatMultiIfList(query) {
  const el = document.getElementById('pat-multi-if-list');
  if (!el) return;
  const q = String(query || '').trim().toLowerCase();
  const singleDev = document.getElementById('pat-device')?.value || '';
  const allowedDevs = patSelectedDeviceIds.size > 0 ? patSelectedDeviceIds : (singleDev ? new Set([singleDev]) : null);
  const rows = patInterfaceDetailsCache.filter(i => {
    if (allowedDevs && !allowedDevs.has(i.device_id)) return false;
    if (!q) return true;
    return String(i.if_name || '').toLowerCase().includes(q)
      || String(i.if_alias || '').toLowerCase().includes(q)
      || String(i.device_name || '').toLowerCase().includes(q);
  }).slice(0, 120);
  el.innerHTML = rows.map(i => {
    const key = `${i.device_id}:${i.if_index}`;
    const label = `${i.if_name}${i.if_alias ? ' (' + i.if_alias + ')' : ''} — ${i.device_name}`;
    return `
      <label class="flex items-center space-x-2 px-1.5 py-1 rounded hover:bg-slate-800/80 cursor-pointer text-slate-200">
        <input type="checkbox" class="rounded bg-slate-800 border-slate-600" ${patSelectedInterfaces.has(key) ? 'checked' : ''} onchange="onPatMultiIfCheck('${_fsEsc(key)}', this.checked)">
        <span class="truncate" title="${_fsEsc(label)}">${_fsEsc(label)}</span>
      </label>
    `;
  }).join('') || '<div class="text-slate-500 px-1 py-2">No interfaces match.</div>';
}

function filterPatMultiIfList(val) { renderPatMultiIfList(val); }

function onPatMultiIfCheck(key, checked) {
  if (checked) patSelectedInterfaces.add(key);
  else patSelectedInterfaces.delete(key);
  _updatePatMultiBadges();
}

function selectAllPatMultiIfs(flag) {
  if (!flag) patSelectedInterfaces.clear();
  _updatePatMultiBadges();
  renderPatMultiIfList(document.getElementById('pat-multi-if-search')?.value || '');
}

function applyPatMultiIfSelection() {
  document.getElementById('pat-multi-if-popover')?.classList.add('hidden');
  executePatternQuery();
}

document.addEventListener('click', (ev) => {
  const dp = document.getElementById('pat-multi-dev-popover');
  const ip = document.getElementById('pat-multi-if-popover');
  if (dp && !dp.contains(ev.target) && !ev.target.closest?.('#btn-pat-multi-dev')) dp.classList.add('hidden');
  if (ip && !ip.contains(ev.target) && !ev.target.closest?.('#btn-pat-multi-if')) ip.classList.add('hidden');
});

const PAT_LOGIC_FIELDS = [
  ['src_ip', 'Source IP / CIDR'],
  ['dst_ip', 'Dest IP / CIDR'],
  ['any_ip', 'Any IP (Src or Dst)'],
  ['src_prefix', 'Source Prefix'],
  ['dst_prefix', 'Dest Prefix'],
  ['device_name', 'Device (Name/ID/IP)'],
  ['interface', 'Interface / ifAlias'],
  ['src_as', 'Source ASN / Name'],
  ['dst_as', 'Dest ASN / Name'],
  ['any_as', 'Any ASN'],
  ['src_country', 'Source Country'],
  ['dst_country', 'Dest Country'],
  ['protocol', 'Protocol (tcp/udp/icmp)'],
  ['port', 'Any Port / Range'],
  ['src_port', 'Source Port'],
  ['dst_port', 'Dest Port'],
  ['application', 'Application'],
  ['dscp', 'DSCP'],
  ['upstream_provider', 'Upstream Provider'],
  ['service_name', 'Service Type'],
  ['site', 'Site / PoP']
];

function togglePatLogicBuilder() {
  document.getElementById('pat-logic-builder')?.classList.toggle('hidden');
  if (!patLogicGroups.length && !document.getElementById('pat-logic-builder')?.classList.contains('hidden')) {
    addPatLogicGroup();
  }
}

function onPatRootLogicChange(val) {
  patRootLogic = val === 'OR' ? 'OR' : 'AND';
  _renderPatLogicPreview();
}

function addPatLogicGroup(presetGroup = null) {
  patLogicGroups.push(presetGroup || {
    logic: 'OR',
    negate: false,
    conditions: [{ field: 'src_ip', op: 'in', values: '' }]
  });
  renderPatLogicGroups();
}

function removePatLogicGroup(gIdx) {
  patLogicGroups.splice(gIdx, 1);
  renderPatLogicGroups();
}

function setPatGroupProp(gIdx, prop, val) {
  if (!patLogicGroups[gIdx]) return;
  patLogicGroups[gIdx][prop] = val;
  _renderPatLogicPreview();
}

function addPatLogicCond(gIdx) {
  if (!patLogicGroups[gIdx]) return;
  patLogicGroups[gIdx].conditions.push({ field: 'dst_prefix', op: 'in', values: '' });
  renderPatLogicGroups();
}

function removePatLogicCond(gIdx, cIdx) {
  if (!patLogicGroups[gIdx]) return;
  patLogicGroups[gIdx].conditions.splice(cIdx, 1);
  if (patLogicGroups[gIdx].conditions.length === 0) patLogicGroups.splice(gIdx, 1);
  renderPatLogicGroups();
}

function setPatCondProp(gIdx, cIdx, prop, val) {
  const c = patLogicGroups[gIdx]?.conditions?.[cIdx];
  if (!c) return;
  c[prop] = val;
  _updatePatMultiBadges();
  _renderPatLogicPreview();
}

function clearPatLogicGroups() {
  patLogicGroups = [];
  renderPatLogicGroups();
  _updatePatMultiBadges();
}

function applyPatLogicPreset(preset) {
  document.getElementById('pat-logic-builder')?.classList.remove('hidden');
  if (preset === 'multi_prefix_or') {
    patRootLogic = 'AND';
    patLogicGroups = [{
      logic: 'OR', negate: false,
      conditions: [
        { field: 'src_prefix', op: 'in', values: '10.0.1.0/24, 10.0.2.0/24' },
        { field: 'dst_prefix', op: 'in', values: '27.147.200.0/24, 103.197.154.0/24' }
      ]
    }];
  } else if (preset === 'multi_dev_if') {
    patRootLogic = 'AND';
    patLogicGroups = [
      { logic: 'OR', negate: false, conditions: [{ field: 'device_name', op: 'in', values: patDevicesCache.slice(0, 2).map(d => d.device_name).join(', ') }] },
      { logic: 'OR', negate: false, conditions: [{ field: 'interface', op: 'in', values: '' }] }
    ];
  } else if (preset === 'src_or_dst_ip') {
    patRootLogic = 'AND';
    patLogicGroups = [{
      logic: 'OR', negate: false,
      conditions: [{ field: 'any_ip', op: 'in', values: '' }]
    }];
  } else if (preset === 'exclude_prefix') {
    patRootLogic = 'AND';
    patLogicGroups = [{
      logic: 'AND', negate: true,
      conditions: [{ field: 'dst_prefix', op: 'in', values: '10.0.0.0/8, 192.168.0.0/16' }]
    }];
  }
  const rl = document.getElementById('pat-root-logic');
  if (rl) rl.value = patRootLogic;
  renderPatLogicGroups();
}

function _getActivePatLogicGroups() {
  return patLogicGroups
    .map(g => ({
      logic: g.logic === 'OR' ? 'OR' : 'AND',
      negate: !!g.negate,
      conditions: (g.conditions || []).filter(c => String(c.values || '').trim() !== '')
    }))
    .filter(g => g.conditions.length > 0);
}

function _buildPatLogicPreviewText() {
  const active = _getActivePatLogicGroups();
  if (!active.length) return '';
  return active.map(g => {
    const inner = g.conditions.map(c => `${c.field} ${c.op.toUpperCase().replace('_', ' ')} [${c.values.trim()}]`).join(` ${g.logic} `);
    return g.negate ? `NOT (${inner})` : `(${inner})`;
  }).join(` ${patRootLogic} `);
}

function _renderPatLogicPreview() {
  const prev = document.getElementById('pat-logic-preview');
  if (!prev) return;
  const txt = _buildPatLogicPreviewText();
  if (!txt) {
    prev.classList.add('hidden');
    prev.textContent = '';
  } else {
    prev.textContent = `WHERE ... AND ( ${txt} )`;
    prev.classList.remove('hidden');
  }
}

function renderPatLogicGroups() {
  const el = document.getElementById('pat-logic-groups-container');
  if (!el) return;
  if (!patLogicGroups.length) {
    el.innerHTML = '<div class="text-[11px] text-slate-500 py-1">No custom logic groups. Click "+ Add Logic Group" or pick a preset above.</div>';
    _updatePatMultiBadges();
    _renderPatLogicPreview();
    return;
  }
  el.innerHTML = patLogicGroups.map((g, gIdx) => `
    <div class="p-3 rounded-lg bg-slate-900/90 border border-slate-700/80 space-y-2">
      <div class="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div class="flex items-center space-x-2">
          <span class="font-bold text-cyan-400">Group ${gIdx + 1}</span>
          <select onchange="setPatGroupProp(${gIdx}, 'logic', this.value)" class="bg-slate-950 border border-slate-700 rounded px-1.5 py-0.5 text-cyan-300 font-bold">
            <option value="AND" ${g.logic === 'AND' ? 'selected' : ''}>Match ALL (AND)</option>
            <option value="OR" ${g.logic === 'OR' ? 'selected' : ''}>Match ANY (OR)</option>
          </select>
          <label class="flex items-center space-x-1 text-rose-300 cursor-pointer">
            <input type="checkbox" ${g.negate ? 'checked' : ''} onchange="setPatGroupProp(${gIdx}, 'negate', this.checked)" class="rounded bg-slate-800 border-slate-600">
            <span class="font-bold">NOT (Exclude)</span>
          </label>
        </div>
        <div class="flex items-center space-x-1.5">
          <button type="button" onclick="addPatLogicCond(${gIdx})" class="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-emerald-300 border border-slate-700">+ Condition</button>
          <button type="button" onclick="removePatLogicGroup(${gIdx})" class="px-2 py-0.5 rounded bg-rose-950/60 hover:bg-rose-900/80 text-rose-300 border border-rose-800/50">Remove</button>
        </div>
      </div>
      <div class="space-y-1.5">
        ${g.conditions.map((c, cIdx) => `
          <div class="flex flex-wrap sm:flex-nowrap items-center gap-1.5 text-[11px]">
            <select onchange="setPatCondProp(${gIdx}, ${cIdx}, 'field', this.value)" class="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-slate-200">
              ${PAT_LOGIC_FIELDS.map(([fk, fl]) => `<option value="${fk}" ${c.field === fk ? 'selected' : ''}>${fl}</option>`).join('')}
            </select>
            <select onchange="setPatCondProp(${gIdx}, ${cIdx}, 'op', this.value)" class="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-amber-300 font-semibold">
              <option value="in" ${c.op === 'in' ? 'selected' : ''}>IN (any)</option>
              <option value="not_in" ${c.op === 'not_in' ? 'selected' : ''}>NOT IN</option>
              <option value="contains" ${c.op === 'contains' ? 'selected' : ''}>CONTAINS</option>
              <option value="not_contains" ${c.op === 'not_contains' ? 'selected' : ''}>NOT CONTAINS</option>
            </select>
            <input type="text" value="${_fsEsc(c.values || '')}" oninput="setPatCondProp(${gIdx}, ${cIdx}, 'values', this.value)" placeholder="comma-separated values (IPs, CIDRs, devices, interfaces...)" class="flex-1 min-w-[180px] bg-slate-950 border border-slate-700 rounded px-2 py-1 font-mono text-slate-100 outline-none focus:border-cyan-500">
            <button type="button" onclick="removePatLogicCond(${gIdx}, ${cIdx})" class="px-2 py-1 rounded bg-slate-800 hover:bg-rose-900/70 text-slate-400 hover:text-rose-200">&times;</button>
          </div>
        `).join('')}
      </div>
    </div>
  `).join('');
  _updatePatMultiBadges();
  _renderPatLogicPreview();
}

// ================= TRAFFIC PATTERN COMPARISON STUDIO (DoD, WoW, MoM) =================

let currentPatternStudioMode = 'multiview'; // 'multiview' | 'compare'
let currentComparisonMode = 'DAY_TO_DAY';   // 'DAY_TO_DAY' | 'WEEK_TO_WEEK' | 'MONTH_BY_MONTH' | 'CUSTOM'
let currentComparisonView = 'overlay';      // 'overlay' | 'bars' | 'deltas'
let currentDeltaDimension = 'asns';         // 'asns' | 'apps' | 'upstreams' | 'interfaces'
let activeComparisonData = null;
let chartCompareOverlay = null;
let chartCompareBars = null;

function switchPatternStudioMode(mode) {
  currentPatternStudioMode = mode;
  const btnMulti = document.getElementById('btn-mode-multiview');
  const btnCmp = document.getElementById('btn-mode-compare');
  const btnPbw = document.getElementById('btn-mode-prefix-bw');
  const contMulti = document.getElementById('container-studio-multiview');
  const contCmp = document.getElementById('container-studio-compare');
  const contPbw = document.getElementById('container-studio-prefix-bw');

  const idleCls = "px-4 py-2 rounded-lg bg-slate-900/80 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-700/60 text-xs font-bold flex items-center space-x-2 transition";
  if (btnMulti) btnMulti.className = idleCls;
  if (btnCmp) btnCmp.className = idleCls;
  if (btnPbw) btnPbw.className = idleCls;
  contMulti?.classList.add('hidden');
  contCmp?.classList.add('hidden');
  contPbw?.classList.add('hidden');

  if (mode === 'compare') {
    if (btnCmp) btnCmp.className = "px-4 py-2 rounded-lg bg-amber-500/30 text-amber-300 border border-amber-500/50 text-xs font-bold flex items-center space-x-2 shadow-sm shadow-amber-500/20";
    contCmp?.classList.remove('hidden');
    if (!activeComparisonData) {
      executePatternComparison();
    } else {
      setTimeout(() => {
        chartCompareOverlay?.resize();
        chartCompareBars?.resize();
      }, 100);
    }
  } else if (mode === 'prefix-bw') {
    if (btnPbw) btnPbw.className = "px-4 py-2 rounded-lg bg-emerald-500/30 text-emerald-300 border border-emerald-500/50 text-xs font-bold flex items-center space-x-2 shadow-sm shadow-emerald-500/20";
    contPbw?.classList.remove('hidden');
    initPrefixPeakBWDefaults();
    setTimeout(() => { chartPrefixPeakBw?.resize(); }, 100);
  } else {
    if (btnMulti) btnMulti.className = "px-4 py-2 rounded-lg bg-cyan-600/30 text-cyan-300 border border-cyan-500/50 text-xs font-bold flex items-center space-x-2 shadow-sm shadow-cyan-500/20";
    contMulti?.classList.remove('hidden');
    renderActiveGraphView();
  }
}

function setComparisonMode(mode) {
  currentComparisonMode = mode;
  ['dod', 'wow', 'mom', 'custom'].forEach(m => {
    const btn = document.getElementById(`btn-cmp-${m}`);
    if (btn) {
      const isMatch = (mode === 'DAY_TO_DAY' && m === 'dod') ||
                      (mode === 'WEEK_TO_WEEK' && m === 'wow') ||
                      (mode === 'MONTH_BY_MONTH' && m === 'mom') ||
                      (mode === 'CUSTOM' && m === 'custom');
      if (isMatch) {
        btn.className = "px-3 py-1.5 rounded-lg bg-amber-500/20 text-amber-300 border border-amber-500/40 text-xs font-bold flex items-center space-x-1.5 shadow-sm shadow-amber-500/10";
      } else {
        btn.className = "px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-700 text-xs font-medium flex items-center space-x-1.5 transition";
      }
    }
  });

  const dayBar = document.getElementById('cmp-day-date-bar');
  const customBar = document.getElementById('cmp-custom-dates-bar');
  if (mode === 'DAY_TO_DAY') {
    dayBar?.classList.remove('hidden');
    customBar?.classList.add('hidden');
  } else if (mode === 'CUSTOM') {
    dayBar?.classList.add('hidden');
    customBar?.classList.remove('hidden');
  } else {
    dayBar?.classList.add('hidden');
    customBar?.classList.add('hidden');
  }

  executePatternComparison();
}

function switchComparisonView(view) {
  currentComparisonView = view;
  ['overlay', 'bars', 'deltas'].forEach(v => {
    const btn = document.getElementById(`btn-cmpview-${v}`);
    const cont = document.getElementById(`cmp-view-${v}-container`);
    if (btn) {
      if (v === view) {
        btn.className = "px-3 py-1.5 rounded-lg bg-amber-500/20 text-amber-300 border border-amber-500/40 font-bold flex items-center space-x-1.5 shadow-sm shadow-amber-500/10";
      } else {
        btn.className = "px-3 py-1.5 rounded-lg bg-slate-900/80 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-700/60 font-medium flex items-center space-x-1.5 transition";
      }
    }
    if (cont) {
      if (v === view) cont.classList.remove('hidden');
      else cont.classList.add('hidden');
    }
  });

  if (activeComparisonData) {
    if (view === 'overlay') {
      setTimeout(() => renderComparisonOverlayChart(activeComparisonData.timeseries_comparison), 50);
    } else if (view === 'bars') {
      setTimeout(() => renderComparisonBarsChart(activeComparisonData.timeseries_comparison), 50);
    } else if (view === 'deltas') {
      renderComparisonDeltasTable();
    }
  }
}

function switchDeltaDimension(dim) {
  currentDeltaDimension = dim;
  ['asns', 'apps', 'upstreams', 'interfaces'].forEach(d => {
    const btn = document.getElementById(`btn-delta-${d}`);
    if (btn) {
      if (d === dim) {
        btn.className = "px-2.5 py-1 rounded bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 font-bold";
      } else {
        btn.className = "px-2.5 py-1 rounded bg-slate-800 text-slate-400 hover:text-slate-200";
      }
    }
  });
  renderComparisonDeltasTable();
}

async function executePatternComparison() {
  const criteria = {
    src_as: document.getElementById('pat-src-as')?.value ? parseInt(document.getElementById('pat-src-as').value) : null,
    dst_as: document.getElementById('pat-dst-as')?.value ? parseInt(document.getElementById('pat-dst-as').value) : null,
    src_country: document.getElementById('pat-src-country')?.value || null,
    dst_country: document.getElementById('pat-dst-country')?.value || null,
    src_prefix: document.getElementById('pat-src-prefix')?.value || null,
    dst_prefix: document.getElementById('pat-dst-prefix')?.value || null,
    ip_version: document.getElementById('pat-ip-version')?.value || null,
    in_if_name: document.getElementById('pat-in-if')?.value || null,
    device_id: document.getElementById('pat-device')?.value || null,
    application: document.getElementById('pat-app')?.value || null,
    dscp: document.getElementById('pat-dscp')?.value !== "" ? parseInt(document.getElementById('pat-dscp').value) : null,
    flow_direction: document.getElementById('pat-direction')?.value || null,
    upstream_provider: document.getElementById('pat-upstream')?.value || null,
    service_name: document.getElementById('pat-service')?.value || null,
  };

  if (currentComparisonMode === 'DAY_TO_DAY') {
    const targetDay = document.getElementById('cmp-target-date')?.value;
    if (targetDay) criteria.selected_date = targetDay;
  }

  const payload = {
    criteria: criteria,
    compare_mode: currentComparisonMode
  };

  if (currentComparisonMode === 'CUSTOM') {
    payload.period_current = {
      start_time: document.getElementById('cmp-p1-start')?.value || null,
      end_time: document.getElementById('cmp-p1-end')?.value || null
    };
    payload.period_baseline = {
      start_time: document.getElementById('cmp-p2-start')?.value || null,
      end_time: document.getElementById('cmp-p2-end')?.value || null
    };
  }

  try {
    const res = await fetch('/api/v1/pattern/compare', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    activeComparisonData = data;
    renderComparisonDashboard(data);
  } catch (e) {
    console.error('Pattern comparison failed:', e);
    showToast('Failed to execute pattern comparison', 'error');
  }
}

function renderComparisonDashboard(data) {
  if (!data || !data.summary_delta) return;
  const sm = data.summary_delta;
  const div = data.divergence || {};

  // KPI 1: Throughput Delta
  const deltaMbpsEl = document.getElementById('cmp-kpi-delta-mbps');
  const deltaMbpsBadge = document.getElementById('cmp-badge-mbps-trend');
  if (deltaMbpsEl) deltaMbpsEl.innerText = `${sm.delta_mbps > 0 ? '+' : ''}${Number(sm.delta_mbps).toLocaleString()} Mbps`;
  if (deltaMbpsBadge) {
    const isUp = sm.delta_mbps >= 0;
    deltaMbpsBadge.innerText = `${isUp ? '▲ +' : '▼ '}${sm.pct_change_mbps}%`;
    deltaMbpsBadge.className = isUp 
      ? "px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30"
      : "px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/30";
  }
  document.getElementById('cmp-kpi-cur-mbps').innerText = `${Number(sm.current_avg_mbps).toLocaleString()} Mbps`;
  document.getElementById('cmp-kpi-base-mbps').innerText = `${Number(sm.baseline_avg_mbps).toLocaleString()} Mbps`;

  // KPI 2: Total Volume Delta
  const deltaGbEl = document.getElementById('cmp-kpi-delta-gb');
  const deltaGbBadge = document.getElementById('cmp-badge-volume-trend');
  if (deltaGbEl) deltaGbEl.innerText = `${sm.delta_gb > 0 ? '+' : ''}${sm.delta_gb.toLocaleString()} GB`;
  if (deltaGbBadge) {
    deltaGbBadge.innerText = `${sm.pct_change_bytes > 0 ? '▲ +' : '▼ '}${sm.pct_change_bytes}%`;
  }
  document.getElementById('cmp-kpi-cur-gb').innerText = `${sm.current_total_gb.toLocaleString()} GB`;
  document.getElementById('cmp-kpi-base-gb').innerText = `${sm.baseline_total_gb.toLocaleString()} GB`;

  // KPI 3: Peak Wire-Rate Delta
  const deltaPeakEl = document.getElementById('cmp-kpi-delta-peak');
  const deltaPeakBadge = document.getElementById('cmp-badge-peak-trend');
  if (deltaPeakEl) deltaPeakEl.innerText = `${sm.delta_peak_mbps > 0 ? '+' : ''}${Number(sm.delta_peak_mbps).toLocaleString()} Mbps`;
  if (deltaPeakBadge) {
    deltaPeakBadge.innerText = `${sm.pct_change_peak > 0 ? '▲ +' : '▼ '}${sm.pct_change_peak}%`;
  }
  document.getElementById('cmp-kpi-cur-peak').innerText = `${Number(sm.current_peak_mbps).toLocaleString()} Mbps`;
  document.getElementById('cmp-kpi-base-peak').innerText = `${Number(sm.baseline_peak_mbps).toLocaleString()} Mbps`;

  // KPI 4: Divergence & Status
  const divMsg = document.getElementById('cmp-kpi-divergence-msg');
  const divBadge = document.getElementById('cmp-badge-divergence');
  const periodLbl = document.getElementById('cmp-kpi-period-label');
  if (divMsg) divMsg.innerText = div.message || "Normal diurnal variance";
  if (divBadge) {
    divBadge.innerText = div.status || "NORMAL";
    if (div.status === 'SPIKE_SURGE') {
      divBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/30";
    } else if (div.status === 'DROP_DIVERGENCE') {
      divBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/30";
    } else {
      divBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30";
    }
  }
  if (periodLbl) periodLbl.innerText = data.mode_label || "Comparison Horizon";

  // Render view
  if (currentComparisonView === 'overlay') {
    renderComparisonOverlayChart(data.timeseries_comparison);
  } else if (currentComparisonView === 'bars') {
    renderComparisonBarsChart(data.timeseries_comparison);
  } else if (currentComparisonView === 'deltas') {
    renderComparisonDeltasTable();
  }
}

function renderComparisonOverlayChart(seriesData) {
  const chartDom = document.getElementById('chart-compare-overlay');
  if (!chartDom || !window.echarts) return;
  if (!chartCompareOverlay) chartCompareOverlay = echarts.init(chartDom);

  const labels = (seriesData || []).map(s => s.label);
  const currentVals = (seriesData || []).map(s => s.current_mbps);
  const baselineVals = (seriesData || []).map(s => s.baseline_mbps);

  const option = {
    backgroundColor: 'transparent',
    tooltip: {
      trigger: 'axis',
      backgroundColor: '#0f172a',
      borderColor: '#334155',
      textStyle: { color: '#f8fafc', fontSize: 12 },
      formatter: function (params) {
        if (!params || !params.length) return '';
        const idx = params[0].dataIndex;
        const item = seriesData[idx] || {};
        const sign = item.delta_mbps >= 0 ? '+' : '';
        const color = item.delta_mbps >= 0 ? '#10b981' : '#f43f5e';
        return `
          <div class="font-bold text-slate-200 border-b border-slate-700 pb-1 mb-1.5">${item.label}</div>
          <div class="flex items-center justify-between space-x-4 mb-1">
            <span class="text-cyan-400 font-semibold">● Current Period:</span>
            <span class="font-mono font-bold text-white">${Number(item.current_mbps).toLocaleString()} Mbps</span>
          </div>
          <div class="flex items-center justify-between space-x-4 mb-1.5">
            <span class="text-amber-400 font-semibold">● Baseline Period:</span>
            <span class="font-mono font-bold text-slate-300">${Number(item.baseline_mbps).toLocaleString()} Mbps</span>
          </div>
          <div class="flex items-center justify-between space-x-4 pt-1 border-t border-slate-800 text-[11px]">
            <span class="text-slate-400">Delta Variance:</span>
            <span class="font-mono font-bold" style="color: ${color}">${sign}${item.delta_mbps} Mbps (${sign}${item.pct_change}%)</span>
          </div>
        `;
      }
    },
    legend: {
      data: ['Current Period', 'Baseline Period'],
      textStyle: { color: '#94a3b8', fontSize: 11 },
      top: 5
    },
    grid: { left: '3%', right: '4%', bottom: '8%', top: '15%', containLabel: true },
    xAxis: {
      type: 'category',
      data: labels,
      axisLine: { lineStyle: { color: '#334155' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 }
    },
    yAxis: {
      type: 'value',
      name: 'Wire-Rate (Mbps)',
      nameTextStyle: { color: '#94a3b8', fontSize: 11 },
      axisLine: { lineStyle: { color: '#334155' } },
      splitLine: { lineStyle: { color: 'rgba(51, 65, 85, 0.4)' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 }
    },
    series: [
      {
        name: 'Current Period',
        type: 'line',
        smooth: true,
        showSymbol: false,
        lineStyle: { width: 3, color: '#06b6d4' },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: 'rgba(6, 182, 212, 0.35)' },
            { offset: 1, color: 'rgba(6, 182, 212, 0.02)' }
          ])
        },
        data: currentVals
      },
      {
        name: 'Baseline Period',
        type: 'line',
        smooth: true,
        showSymbol: false,
        lineStyle: { width: 2.5, color: '#f59e0b', type: 'dashed' },
        data: baselineVals
      }
    ]
  };

  chartCompareOverlay.setOption(option);
}

function renderComparisonBarsChart(seriesData) {
  const chartDom = document.getElementById('chart-compare-bars');
  if (!chartDom || !window.echarts) return;
  if (!chartCompareBars) chartCompareBars = echarts.init(chartDom);

  const labels = (seriesData || []).map(s => s.label);
  const currentVals = (seriesData || []).map(s => s.current_mbps);
  const baselineVals = (seriesData || []).map(s => s.baseline_mbps);

  const option = {
    backgroundColor: 'transparent',
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: '#0f172a',
      borderColor: '#334155',
      textStyle: { color: '#f8fafc', fontSize: 12 }
    },
    legend: {
      data: ['Current Period', 'Baseline Period'],
      textStyle: { color: '#94a3b8', fontSize: 11 },
      top: 5
    },
    grid: { left: '3%', right: '4%', bottom: '8%', top: '15%', containLabel: true },
    xAxis: {
      type: 'category',
      data: labels,
      axisLine: { lineStyle: { color: '#334155' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 }
    },
    yAxis: {
      type: 'value',
      name: 'Throughput (Mbps)',
      nameTextStyle: { color: '#94a3b8', fontSize: 11 },
      axisLine: { lineStyle: { color: '#334155' } },
      splitLine: { lineStyle: { color: 'rgba(51, 65, 85, 0.4)' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 }
    },
    series: [
      {
        name: 'Current Period',
        type: 'bar',
        barGap: '15%',
        itemStyle: { color: '#06b6d4', borderRadius: [4, 4, 0, 0] },
        data: currentVals
      },
      {
        name: 'Baseline Period',
        type: 'bar',
        itemStyle: { color: '#f59e0b', borderRadius: [4, 4, 0, 0] },
        data: baselineVals
      }
    ]
  };

  chartCompareBars.setOption(option);
}

function renderComparisonDeltasTable() {
  const tbody = document.getElementById('table-compare-deltas-body');
  if (!tbody || !activeComparisonData) return;

  const keyMap = {
    asns: 'top_asns',
    apps: 'top_applications',
    upstreams: 'top_upstreams',
    interfaces: 'top_interfaces'
  };

  const list = activeComparisonData.dimensional_deltas?.[keyMap[currentDeltaDimension]] || [];
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="py-4 text-center text-slate-500">No dimensional changes detected for current filters</td></tr>';
    return;
  }

  tbody.innerHTML = list.map(item => {
    const isUp = item.delta_mbps >= 0;
    const badgeClass = isUp 
      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
      : 'bg-rose-500/20 text-rose-300 border border-rose-500/30';
    const icon = isUp ? '<i class="fa-solid fa-arrow-up text-emerald-400 mr-1"></i>' : '<i class="fa-solid fa-arrow-down text-rose-400 mr-1"></i>';
    const sign = isUp ? '+' : '';

    return `
      <tr class="hover:bg-slate-800/40 transition">
        <td class="py-2.5 px-3 font-semibold text-slate-200">${item.entity}</td>
        <td class="py-2.5 px-3 text-right text-slate-400">${Number(item.baseline_mbps).toLocaleString()} Mbps</td>
        <td class="py-2.5 px-3 text-right text-cyan-400 font-bold">${Number(item.current_mbps).toLocaleString()} Mbps</td>
        <td class="py-2.5 px-3 text-right font-bold ${isUp ? 'text-emerald-400' : 'text-rose-400'}">${sign}${item.delta_mbps} Mbps</td>
        <td class="py-2.5 px-3 text-right"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${badgeClass}">${sign}${item.pct_change}%</span></td>
        <td class="py-2.5 px-3 text-center text-xs font-semibold">${icon}${item.direction}</td>
      </tr>
    `;
  }).join('');
}

function exportComparisonCSV() {
  if (!activeComparisonData) {
    showToast('Run a comparison first before exporting', 'error');
    return;
  }

  let csv = "Step,Label,Current_Mbps,Baseline_Mbps,Delta_Mbps,Pct_Change\n";
  (activeComparisonData.timeseries_comparison || []).forEach(s => {
    csv += `${s.step},"${s.label}",${s.current_mbps},${s.baseline_mbps},${s.delta_mbps},${s.pct_change}\n`;
  });

  csv += "\nDimension,Entity,Current_Mbps,Baseline_Mbps,Delta_Mbps,Pct_Change,Direction\n";
  const deltas = activeComparisonData.dimensional_deltas || {};
  Object.keys(deltas).forEach(dim => {
    (deltas[dim] || []).forEach(item => {
      csv += `${dim},"${item.entity}",${item.current_mbps},${item.baseline_mbps},${item.delta_mbps},${item.pct_change},${item.direction}\n`;
    });
  });

  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `AegisFlow_Comparison_${activeComparisonData.compare_mode}_${Date.now()}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  showToast('Comparison CSV exported successfully');
}

function openCreateReportModalWithCurrentFilters() {
  document.getElementById('rep-form-src-as').value = document.getElementById('pat-src-as').value;
  document.getElementById('rep-form-dst-as').value = document.getElementById('pat-dst-as').value;
  document.getElementById('rep-form-src-prefix').value = document.getElementById('pat-src-prefix').value;
  document.getElementById('rep-form-dst-prefix').value = document.getElementById('pat-dst-prefix').value;
  document.getElementById('rep-form-in-if').value = document.getElementById('pat-in-if').value;
  document.getElementById('rep-form-country').value = document.getElementById('pat-dst-country').value;
  if (document.getElementById('rep-form-device-name')) document.getElementById('rep-form-device-name').value = document.getElementById('pat-device-name')?.value || '';
  if (document.getElementById('rep-form-if-desc')) document.getElementById('rep-form-if-desc').value = document.getElementById('pat-if-desc')?.value || '';
  document.getElementById('rep-form-window').value = document.getElementById('pat-time').value;

  const desc = [];
  if (document.getElementById('pat-src-as').value) desc.push(`Src AS${document.getElementById('pat-src-as').value}`);
  if (document.getElementById('pat-dst-as').value) desc.push(`Dst AS${document.getElementById('pat-dst-as').value}`);
  if (document.getElementById('pat-src-prefix').value) desc.push(`Prefix ${document.getElementById('pat-src-prefix').value}`);
  if (document.getElementById('pat-in-if').value) desc.push(`Interface ${document.getElementById('pat-in-if').value}`);
  if (document.getElementById('pat-device-name')?.value) desc.push(`Device ${document.getElementById('pat-device-name').value}`);
  if (document.getElementById('pat-if-desc')?.value) desc.push(`Desc "${document.getElementById('pat-if-desc').value}"`);

  document.getElementById('rep-form-name').value = desc.length ? `Automated ${desc.join(' to ')} Report` : "Custom Traffic Pattern Report";
  document.getElementById('rep-form-desc').value = `Monitors bandwidth, top talkers, and saturation for: ${desc.join(', ')}`;

  openCreateReportModal();
}

// ================= AUTOMATED REPORTS & NOTIFICATIONS =================

async function loadReports() {
  try {
    const [reportsRes, historyRes] = await Promise.all([
      fetch('/api/v1/reports'),
      fetch('/api/v1/reports/history/all')
    ]);
    const reports = await reportsRes.json();
    const history = await historyRes.json();

    // Render Saved Report Cards
    const grid = document.getElementById('grid-saved-reports');
    if (!reports.length) {
      grid.innerHTML = '<div class="p-6 text-center text-slate-500 font-mono text-xs col-span-3">No saved reports found. Click "+ Create New Report".</div>';
    } else {
      grid.innerHTML = reports.map(r => {
        const conds = r.conditions || {};
        const condBadges = Object.entries(conds)
          .filter(([k, v]) => v)
          .map(([k, v]) => `<span class="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-400 font-mono text-[10px] border border-slate-700">${k}: <b>${v}</b></span>`)
          .join(' ');

        const lastRunStr = r.last_run ? new Date(r.last_run * 1000).toLocaleString() : 'Never Executed';

        return `
          <div class="glass-card p-5 rounded-xl border border-slate-800 flex flex-col justify-between space-y-4 hover:border-slate-700 transition">
            <div>
              <div class="flex items-center justify-between">
                <span class="px-2 py-0.5 rounded text-[10px] font-bold ${r.schedule === 'DAILY' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' : (r.schedule === 'HOURLY' ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30' : 'bg-purple-500/20 text-purple-400 border border-purple-500/30')}">${r.schedule}</span>
                <span class="text-[11px] text-slate-500 font-mono">${r.id}</span>
              </div>
              <h3 class="text-sm font-bold text-white mt-2">${r.name}</h3>
              <p class="text-xs text-slate-400 mt-1">${r.description || 'Condition-based traffic report'}</p>
              
              <div class="mt-3 flex flex-wrap gap-1">
                ${condBadges || '<span class="text-[10px] text-slate-500">Global traffic scope</span>'}
              </div>

              <div class="text-[11px] text-slate-400 mt-3 pt-3 border-t border-slate-800/80 space-y-1">
                <div><i class="fa-solid fa-clock text-slate-500 mr-1.5"></i>Last Run: <span class="text-slate-200 font-semibold">${lastRunStr}</span></div>
                ${r.recipients && r.recipients.length ? `<div><i class="fa-solid fa-envelope text-slate-500 mr-1.5"></i>Recipients: <span class="text-slate-300">${r.recipients.join(', ')}</span></div>` : ''}
                ${r.webhook_url ? `<div><i class="fa-solid fa-satellite-dish text-slate-500 mr-1.5"></i>Webhook Active</div>` : ''}
              </div>
            </div>

            <div class="flex items-center justify-between pt-2 border-t border-slate-800">
              <button onclick="runReportNow('${r.id}')" class="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs flex items-center space-x-1 shadow-md shadow-emerald-600/30">
                <i class="fa-solid fa-play"></i>
                <span>Run Now</span>
              </button>
              <div class="flex items-center space-x-1.5">
                <a href="/api/v1/reports/${r.id}/export/html" target="_blank" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 text-xs font-semibold" title="View Executive HTML Report">
                  <i class="fa-solid fa-eye"></i>
                </a>
                <a href="/api/v1/reports/${r.id}/export/csv" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-amber-400 text-xs font-semibold" title="Download CSV">
                  <i class="fa-solid fa-file-csv"></i>
                </a>
                <button onclick="deleteReport('${r.id}')" class="px-2 py-1 rounded bg-slate-800 hover:bg-red-900/40 text-red-400 text-xs font-semibold" title="Delete Report">
                  <i class="fa-solid fa-trash-can"></i>
                </button>
              </div>
            </div>
          </div>
        `;
      }).join('');
    }

    // Render Execution History Table
    const tbody = document.getElementById('table-report-history');
    tbody.innerHTML = (history || []).map(h => {
      const emailStatus = h.dispatch_status && h.dispatch_status.email ? h.dispatch_status.email.status : 'SKIPPED';
      const emailClass = emailStatus === 'SENT' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' : (emailStatus === 'SPOOLED' ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30' : 'bg-slate-800 text-slate-500');
      
      const whStatus = h.dispatch_status && h.dispatch_status.webhook ? h.dispatch_status.webhook.status : 'SKIPPED';
      const whClass = whStatus === 'DELIVERED' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' : (whStatus === 'FAILED' ? 'bg-red-500/20 text-red-400 border border-red-500/30' : 'bg-slate-800 text-slate-500');

      return `
        <tr class="hover:bg-slate-800/40">
          <td class="py-2.5 text-slate-400 font-mono">${new Date(h.timestamp * 1000).toLocaleString()}</td>
          <td class="py-2.5 font-bold text-white">${h.report_name}</td>
          <td class="py-2.5 text-right font-bold text-cyan-400 font-mono">${h.avg_mbps} Mbps</td>
          <td class="py-2.5 text-right font-semibold text-emerald-400 font-mono">${h.total_data_formatted}</td>
          <td class="py-2.5 text-right text-slate-300 font-mono">${(h.flow_count || 0).toLocaleString()}</td>
          <td class="py-2.5 text-center">
            <span class="px-2 py-0.5 rounded text-[10px] font-bold ${emailClass}">${emailStatus}</span>
          </td>
          <td class="py-2.5 text-center">
            <span class="px-2 py-0.5 rounded text-[10px] font-bold ${whClass}">${whStatus}</span>
          </td>
          <td class="py-2.5 text-center">
            <a href="/api/v1/reports/${h.report_id}/export/html" target="_blank" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 text-xs font-semibold mr-1">HTML</a>
            <a href="/api/v1/reports/${h.report_id}/export/csv" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-amber-400 text-xs font-semibold">CSV</a>
          </td>
        </tr>
      `;
    }).join('') || '<tr><td colspan="8" class="py-4 text-center text-slate-500">No report execution history</td></tr>';

  } catch (e) {
    console.error('Failed to load reports:', e);
  }
}

async function runReportNow(reportId) {
  try {
    showToast('Executing report & generating notifications...', 'info');
    const res = await fetch(`/api/v1/reports/${reportId}/run?notify=true`, { method: 'POST' });
    const data = await res.json();
    if (data.status === 'SUCCESS') {
      const run = data.run;
      const emailStatus = run.dispatch_status && run.dispatch_status.email ? run.dispatch_status.email.status : 'None';
      showToast(`Report '${run.report_name}' generated! Email: ${emailStatus}`, 'success');
      loadReports();
    } else {
      showToast(data.error || 'Execution failed', 'error');
    }
  } catch (e) {
    showToast('Failed to run report', 'error');
  }
}

async function deleteReport(reportId) {
  if (!confirm(`Are you sure you want to delete report '${reportId}'?`)) return;
  try {
    await fetch(`/api/v1/reports/${reportId}`, { method: 'DELETE' });
    showToast('Report deleted', 'info');
    loadReports();
  } catch (e) {
    showToast('Delete failed', 'error');
  }
}

async function deleteAllReports() {
  if (!confirm('Are you sure you want to delete ALL scheduled reports and run history?')) return;
  try {
    const res = await fetch('/api/v1/reports', { method: 'DELETE' });
    const data = await res.json();
    showToast(`Removed ${data.removed_count || 0} scheduled reports`, 'success');
    loadReports();
  } catch (e) {
    showToast('Failed to delete all reports', 'error');
  }
}

function openCreateReportModal() {
  document.getElementById('modal-report').classList.remove('hidden');
}

function closeCreateReportModal() {
  document.getElementById('modal-report').classList.add('hidden');
}

async function submitSaveReport() {
  const name = document.getElementById('rep-form-name').value.trim();
  if (!name) {
    alert('Please enter a Report Name');
    return;
  }

  const emailsRaw = document.getElementById('rep-form-emails').value;
  const recipients = emailsRaw ? emailsRaw.split(',').map(e => e.trim()).filter(e => e) : [];

  const conditions = {
    src_as: document.getElementById('rep-form-src-as').value ? parseInt(document.getElementById('rep-form-src-as').value) : null,
    dst_as: document.getElementById('rep-form-dst-as').value ? parseInt(document.getElementById('rep-form-dst-as').value) : null,
    src_prefix: document.getElementById('rep-form-src-prefix').value.trim() || null,
    dst_prefix: document.getElementById('rep-form-dst-prefix').value.trim() || null,
    in_if_name: document.getElementById('rep-form-in-if').value.trim() || null,
    dst_country: document.getElementById('rep-form-country').value.trim() || null,
    device_name: document.getElementById('rep-form-device-name')?.value.trim() || null,
    if_description: document.getElementById('rep-form-if-desc')?.value.trim() || null,
    time_window_minutes: parseInt(document.getElementById('rep-form-window').value || 60)
  };

  const payload = {
    name: name,
    description: document.getElementById('rep-form-desc').value.trim(),
    schedule: document.getElementById('rep-form-schedule').value,
    conditions: conditions,
    recipients: recipients,
    webhook_url: document.getElementById('rep-form-webhook').value.trim(),
    status: 'ACTIVE'
  };

  try {
    const res = await fetch('/api/v1/reports', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    showToast(`Report '${payload.name}' saved and scheduled!`, 'success');
    closeCreateReportModal();
    loadReports();
  } catch (e) {
    showToast('Failed to save report', 'error');
  }
}

// ================= NOTIFICATION CENTER =================

async function openNotificationModal() {
  document.getElementById('modal-notification').classList.remove('hidden');
  try {
    const res = await fetch('/api/v1/notifications');
    const logs = await res.json();
    const listEl = document.getElementById('list-notifications-log');
    document.getElementById('badge-notification-count').innerText = logs.length;

    listEl.innerHTML = (logs || []).map(l => `
      <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800 flex items-start justify-between">
        <div class="space-y-0.5">
          <div class="font-bold text-white text-xs">${l.summary || l.type}</div>
          <div class="text-[10px] text-slate-500 font-mono">${new Date(l.timestamp * 1000).toLocaleString()}</div>
        </div>
        <span class="px-2 py-0.5 rounded text-[10px] font-bold ${l.email_status === 'SENT' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-cyan-500/20 text-cyan-400'}">${l.email_status || 'LOGGED'}</span>
      </div>
    `).join('') || '<div class="p-4 text-center text-slate-500">No alert logs</div>';
  } catch (e) {
    console.error('Failed to load notifications:', e);
  }
}

function closeNotificationModal() {
  document.getElementById('modal-notification').classList.add('hidden');
}

async function dispatchTestNotification() {
  const email = document.getElementById('test-notif-email').value.trim();
  const webhook = document.getElementById('test-notif-webhook').value.trim();

  if (!email && !webhook) {
    alert('Please enter at least an email address or webhook URL.');
    return;
  }

  try {
    showToast('Dispatching test notification...', 'info');
    const params = new URLSearchParams();
    if (email) params.set('email', email);
    if (webhook) params.set('webhook', webhook);

    const res = await fetch(`/api/v1/notifications/test?${params.toString()}`, { method: 'POST' });
    const data = await res.json();
    showToast('Test notification dispatched! Check logs.', 'success');
    openNotificationModal();
  } catch (e) {
    showToast('Test notification failed', 'error');
  }
}

function openRouterConfigModal() {
  const modal = document.getElementById('modal-router-config');
  if (modal) modal.classList.remove('hidden');
}

function closeRouterConfigModal() {
  const modal = document.getElementById('modal-router-config');
  if (modal) modal.classList.add('hidden');
}

// ================= UTILITIES =================

function formatBytes(bytes) {
  if (!bytes || bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  const colorClass = type === 'success' ? 'bg-emerald-950/80 border-emerald-500/50 text-emerald-200' : (type === 'warning' ? 'bg-amber-950/80 border-amber-500/50 text-amber-200' : (type === 'error' ? 'bg-red-950/80 border-red-500/50 text-red-200' : 'bg-slate-900 border-slate-700 text-slate-200'));

  toast.className = `px-4 py-3 rounded-lg border shadow-xl flex items-center space-x-2 text-xs font-semibold transition transform duration-300 glass-card ${colorClass}`;
  toast.innerHTML = `<i class="fa-solid fa-circle-info"></i><span>${message}</span>`;

  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

// ================= UPSTREAM & IIG TRAFFIC SHIFT ENGINE =================

let rawUpstreamsList = [];
let currentShiftSuggestions = [];
let currentActiveShiftIdx = 0;
let currentMultiParamData = [];
let currentMultiParamMode = 'IP_TO_IP';

async function loadUpstreamData() {
  try {
    const res = await fetch('/api/v1/upstreams?minutes=5');
    const data = await res.json();
    rawUpstreamsList = data.upstreams || [];

    const summary = data.summary || {};
    const capEl = document.getElementById('kpi-upstream-total-cap');
    const capSubEl = document.getElementById('kpi-upstream-total-cap-sub');
    const utilEl = document.getElementById('kpi-upstream-total-utilized');
    const utilPctEl = document.getElementById('kpi-upstream-util-pct');
    const headroomEl = document.getElementById('kpi-upstream-total-headroom');
    const congEl = document.getElementById('kpi-upstream-congested');
    const congSubEl = document.getElementById('kpi-upstream-congested-sub');
    const badgeIig = document.getElementById('badge-congested-iig');

    if (capEl) capEl.innerText = `${summary.total_capacity_tbps || 0} Tbps`;
    if (capSubEl) capSubEl.innerText = `${(summary.total_capacity_gbps || 0).toLocaleString()} Gbps Purchased Capacity`;
    if (utilEl) utilEl.innerText = `${(summary.total_utilized_gbps || 0).toLocaleString()} Gbps`;
    if (utilPctEl) utilPctEl.innerText = `${summary.overall_utilization_pct || 0}% Aggregate Utilization`;
    if (headroomEl) headroomEl.innerText = `${(summary.overall_headroom_gbps || 0).toLocaleString()} Gbps`;

    const congCount = summary.congested_count || 0;
    if (congEl) congEl.innerText = `${congCount} ${congCount === 1 ? 'Link' : 'Links'}`;
    if (congSubEl) {
      congSubEl.innerText = congCount > 0 ? `${congCount} IIG over warning threshold` : 'All IIG links operating within limits';
      congSubEl.className = congCount > 0 ? 'text-[11px] text-amber-400 mt-1 font-semibold' : 'text-[11px] text-emerald-400 mt-1';
    }

    if (badgeIig) {
      if (congCount > 0) {
        badgeIig.innerText = `! ${congCount}`;
        badgeIig.classList.remove('hidden');
      } else {
        badgeIig.classList.add('hidden');
      }
    }

    renderUpstreamTable(rawUpstreamsList);
    loadTrafficShiftSuggestions();
  } catch (e) {
    console.error('Failed to load upstream data:', e);
  }
}

function renderUpstreamTable(list) {
  const tbody = document.getElementById('table-upstreams-body');
  if (!tbody) return;

  if (!list || list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" class="py-6 text-center text-slate-500">No configured upstream providers found. Click "+ Add Upstream / Service" to create one.</td></tr>`;
    return;
  }

  tbody.innerHTML = list.map(u => {
    let serviceBadge = 'bg-cyan-500/20 text-cyan-300 border-cyan-500/30';
    if (u.service_name === 'PNI') serviceBadge = 'bg-blue-500/20 text-blue-300 border-blue-500/30';
    else if (u.service_name === 'GGC' || u.service_name === 'FNA') serviceBadge = 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30';
    else if (u.service_name === 'MixCDN' || u.service_name === 'Baishan') serviceBadge = 'bg-purple-500/20 text-purple-300 border-purple-500/30';
    else if (u.service_name === 'IX') serviceBadge = 'bg-amber-500/20 text-amber-300 border-amber-500/30';

    let barColor = 'bg-emerald-500';
    let textColor = 'text-emerald-400';
    if (u.health === 'CRITICAL') {
      barColor = 'bg-red-500 animate-pulse';
      textColor = 'text-red-400 font-bold';
    } else if (u.health === 'WARNING') {
      barColor = 'bg-amber-500';
      textColor = 'text-amber-400 font-bold';
    }

    return `
      <tr class="hover:bg-slate-800/40 transition">
        <td class="py-3">
          <div class="font-bold text-white flex items-center space-x-2">
            <span class="w-2 h-2 rounded-full ${u.status === 'ACTIVE' ? 'bg-emerald-400' : 'bg-slate-500'}"></span>
            <span>${u.provider_name}</span>
          </div>
          <div class="text-[10px] text-slate-400 truncate max-w-xs">${u.description || u.id}</div>
        </td>
        <td class="py-3">
          <span class="px-2 py-0.5 rounded text-[10px] font-bold border ${serviceBadge}">${u.service_name}</span>
        </td>
        <td class="py-3 text-right font-semibold text-slate-200">${u.capacity_gbps.toLocaleString()} Gbps</td>
        <td class="py-3 text-right font-bold ${textColor}">${u.current_gbps.toLocaleString()} Gbps</td>
        <td class="py-3 text-right text-emerald-400">${u.headroom_gbps.toLocaleString()} Gbps</td>
        <td class="py-3">
          <div class="flex items-center space-x-2">
            <div class="flex-1 bg-slate-800 rounded-full h-2 overflow-hidden border border-slate-700">
              <div class="${barColor} h-2 rounded-full transition-all duration-500" style="width: ${Math.min(u.utilization_pct, 100)}%"></div>
            </div>
            <span class="w-12 text-right ${textColor}">${u.utilization_pct}%</span>
          </div>
        </td>
        <td class="py-3 text-center">
          <span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${u.status === 'ACTIVE' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 'bg-slate-700 text-slate-400'}">${u.status}</span>
        </td>
        <td class="py-3 text-right">
          <div class="flex items-center justify-end space-x-1.5">
            <button onclick="editUpstream('${u.id}')" title="Edit Configuration" class="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-cyan-400 transition"><i class="fa-solid fa-pen text-xs"></i></button>
            <button onclick="deleteUpstream('${u.id}')" title="Delete" class="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-red-400 transition"><i class="fa-solid fa-trash text-xs"></i></button>
          </div>
        </td>
      </tr>
    `;
  }).join('');
}

function filterUpstreamServiceTable(svc) {
  // Update active chip style
  const container = document.getElementById('filter-chips-services');
  if (container) {
    container.querySelectorAll('button').forEach(btn => {
      if (btn.innerText.trim() === svc) {
        btn.className = 'px-2.5 py-1 rounded-lg bg-cyan-600/30 text-cyan-300 border border-cyan-500/30 font-semibold';
      } else {
        btn.className = 'px-2.5 py-1 rounded-lg bg-slate-800 text-slate-400 hover:text-white';
      }
    });
  }

  if (svc === 'ALL') {
    renderUpstreamTable(rawUpstreamsList);
  } else {
    const filtered = rawUpstreamsList.filter(u => u.service_name === svc);
    renderUpstreamTable(filtered);
  }
}

async function loadTrafficShiftSuggestions() {
  const container = document.getElementById('container-shift-suggestions');
  if (!container) return;

  try {
    const res = await fetch('/api/v1/upstreams/shift-suggestions?minutes=5');
    const suggestions = await res.json();
    currentShiftSuggestions = suggestions || [];

    if (!suggestions || suggestions.length === 0) {
      container.innerHTML = `
        <div class="p-4 rounded-xl bg-emerald-950/20 border border-emerald-500/30 flex items-center justify-between text-xs font-mono">
          <div class="flex items-center space-x-3">
            <div class="w-8 h-8 rounded-lg bg-emerald-500/20 text-emerald-400 flex items-center justify-center border border-emerald-500/30">
              <i class="fa-solid fa-circle-check text-base"></i>
            </div>
            <div>
              <div class="font-bold text-white font-sans text-sm">All Upstream IIG Bandwidths Balanced</div>
              <div class="text-slate-400 text-xs mt-0.5">All 5+ upstream providers are operating below 80% threshold. No traffic rebalancing required.</div>
            </div>
          </div>
          <span class="px-2.5 py-1 rounded bg-emerald-500/20 text-emerald-300 font-bold text-[11px] border border-emerald-500/30">BALANCED</span>
        </div>
      `;
      return;
    }

    container.innerHTML = suggestions.map((s, idx) => {
      const isCrit = s.priority === 'HIGH';
      const badgeClass = isCrit ? 'bg-red-500/20 text-red-400 border-red-500/40' : 'bg-amber-500/20 text-amber-400 border-amber-500/40';
      const borderClass = isCrit ? 'border-red-500/50 bg-red-950/30' : 'border-amber-500/50 bg-amber-950/30';

      const asnsHtml = (s.candidate_asns || []).map(a =>
        `<span class="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300 text-[10px]">
          <strong>${a.name}</strong> (${a.sample_prefix}) · <span class="text-amber-400 font-bold">~${a.estimated_traffic_gbps} Gbps</span>
        </span>`
      ).join(' ');

      return `
        <div class="p-5 rounded-xl border ${borderClass} shadow-xl space-y-3">
          <div class="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div class="flex items-start space-x-3">
              <div class="w-9 h-9 rounded-lg ${badgeClass} border flex items-center justify-center mt-0.5">
                <i class="fa-solid fa-triangle-exclamation text-base ${isCrit ? 'animate-bounce' : ''}"></i>
              </div>
              <div>
                <div class="flex items-center space-x-2">
                  <span class="px-2 py-0.5 rounded text-[10px] font-bold border ${badgeClass}">${s.priority} CONGESTION</span>
                  <span class="text-sm font-bold text-white">${s.title}</span>
                </div>
                <p class="text-xs text-slate-300 mt-1">${s.reason}</p>
              </div>
            </div>
            <div class="flex items-center space-x-2">
              <button onclick="openShiftDetailsModal(${idx})" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold flex items-center space-x-1.5 transition">
                <i class="fa-solid fa-code text-cyan-400"></i>
                <span>View BGP Policy</span>
              </button>
              <button onclick="executeShiftDirectly(${idx})" class="px-4 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-bold text-xs flex items-center space-x-1.5 shadow-lg shadow-amber-600/30 transition">
                <i class="fa-solid fa-bolt"></i>
                <span>Deploy Traffic Shift</span>
              </button>
            </div>
          </div>

          <div class="pt-2 border-t border-slate-800/80 flex flex-wrap items-center gap-2">
            <span class="text-[11px] text-slate-400 font-semibold uppercase tracking-wider">Candidate ASNs to Divert:</span>
            <div class="flex flex-wrap gap-1.5 font-mono">
              ${asnsHtml}
            </div>
          </div>
        </div>
      `;
    }).join('');
  } catch (e) {
    console.error('Failed to load traffic shift suggestions:', e);
  }
}

function openShiftDetailsModal(idx) {
  const s = currentShiftSuggestions[idx];
  if (!s) return;
  currentActiveShiftIdx = idx;

  const modal = document.getElementById('modal-traffic-shift-details');
  const content = document.getElementById('modal-shift-content');
  if (!modal || !content) return;

  content.innerHTML = `
    <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-2">
      <div class="text-sm font-bold text-white">${s.title}</div>
      <div class="text-xs text-slate-400">${s.reason}</div>
      <div class="grid grid-cols-2 gap-3 text-xs pt-1">
        <div>
          <span class="text-slate-500">Source Congested IIG:</span>
          <div class="text-red-400 font-bold">${s.source_upstream.provider_name} (${s.source_upstream.service_name}) - ${s.source_upstream.utilization_pct}% (${s.source_upstream.current_gbps}G / ${s.source_upstream.capacity_gbps}G)</div>
        </div>
        <div>
          <span class="text-slate-500">Target Absorption IIG:</span>
          <div class="text-emerald-400 font-bold">${s.target_upstream.provider_name} (${s.target_upstream.service_name}) - ${s.target_upstream.headroom_gbps}G Headroom</div>
        </div>
      </div>
    </div>

    <div>
      <div class="text-xs font-semibold text-slate-300 mb-1 flex items-center justify-between">
        <span>BGP Routing Configuration (Cisco IOS-XR / ASR 9000)</span>
        <button onclick="copyToClipboard('code-bgp-cisco')" class="text-cyan-400 hover:text-cyan-300 text-[11px]"><i class="fa-solid fa-copy mr-1"></i>Copy</button>
      </div>
      <pre id="code-bgp-cisco" class="p-3 rounded bg-slate-950 text-cyan-300 text-[11px] border border-slate-800 overflow-x-auto">${s.bgp_commands.cisco_iosxr}</pre>
    </div>

    <div>
      <div class="text-xs font-semibold text-slate-300 mb-1 flex items-center justify-between">
        <span>BGP Routing Configuration (Juniper Junos PTX / MX)</span>
        <button onclick="copyToClipboard('code-bgp-juniper')" class="text-cyan-400 hover:text-cyan-300 text-[11px]"><i class="fa-solid fa-copy mr-1"></i>Copy</button>
      </div>
      <pre id="code-bgp-juniper" class="p-3 rounded bg-slate-950 text-emerald-300 text-[11px] border border-slate-800 overflow-x-auto">${s.bgp_commands.juniper_junos}</pre>
    </div>
  `;

  modal.classList.remove('hidden');
}

function closeShiftDetailsModal() {
  const modal = document.getElementById('modal-traffic-shift-details');
  if (modal) modal.classList.add('hidden');
}

function copyToClipboard(elemId) {
  const el = document.getElementById(elemId);
  if (!el) return;
  navigator.clipboard.writeText(el.innerText).then(() => {
    showToast('BGP command copied to clipboard!', 'success');
  });
}

async function executeCurrentShift() {
  closeShiftDetailsModal();
  await executeShiftDirectly(currentActiveShiftIdx);
}

async function executeShiftDirectly(idx) {
  const s = currentShiftSuggestions[idx];
  if (!s) return;

  try {
    showToast(`Deploying BGP traffic shift from ${s.source_upstream.provider_name} to ${s.target_upstream.provider_name}...`, 'info');
    const res = await fetch('/api/v1/upstreams/shift-execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(s)
    });
    const data = await res.json();
    showToast('Traffic shift policy dispatched! BGP local-preference updated.', 'success');
    loadUpstreamData();
  } catch (e) {
    showToast('Failed to deploy traffic shift', 'error');
  }
}

// ================= MULTI-PARAMETER FLOW MAPPING =================

async function loadMultiParameterFlows(groupBy = 'IP_TO_IP') {
  currentMultiParamMode = groupBy;

  // Update button highlights
  ['ip-to-ip', 'prefix', 'device', 'asn', 'up-svc'].forEach(key => {
    const btn = document.getElementById(`btn-map-${key}`);
    if (btn) btn.className = 'px-2.5 py-1 rounded bg-slate-800 text-slate-400 hover:text-white';
  });

  if (groupBy === 'IP_TO_IP') {
    const b = document.getElementById('btn-map-ip-to-ip');
    if (b) b.className = 'px-2.5 py-1 rounded bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 font-semibold';
    document.getElementById('th-map-src').innerText = 'Source IP';
    document.getElementById('th-map-dst').innerText = 'Destination IP';
  } else if (groupBy === 'PREFIX_TO_PREFIX') {
    const b = document.getElementById('btn-map-prefix');
    if (b) b.className = 'px-2.5 py-1 rounded bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 font-semibold';
    document.getElementById('th-map-src').innerText = 'Source Subnet Prefix (/24)';
    document.getElementById('th-map-dst').innerText = 'Destination Subnet Prefix (/24)';
  } else if (groupBy === 'DEVICE_TO_IP') {
    const b = document.getElementById('btn-map-device');
    if (b) b.className = 'px-2.5 py-1 rounded bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 font-semibold';
    document.getElementById('th-map-src').innerText = 'Edge Router / Device';
    document.getElementById('th-map-dst').innerText = 'Destination IP';
  } else if (groupBy === 'ASN_TO_ASN') {
    const b = document.getElementById('btn-map-asn');
    if (b) b.className = 'px-2.5 py-1 rounded bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 font-semibold';
    document.getElementById('th-map-src').innerText = 'Origin Autonomous System (ASN)';
    document.getElementById('th-map-dst').innerText = 'Destination Autonomous System (ASN)';
  } else if (groupBy === 'UPSTREAM_TO_SERVICE') {
    const b = document.getElementById('btn-map-up-svc');
    if (b) b.className = 'px-2.5 py-1 rounded bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 font-semibold';
    document.getElementById('th-map-src').innerText = 'Carrier Upstream Provider';
    document.getElementById('th-map-dst').innerText = 'Delivery Service Pool';
  }

  const tbody = document.getElementById('table-multiparam-flows-body');
  if (tbody) tbody.innerHTML = `<tr><td colspan="8" class="py-6 text-center text-slate-500">Querying multi-parameter flow correlation...</td></tr>`;

  try {
    const res = await fetch(`/api/v1/upstreams/multi-parameter-flows?group_by=${groupBy}&minutes=60&limit=30`);
    const data = await res.json();
    currentMultiParamData = data.flows || [];

    if (!currentMultiParamData || currentMultiParamData.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="py-6 text-center text-slate-500">No active flow records found for this parameter grouping.</td></tr>`;
      return;
    }

    tbody.innerHTML = currentMultiParamData.map(f => `
      <tr class="hover:bg-slate-800/40 transition">
        <td class="py-2.5 font-bold text-white">${f.source_entity || 'N/A'}</td>
        <td class="py-2.5 text-slate-200">${f.destination_entity || 'N/A'}</td>
        <td class="py-2.5 font-semibold text-cyan-300">${f.upstream_provider || 'Tata Communications'}</td>
        <td class="py-2.5"><span class="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700">${f.service_name || 'IPT'}</span></td>
        <td class="py-2.5 text-right font-bold text-cyan-400">${f.gbps || (f.mbps / 1000).toFixed(3)} Gbps</td>
        <td class="py-2.5 text-right text-slate-300">${(f.mbps || 0).toLocaleString()} Mbps</td>
        <td class="py-2.5 text-right text-slate-400">${(f.packets || 0).toLocaleString()}</td>
        <td class="py-2.5 text-right text-slate-400">${(f.flow_count || 1).toLocaleString()}</td>
      </tr>
    `).join('');
  } catch (e) {
    console.error('Failed to load multi-parameter flows:', e);
  }
}

function exportMultiParamCSV() {
  if (!currentMultiParamData || currentMultiParamData.length === 0) {
    showToast('No flow mapping data available to export.', 'warning');
    return;
  }

  const headers = ['Source Entity', 'Destination Entity', 'Upstream Provider', 'Service Name', 'Gbps', 'Mbps', 'Packets', 'Flow Count'];
  const rows = currentMultiParamData.map(f => [
    `"${f.source_entity || ''}"`,
    `"${f.destination_entity || ''}"`,
    `"${f.upstream_provider || ''}"`,
    `"${f.service_name || ''}"`,
    f.gbps || 0,
    f.mbps || 0,
    f.packets || 0,
    f.flow_count || 1
  ]);

  const csvContent = 'data:text/csv;charset=utf-8,' + [headers.join(','), ...rows.map(e => e.join(','))].join('\n');
  const encodedUri = encodeURI(csvContent);
  const link = document.createElement('a');
  link.setAttribute('href', encodedUri);
  link.setAttribute('download', `AegisFlow_TrafficMapping_${currentMultiParamMode}_${Date.now()}.csv`);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  showToast('Flow mapping CSV exported successfully.', 'success');
}

// ================= MODAL CONTROLLERS =================

function openAddUpstreamModal() {
  document.getElementById('modal-up-id').value = '';
  document.getElementById('modal-up-title').innerText = 'Add Upstream Provider & Service Capacity';
  document.getElementById('modal-up-provider-name').value = '';
  document.getElementById('modal-up-service-name').value = 'IPT';
  document.getElementById('modal-up-capacity-gbps').value = '200';
  document.getElementById('modal-up-warn-th').value = '80';
  document.getElementById('modal-up-crit-th').value = '90';
  document.getElementById('modal-up-cost').value = '0.45';
  document.getElementById('modal-up-asns').value = '';
  document.getElementById('modal-up-interfaces').value = '';
  document.getElementById('wrapper-custom-service').classList.add('hidden');
  document.getElementById('modal-upstream-provider').classList.remove('hidden');
}

function closeUpstreamModal() {
  document.getElementById('modal-upstream-provider').classList.add('hidden');
}

function onServiceTypeChange(val) {
  const customWrapper = document.getElementById('wrapper-custom-service');
  if (val === 'CUSTOM') {
    customWrapper.classList.remove('hidden');
  } else {
    customWrapper.classList.add('hidden');
  }
}

function setUpstreamPreset(provider, service, cap) {
  document.getElementById('modal-up-provider-name').value = provider;
  document.getElementById('modal-up-service-name').value = service;
  document.getElementById('modal-up-capacity-gbps').value = cap;
  onServiceTypeChange(service);
}

function editUpstream(id) {
  const u = rawUpstreamsList.find(x => x.id === id);
  if (!u) return;

  document.getElementById('modal-up-id').value = u.id;
  document.getElementById('modal-up-title').innerText = `Edit ${u.provider_name} (${u.service_name})`;
  document.getElementById('modal-up-provider-name').value = u.provider_name;
  document.getElementById('modal-up-service-name').value = u.service_name;
  document.getElementById('modal-up-capacity-gbps').value = u.capacity_gbps;
  document.getElementById('modal-up-warn-th').value = u.warn_threshold_pct;
  document.getElementById('modal-up-crit-th').value = u.crit_threshold_pct;
  document.getElementById('modal-up-cost').value = u.cost_per_mbps || 0;
  document.getElementById('modal-up-asns').value = (u.associated_asns || []).join(', ');
  document.getElementById('modal-up-interfaces').value = (u.associated_interfaces || []).join(', ');
  onServiceTypeChange(u.service_name);

  document.getElementById('modal-upstream-provider').classList.remove('hidden');
}

async function saveUpstreamProvider() {
  const uid = document.getElementById('modal-up-id').value.trim();
  const provider = document.getElementById('modal-up-provider-name').value.trim();
  let service = document.getElementById('modal-up-service-name').value;
  if (service === 'CUSTOM') {
    service = document.getElementById('modal-up-custom-service').value.trim().toUpperCase() || 'CUSTOM';
  }
  const cap = parseFloat(document.getElementById('modal-up-capacity-gbps').value) || 100.0;
  const warn = parseFloat(document.getElementById('modal-up-warn-th').value) || 80.0;
  const crit = parseFloat(document.getElementById('modal-up-crit-th').value) || 90.0;
  const cost = parseFloat(document.getElementById('modal-up-cost').value) || 0.40;

  const asnsRaw = document.getElementById('modal-up-asns').value;
  const asns = asnsRaw.split(',').map(x => parseInt(x.trim())).filter(x => !isNaN(x));

  const ifacesRaw = document.getElementById('modal-up-interfaces').value;
  const ifaces = ifacesRaw.split(',').map(x => x.trim()).filter(x => x.length > 0);

  if (!provider) {
    alert('Please enter an Upstream Provider Name.');
    return;
  }

  const payload = {
    provider_name: provider,
    service_name: service,
    capacity_gbps: cap,
    warn_threshold_pct: warn,
    crit_threshold_pct: crit,
    cost_per_mbps: cost,
    associated_asns: asns,
    associated_interfaces: ifaces,
    status: 'ACTIVE'
  };

  try {
    if (uid) {
      await fetch(`/api/v1/upstreams/${uid}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      showToast(`Updated upstream provider ${provider} (${service})`, 'success');
    } else {
      await fetch('/api/v1/upstreams', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      showToast(`Created upstream provider ${provider} (${service})`, 'success');
    }
    closeUpstreamModal();
    loadUpstreamData();
  } catch (e) {
    showToast('Failed to save upstream provider', 'error');
  }
}

async function deleteUpstream(id) {
  if (!confirm(`Are you sure you want to remove upstream provider ${id}?`)) return;
  try {
    await fetch(`/api/v1/upstreams/${id}`, { method: 'DELETE' });
    showToast('Upstream provider removed', 'success');
    loadUpstreamData();
  } catch (e) {
    showToast('Failed to delete upstream', 'error');
  }
}

// ================= CLEAR HISTORICAL & SAMPLE DATA =================

function openClearDataModal() {
  const modal = document.getElementById('clear-data-modal');
  if (modal) modal.classList.remove('hidden');
}

function closeClearDataModal() {
  const modal = document.getElementById('clear-data-modal');
  if (modal) modal.classList.add('hidden');
}

async function executeClearHistoricalData() {
  const clearFlows = document.getElementById('chk-clear-flows')?.checked ?? true;
  const clearDevices = document.getElementById('chk-clear-devices')?.checked ?? false;
  const clearReports = document.getElementById('chk-clear-reports')?.checked ?? false;

  if (!clearFlows && !clearDevices && !clearReports) {
    showToast('Select at least one data category to purge', 'warning');
    return;
  }

  try {
    const res = await fetch('/api/v1/system/clear-data', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        clear_flows: clearFlows,
        clear_devices: clearDevices,
        clear_reports: clearReports
      })
    });
    const result = await res.json();
    if (result.status === 'SUCCESS') {
      closeClearDataModal();
      patternOptionsLoaded = false;
      activePatternMultiviewData = null;
      showToast('All selected historical/sample data purged successfully', 'success');
      if (typeof refreshCurrentTab === 'function') {
        refreshCurrentTab();
      }
      if (document.getElementById('tab-pattern') && !document.getElementById('tab-pattern').classList.contains('hidden')) {
        loadPatternStudio();
      }
    } else {
      showToast('Failed to purge historical data', 'error');
    }
  } catch (e) {
    console.error('Clear data error:', e);
    showToast('Error purging historical data', 'error');
  }
}

// ================= INTERFACE UTILIZATION HISTORY MODAL =================

function openInterfaceHistoryModal(deviceId, ifIndex, ifName, ifAlias, deviceName, speedReadable) {
  activeIfHistoryCtx = { deviceId, ifIndex, ifName, ifAlias, deviceName, speedReadable };
  document.getElementById('if-hist-title').innerText = `${deviceName} — ${ifName} (${speedReadable || ''})`;
  document.getElementById('if-hist-subtitle').innerText = ifAlias ? `Description: ${ifAlias}` : 'Traffic Utilization History (IN / OUT)';
  document.getElementById('modal-interface-history').classList.remove('hidden');
  loadInterfaceHistoryRange(60);
}

function closeInterfaceHistoryModal() {
  document.getElementById('modal-interface-history').classList.add('hidden');
}

async function loadInterfaceHistoryRange(minutes) {
  if (!activeIfHistoryCtx) return;
  const { deviceId, ifIndex } = activeIfHistoryCtx;
  await fetchAndRenderInterfaceHistory(`/api/v1/interfaces/history?device_id=${encodeURIComponent(deviceId)}&if_index=${ifIndex}&minutes=${minutes}`);
}

async function loadInterfaceHistoryCustom() {
  if (!activeIfHistoryCtx) return;
  const startDt = document.getElementById('if-hist-start').value;
  const endDt = document.getElementById('if-hist-end').value;
  if (!startDt || !endDt) {
    showToast('Select both start and end date/time', 'warning');
    return;
  }
  const { deviceId, ifIndex } = activeIfHistoryCtx;
  await fetchAndRenderInterfaceHistory(`/api/v1/interfaces/history?device_id=${encodeURIComponent(deviceId)}&if_index=${ifIndex}&start_time=${encodeURIComponent(startDt)}&end_time=${encodeURIComponent(endDt)}`);
}

async function fetchAndRenderInterfaceHistory(url) {
  try {
    const res = await fetch(url);
    const data = await res.json();
    const sm = data.summary || {};
    document.getElementById('if-hist-peak-in').innerText = `${Number(sm.peak_in_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('if-hist-peak-out').innerText = `${Number(sm.peak_out_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('if-hist-avg').innerText = `${Number(sm.avg_in_mbps || 0).toLocaleString()} / ${Number(sm.avg_out_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('if-hist-peak-util').innerText = `${sm.peak_util_pct || 0}%`;

    const el = document.getElementById('chart-interface-history');
    if (!el) return;
    if (!chartInterfaceHistory) chartInterfaceHistory = echarts.init(el);

    const ts = data.timeseries || [];
    if (!ts.length) {
      chartInterfaceHistory.setOption({
        backgroundColor: 'transparent',
        graphic: [{
          type: 'text', left: 'center', top: 'middle',
          style: { text: 'No historical data recorded for this date range yet', fill: '#64748b', fontSize: 13 }
        }],
        xAxis: { show: false }, yAxis: { show: false }, series: []
      }, true);
      chartInterfaceHistory.resize();
      return;
    }

    chartInterfaceHistory.setOption({
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis', backgroundColor: '#0f172a', borderColor: '#334155', textStyle: { color: '#f8fafc', fontSize: 12 } },
      legend: { data: ['IN Traffic (Mbps)', 'OUT Traffic (Mbps)'], textStyle: { color: '#94a3b8' }, top: 6 },
      grid: { left: 60, right: 25, top: 40, bottom: 30 },
      xAxis: { type: 'category', data: ts.map(p => formatLocalTimeLabel(p.time_point, true)), axisLabel: { color: '#94a3b8', fontSize: 10 }, axisLine: { lineStyle: { color: '#334155' } } },
      yAxis: { type: 'value', name: 'Mbps', nameTextStyle: { color: '#94a3b8' }, axisLabel: { color: '#94a3b8', fontSize: 10 }, splitLine: { lineStyle: { color: '#1e293b' } } },
      series: [
        {
          name: 'IN Traffic (Mbps)', type: 'line', smooth: true, showSymbol: false,
          data: ts.map(p => p.in_mbps),
          lineStyle: { color: '#06b6d4', width: 2 },
          areaStyle: { color: 'rgba(6, 182, 212, 0.18)' }
        },
        {
          name: 'OUT Traffic (Mbps)', type: 'line', smooth: true, showSymbol: false,
          data: ts.map(p => p.out_mbps),
          lineStyle: { color: '#10b981', width: 2 },
          areaStyle: { color: 'rgba(16, 185, 129, 0.15)' }
        }
      ]
    }, true);
    chartInterfaceHistory.resize();
  } catch (e) {
    console.error('Interface history load error:', e);
    showToast('Failed to load interface history', 'error');
  }
}

// ================= DESTINATION SUBNET HISTORICAL BW UTILIZATION MODAL =================

function openSubnetHistoryModal(subnet) {
  const cleanSubnet = String(subnet || '').trim();
  if (!cleanSubnet || cleanSubnet.startsWith('Other ')) return;
  const deviceName = document.getElementById('pat-device-name')?.value.trim() || '';
  const inIfName = document.getElementById('pat-in-if')?.value.trim() || '';
  const curMin = document.getElementById('pat-time')?.value || '60';
  const startDt = document.getElementById('pat-start-datetime')?.value || '';
  const endDt = document.getElementById('pat-end-datetime')?.value || '';

  activeSubnetHistoryCtx = { subnet: cleanSubnet, deviceName, inIfName };
  document.getElementById('subnet-hist-title').innerText = `Destination Subnet BW History — ${cleanSubnet}`;
  const scopeParts = [];
  if (deviceName) scopeParts.push(`Device: ${deviceName}`);
  if (inIfName) scopeParts.push(`Interface: ${inIfName}`);
  document.getElementById('subnet-hist-subtitle').innerText = scopeParts.length
    ? `Filtered Scope (${scopeParts.join(' | ')})`
    : 'All Active Routers & NetFlow/NetStream Interfaces';
  document.getElementById('modal-subnet-history').classList.remove('hidden');

  if (curMin === 'CUSTOM' && startDt && endDt) {
    document.getElementById('subnet-hist-start').value = startDt;
    document.getElementById('subnet-hist-end').value = endDt;
    loadSubnetHistoryCustom();
  } else {
    const mins = parseInt(curMin, 10) || 60;
    loadSubnetHistoryRange(mins);
  }
}
window.openSubnetHistoryModal = openSubnetHistoryModal;

function closeSubnetHistoryModal() {
  document.getElementById('modal-subnet-history').classList.add('hidden');
}

function filterPatternByActiveSubnet() {
  if (!activeSubnetHistoryCtx) return;
  const pfxEl = document.getElementById('pat-dst-prefix');
  if (pfxEl) pfxEl.value = activeSubnetHistoryCtx.subnet;
  closeSubnetHistoryModal();
  executePatternQuery();
}

async function loadSubnetHistoryRange(minutes) {
  if (!activeSubnetHistoryCtx) return;
  const { subnet, deviceName, inIfName } = activeSubnetHistoryCtx;
  const params = new URLSearchParams({ subnet, minutes: String(minutes) });
  if (deviceName) params.set('device_name', deviceName);
  if (inIfName) params.set('in_if_name', inIfName);
  await fetchAndRenderSubnetHistory(`/api/v1/subnets/history?${params.toString()}`);
}

async function loadSubnetHistoryCustom() {
  if (!activeSubnetHistoryCtx) return;
  const startDt = document.getElementById('subnet-hist-start').value;
  const endDt = document.getElementById('subnet-hist-end').value;
  if (!startDt || !endDt) {
    showToast('Select both start and end date/time', 'warning');
    return;
  }
  const { subnet, deviceName, inIfName } = activeSubnetHistoryCtx;
  const params = new URLSearchParams({ subnet, start_time: startDt, end_time: endDt });
  if (deviceName) params.set('device_name', deviceName);
  if (inIfName) params.set('in_if_name', inIfName);
  await fetchAndRenderSubnetHistory(`/api/v1/subnets/history?${params.toString()}`);
}

async function fetchAndRenderSubnetHistory(url) {
  try {
    const res = await fetchWithTimeout(url, {}, 30000);
    const data = await res.json();
    const sm = data.summary || {};
    document.getElementById('subnet-hist-current').innerText = `${Number(sm.current_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('subnet-hist-peak').innerText = `${Number(sm.peak_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('subnet-hist-avg').innerText = `${Number(sm.avg_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('subnet-hist-p95').innerText = `${Number(sm.p95_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('subnet-hist-vol').innerText = `${Number(sm.total_gb || 0).toLocaleString()} GB`;

    const srcBody = document.getElementById('subnet-hist-sources-body');
    if (srcBody) {
      srcBody.innerHTML = (data.top_sources || []).map(s => `
        <tr class="hover:bg-slate-800/40">
          <td class="py-1.5 text-cyan-400">${s.src_name} <span class="text-slate-500 text-[10px]">(AS${s.src_as})</span></td>
          <td class="py-1.5 text-right text-emerald-400 font-bold">${Number(s.mbps || 0).toLocaleString()}</td>
          <td class="py-1.5 text-right text-slate-300">${s.share_pct}%</td>
        </tr>
      `).join('') || '<tr><td colspan="3" class="py-3 text-center text-slate-500">No source ASN data</td></tr>';
    }

    const ifBody = document.getElementById('subnet-hist-ifaces-body');
    if (ifBody) {
      ifBody.innerHTML = (data.top_interfaces || []).map(i => `
        <tr class="hover:bg-slate-800/40">
          <td class="py-1.5 text-slate-200">${i.device_name}</td>
          <td class="py-1.5 text-cyan-400 font-bold">${i.if_name}${i.if_alias ? ` <span class="text-slate-400 text-[10px]">(${i.if_alias})</span>` : ''}</td>
          <td class="py-1.5 text-right text-emerald-400 font-bold">${Number(i.mbps || 0).toLocaleString()}</td>
          <td class="py-1.5 text-right text-slate-300">${i.share_pct}%</td>
        </tr>
      `).join('') || '<tr><td colspan="4" class="py-3 text-center text-slate-500">No interface data</td></tr>';
    }

    const el = document.getElementById('chart-subnet-history');
    if (!el) return;
    if (!chartSubnetHistory) chartSubnetHistory = echarts.init(el);

    const ts = data.timeseries || [];
    if (!ts.length) {
      chartSubnetHistory.setOption({
        backgroundColor: 'transparent',
        graphic: [{
          type: 'text', left: 'center', top: 'middle',
          style: { text: 'No historical telemetry recorded for this subnet in selected date range', fill: '#64748b', fontSize: 13 }
        }],
        xAxis: { show: false }, yAxis: { show: false }, series: []
      }, true);
      chartSubnetHistory.resize();
      return;
    }

    chartSubnetHistory.setOption({
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis', backgroundColor: '#0f172a', borderColor: '#334155', textStyle: { color: '#f8fafc', fontSize: 12 } },
      legend: { data: ['Throughput (Mbps)', 'Packet Rate (PPS)'], textStyle: { color: '#94a3b8' }, top: 6 },
      grid: { left: 60, right: 60, top: 40, bottom: 30 },
      xAxis: { type: 'category', data: ts.map(p => formatLocalTimeLabel(p.time_point, true)), axisLabel: { color: '#94a3b8', fontSize: 10 }, axisLine: { lineStyle: { color: '#334155' } } },
      yAxis: [
        { type: 'value', name: 'Mbps', nameTextStyle: { color: '#94a3b8' }, axisLabel: { color: '#94a3b8', fontSize: 10 }, splitLine: { lineStyle: { color: '#1e293b' } } },
        { type: 'value', name: 'PPS', nameTextStyle: { color: '#94a3b8' }, axisLabel: { color: '#94a3b8', fontSize: 10 }, splitLine: { show: false } }
      ],
      series: [
        {
          name: 'Throughput (Mbps)', type: 'line', smooth: true, showSymbol: false, yAxisIndex: 0,
          data: ts.map(p => p.mbps),
          lineStyle: { color: '#a855f7', width: 2.5 },
          areaStyle: { color: 'rgba(168, 85, 247, 0.22)' }
        },
        {
          name: 'Packet Rate (PPS)', type: 'line', smooth: true, showSymbol: false, yAxisIndex: 1,
          data: ts.map(p => p.pps),
          lineStyle: { color: '#06b6d4', width: 1.5, type: 'dashed' }
        }
      ]
    }, true);
    chartSubnetHistory.resize();
  } catch (e) {
    console.error('Subnet history load error:', e);
    showToast('Failed to load subnet historical utilization', 'error');
  }
}

// ================= DEVICE DETAILS MODAL =================

async function openDeviceDetailsModal(deviceId) {
  const modal = document.getElementById('modal-device-details');
  modal.classList.remove('hidden');
  document.getElementById('dev-det-title').innerText = 'Loading device details...';
  document.getElementById('dev-det-meta').innerHTML = '';
  document.getElementById('dev-det-if-body').innerHTML = '<tr><td colspan="6" class="py-4 text-center text-slate-500">Loading interfaces...</td></tr>';

  try {
    const res = await fetch(`/api/v1/devices/${encodeURIComponent(deviceId)}/details`);
    const data = await res.json();
    if (!data.device) {
      document.getElementById('dev-det-title').innerText = 'Device not found';
      return;
    }
    const d = data.device;
    document.getElementById('dev-det-title').innerText = `${d.hostname} (${d.ip})`;
    document.getElementById('dev-det-subtitle').innerText = `${d.vendor} · ${d.model || 'Router'} · ${d.site || 'Default Site'}`;
    document.getElementById('dev-det-meta').innerHTML = `
      <div class="bg-slate-900/80 p-3 rounded-xl border border-slate-800"><div class="text-slate-400">Management IP</div><div class="text-cyan-400 font-mono font-bold mt-0.5">${d.ip}</div></div>
      <div class="bg-slate-900/80 p-3 rounded-xl border border-slate-800"><div class="text-slate-400">Flow Protocol / Sampling</div><div class="text-slate-200 font-bold mt-0.5">${d.flow_protocol || 'NetFlow'} (1:${d.sampling_rate || 1})</div></div>
      <div class="bg-slate-900/80 p-3 rounded-xl border border-slate-800"><div class="text-slate-400">SNMP Community</div><div class="text-emerald-400 font-mono font-bold mt-0.5">${d.snmp_configured ? d.snmp_community_masked : 'Not Configured'}</div></div>
      <div class="bg-slate-900/80 p-3 rounded-xl border border-slate-800"><div class="text-slate-400">SNMP Status</div><div class="text-amber-400 font-bold mt-0.5">${d.snmp_status || 'NOT_CONFIGURED'}</div></div>
    `;

    const ifaces = data.interfaces || [];
    document.getElementById('dev-det-if-count').innerText = `${ifaces.length} interfaces`;
    document.getElementById('dev-det-if-body').innerHTML = ifaces.map(i => {
      const safeIf = (i.if_name || '').replace(/'/g, "\\'");
      const safeAlias = (i.if_alias || '').replace(/'/g, "\\'");
      const safeHost = (d.hostname || '').replace(/'/g, "\\'");
      return `
        <tr class="hover:bg-slate-800/40">
          <td class="py-2 pr-2"><button onclick="closeDeviceDetailsModal(); openInterfaceHistoryModal('${d.device_id}', ${i.if_index}, '${safeIf}', '${safeAlias}', '${safeHost}', '${i.speed_readable}')" class="text-cyan-400 hover:text-cyan-300 underline font-semibold">${i.if_name}</button></td>
          <td class="py-2 pr-2 text-slate-300 truncate max-w-xs">${i.if_alias || '-'}</td>
          <td class="py-2 pr-2 text-slate-400">${i.speed_readable}</td>
          <td class="py-2 pr-2 text-right text-cyan-300 font-semibold">${Number(i.in_mbps || 0).toLocaleString()} Mbps</td>
          <td class="py-2 pr-2 text-right text-emerald-300 font-semibold">${Number(i.out_mbps || 0).toLocaleString()} Mbps</td>
          <td class="py-2 text-right font-bold text-amber-400">${i.utilization_pct}%</td>
        </tr>
      `;
    }).join('') || '<tr><td colspan="6" class="py-4 text-center text-slate-500">No interfaces polled or observed yet.</td></tr>';
  } catch (e) {
    console.error('Device details error:', e);
    showToast('Failed to load device details', 'error');
  }
}

function closeDeviceDetailsModal() {
  document.getElementById('modal-device-details').classList.add('hidden');
}

// ================= COMBINED (< 100 Mbps) PREFIXES / SOURCES MODAL =================

let currentCombinedModalMode = 'prefixes';
let activeCombinedModalItems = [];

function openCombinedEntitiesModal(mode = 'prefixes') {
  currentCombinedModalMode = mode === 'sources' ? 'sources' : 'prefixes';
  if (!activePatternMultiviewData) {
    showToast('Run a Pattern query first', 'warning');
    return;
  }
  const modal = document.getElementById('modal-combined-entities');
  if (!modal) return;
  modal.classList.remove('hidden');

  const searchEl = document.getElementById('comb-modal-search');
  if (searchEl) searchEl.value = '';

  const isSrc = currentCombinedModalMode === 'sources';
  const payload = isSrc ? (activePatternMultiviewData.combined_sources || {}) : (activePatternMultiviewData.combined_prefixes || {});
  const items = isSrc ? (payload.sources || []) : (payload.prefixes || []);
  activeCombinedModalItems = items;

  const thresh = Number(payload.threshold_mbps ?? 100);
  const threshLbl = thresh > 0 ? `< ${thresh} Mbps` : 'Long-Tail';
  const titleEl = document.getElementById('comb-modal-title');
  const subEl = document.getElementById('comb-modal-subtitle');
  const thEl = document.getElementById('comb-th-entity');

  if (titleEl) {
    titleEl.innerHTML = `<i class="fa-solid fa-layer-group text-amber-400"></i><span>${isSrc ? `Combined ${threshLbl} Source ASNs` : `Combined ${threshLbl} Destination Prefixes`}</span>`;
  }
  if (subEl) {
    subEl.innerText = isSrc
      ? `All Source ASNs combined below ${threshLbl} — click any row to filter Sankey`
      : `All Destination Prefixes combined below ${threshLbl} — inspect BW history or filter Sankey`;
  }
  if (thEl) thEl.innerText = isSrc ? 'Source ASN / Entity' : 'Destination Prefix';

  const totalMatched = Number(activePatternMultiviewData.summary?.total_mbps || 0);
  const combMbps = Number(payload.total_mbps || 0);
  const sharePct = totalMatched > 0 ? ((combMbps / totalMatched) * 100).toFixed(2) : '0.00';

  document.getElementById('comb-kpi-count').innerText = Number(payload.count || items.length).toLocaleString();
  document.getElementById('comb-kpi-mbps').innerText = `${combMbps.toLocaleString()} Mbps`;
  document.getElementById('comb-kpi-share').innerText = `${sharePct}%`;

  renderCombinedEntitiesTable(items);
}

function closeCombinedEntitiesModal() {
  const modal = document.getElementById('modal-combined-entities');
  if (modal) modal.classList.add('hidden');
}

function renderCombinedEntitiesTable(items) {
  const tbody = document.getElementById('comb-modal-body');
  if (!tbody) return;
  if (!items || !items.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="py-6 text-center text-slate-500">No combined entries matching filter.</td></tr>';
    return;
  }

  const isSrc = currentCombinedModalMode === 'sources';
  tbody.innerHTML = items.map(item => {
    const val = isSrc ? (item.src_entity || '') : (item.dst_prefix || '');
    const safeVal = String(val).replace(/'/g, "\\'");
    const v6Badge = (!isSrc && String(val).includes(':')) ? ' <span class="px-1 rounded bg-purple-600/30 text-purple-200 text-[9px] font-bold">v6</span>' : '';
    const actionBtns = isSrc
      ? `<button onclick="drilldownFromCombinedModal('pat-src-as', '${safeVal}')" class="px-2 py-0.5 rounded bg-cyan-600/20 hover:bg-cyan-600/40 text-cyan-300 border border-cyan-500/40 text-[10px] font-sans font-semibold">Filter Sankey</button>`
      : `<div class="inline-flex items-center space-x-1">
           <button onclick="openSubnetHistoryModal('${safeVal}')" class="px-2 py-0.5 rounded bg-purple-600/20 hover:bg-purple-600/40 text-purple-300 border border-purple-500/40 text-[10px] font-sans font-semibold">BW History</button>
           <button onclick="drilldownFromCombinedModal('pat-dst-prefix', '${safeVal}')" class="px-2 py-0.5 rounded bg-cyan-600/20 hover:bg-cyan-600/40 text-cyan-300 border border-cyan-500/40 text-[10px] font-sans font-semibold">Filter</button>
         </div>`;
    return `
      <tr class="hover:bg-slate-800/50 transition">
        <td class="py-2 px-3 text-slate-500">${item.rank}</td>
        <td class="py-2 px-3 ${isSrc ? 'text-cyan-400' : 'text-purple-400'} font-bold">${val}${v6Badge}</td>
        <td class="py-2 px-3 text-slate-200">${item.device_name || '-'}</td>
        <td class="py-2 px-3 text-slate-300 truncate max-w-xs">${item.if_label || '-'}</td>
        <td class="py-2 px-3 text-right text-cyan-400 font-bold">${Number(item.mbps || 0).toLocaleString()} Mbps</td>
        <td class="py-2 px-3 text-right text-emerald-400">${Number(item.total_gb || 0).toLocaleString()} GB</td>
        <td class="py-2 px-3 text-right text-slate-400">${item.share_pct}%</td>
        <td class="py-2 px-3 text-right">${actionBtns}</td>
      </tr>
    `;
  }).join('');
}

function filterCombinedEntitiesTable(term) {
  const q = String(term || '').toLowerCase().trim();
  if (!q) {
    renderCombinedEntitiesTable(activeCombinedModalItems);
    return;
  }
  const filtered = activeCombinedModalItems.filter(item =>
    String(item.dst_prefix || item.src_entity || '').toLowerCase().includes(q) ||
    String(item.device_name || '').toLowerCase().includes(q) ||
    String(item.if_label || '').toLowerCase().includes(q)
  );
  renderCombinedEntitiesTable(filtered);
}

function drilldownFromCombinedModal(inputId, val) {
  closeCombinedEntitiesModal();
  const el = document.getElementById(inputId);
  if (el) el.value = val;
  updateDrilldownBanner();
  executePatternQuery();
}

function exportCombinedEntitiesCSV() {
  if (!activeCombinedModalItems || !activeCombinedModalItems.length) {
    showToast('No combined entries to export', 'error');
    return;
  }
  const isSrc = currentCombinedModalMode === 'sources';
  const headers = ['Rank', isSrc ? 'Source ASN' : 'Destination Prefix', 'Router / Device', 'Top Interface', 'Throughput (Mbps)', 'Volume (GB)', 'Share (%)'];
  const csv = [
    headers.join(','),
    ...activeCombinedModalItems.map(r =>
      `${r.rank},"${isSrc ? r.src_entity : r.dst_prefix}","${r.device_name || ''}","${r.if_label || ''}",${r.mbps},${r.total_gb},${r.share_pct}`
    )
  ].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `aegisflow_combined_${currentCombinedModalMode}_${Date.now()}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  showToast('Exported combined list CSV successfully', 'success');
}

// ================= PASSWORD CHANGE & ADMIN RBAC CONSOLE =================

function openChangePasswordModal() {
  document.getElementById('cp-current').value = '';
  document.getElementById('cp-new').value = '';
  document.getElementById('cp-confirm').value = '';
  document.getElementById('modal-change-password')?.classList.remove('hidden');
}

function closeChangePasswordModal() {
  document.getElementById('modal-change-password')?.classList.add('hidden');
}

async function submitChangePassword() {
  const cur = document.getElementById('cp-current')?.value || '';
  const nw = document.getElementById('cp-new')?.value || '';
  const cfm = document.getElementById('cp-confirm')?.value || '';
  if (nw.length < 6) {
    showToast('New password must be at least 6 characters', 'error');
    return;
  }
  if (nw !== cfm) {
    showToast('New passwords do not match', 'error');
    return;
  }
  try {
    const res = await fetch('/api/v1/auth/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_password: cur, new_password: nw })
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Failed to update password', 'error');
      return;
    }
    currentUser = data.user;
    closeChangePasswordModal();
    showToast('Password updated successfully', 'success');
  } catch (e) {
    showToast('Failed to update password', 'error');
  }
}

function switchAdminSubtab(sub) {
  const pUsers = document.getElementById('admin-panel-users');
  const pCfg = document.getElementById('admin-panel-config');
  const bUsers = document.getElementById('btn-admin-sub-users');
  const bCfg = document.getElementById('btn-admin-sub-config');
  if (sub === 'config') {
    pUsers?.classList.add('hidden');
    pCfg?.classList.remove('hidden');
    if (bCfg) bCfg.className = 'px-3.5 py-1.5 rounded-lg bg-amber-500/20 text-amber-300 border border-amber-500/40 font-bold transition';
    if (bUsers) bUsers.className = 'px-3.5 py-1.5 rounded-lg text-slate-400 hover:text-white font-medium transition';
    loadAdminConfig();
  } else {
    pCfg?.classList.add('hidden');
    pUsers?.classList.remove('hidden');
    if (bUsers) bUsers.className = 'px-3.5 py-1.5 rounded-lg bg-amber-500/20 text-amber-300 border border-amber-500/40 font-bold transition';
    if (bCfg) bCfg.className = 'px-3.5 py-1.5 rounded-lg text-slate-400 hover:text-white font-medium transition';
    loadAdminUsers();
  }
}

async function loadAdminUsers() {
  const tbody = document.getElementById('admin-users-tbody');
  if (!tbody) return;
  try {
    const res = await fetch('/api/v1/admin/users');
    if (!res.ok) return;
    const data = await res.json();
    adminUsersCache = data.users || [];
    adminOptionsCache = data.options || adminOptionsCache;

    tbody.innerHTML = adminUsersCache.map(u => {
      const isAdm = u.role === 'admin';
      const sc = u.scope || {};
      const badges = [];
      if (isAdm) {
        badges.push('<span class="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[10px]">Unrestricted Full Access</span>');
      } else {
        if ((sc.allowed_devices || []).length) badges.push(`<span class="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 text-[10px]">Devices: ${sc.allowed_devices.length}</span>`);
        if ((sc.allowed_interfaces || []).length) badges.push(`<span class="px-1.5 py-0.5 rounded bg-slate-800 text-emerald-300 text-[10px]">Ifaces: ${sc.allowed_interfaces.length}</span>`);
        if ((sc.allowed_asns || []).length) badges.push(`<span class="px-1.5 py-0.5 rounded bg-slate-800 text-purple-300 text-[10px]">ASNs: ${sc.allowed_asns.join(', ')}</span>`);
        if ((sc.allowed_prefixes || []).length) badges.push(`<span class="px-1.5 py-0.5 rounded bg-slate-800 text-amber-300 text-[10px]">Prefixes: ${sc.allowed_prefixes.length}</span>`);
        if ((sc.allowed_sites || []).length) badges.push(`<span class="px-1.5 py-0.5 rounded bg-slate-800 text-blue-300 text-[10px]">Sites: ${sc.allowed_sites.join(', ')}</span>`);
        if ((sc.allowed_upstreams || []).length) badges.push(`<span class="px-1.5 py-0.5 rounded bg-slate-800 text-pink-300 text-[10px]">Upstreams: ${sc.allowed_upstreams.length}</span>`);
        if (sc.allowed_ip_versions) badges.push(`<span class="px-1.5 py-0.5 rounded bg-purple-600/20 text-purple-200 text-[10px]">IPv${sc.allowed_ip_versions}</span>`);
        if ((sc.allowed_tabs || []).length) badges.push(`<span class="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">Tabs: ${sc.allowed_tabs.length}</span>`);
        if (sc.max_time_window_minutes > 0) badges.push(`<span class="px-1.5 py-0.5 rounded bg-slate-800 text-amber-200 text-[10px]">Max ${sc.max_time_window_minutes}m</span>`);
        if (!sc.can_export_csv) badges.push('<span class="px-1.5 py-0.5 rounded bg-rose-950 text-rose-300 text-[10px]">No CSV</span>');
        if (!badges.length) badges.push('<span class="text-slate-400 text-[10px]">Read-Only (All Telemetry)</span>');
      }
      const lastLogin = u.last_login ? new Date(u.last_login * 1000).toLocaleString() : 'Never';
      const safeU = String(u.username).replace(/'/g, "\\'");
      const canDel = currentUser && currentUser.username !== u.username;
      return `
        <tr class="hover:bg-slate-800/40 transition">
          <td class="py-2.5 px-3 font-bold text-white">${u.username}</td>
          <td class="py-2.5 px-3 text-slate-300 font-sans">${u.full_name || '-'}</td>
          <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase ${isAdm ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30' : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'}">${u.role}</span></td>
          <td class="py-2.5 px-3"><div class="flex flex-wrap gap-1">${badges.join('')}</div></td>
          <td class="py-2.5 px-3">${u.active ? '<span class="text-emerald-400 font-semibold">ACTIVE</span>' : '<span class="text-rose-400 font-semibold">DISABLED</span>'}</td>
          <td class="py-2.5 px-3 text-slate-400 text-[11px]">${lastLogin}</td>
          <td class="py-2.5 px-3 text-right space-x-1">
            <button onclick="openUserEditorModal('${safeU}')" class="px-2.5 py-1 rounded bg-cyan-600/20 hover:bg-cyan-600/40 text-cyan-300 border border-cyan-500/30 text-[10px] font-sans font-semibold">Edit / Scope</button>
            ${canDel ? `<button onclick="deleteUserAccount('${safeU}')" class="px-2 py-1 rounded bg-rose-950/60 hover:bg-rose-900 text-rose-300 border border-rose-700/40 text-[10px] font-sans font-semibold">Delete</button>` : ''}
          </td>
        </tr>
      `;
    }).join('') || '<tr><td colspan="7" class="py-6 text-center text-slate-500">No users configured.</td></tr>';
  } catch (e) {
    console.error('Failed to load admin users:', e);
  }
}

function toggleUserScopeSection() {
  const role = document.getElementById('ue-role')?.value || 'user';
  const panel = document.getElementById('ue-scope-panel');
  if (panel) {
    if (role === 'admin') panel.classList.add('hidden');
    else panel.classList.remove('hidden');
  }
}

function openUserEditorModal(username = null) {
  editingUsername = username;
  const existing = username ? adminUsersCache.find(u => u.username === username) : null;
  const sc = (existing && existing.scope) ? existing.scope : {};

  document.getElementById('user-editor-title').innerHTML = `<i class="fa-solid fa-user-gear text-amber-400"></i><span>${existing ? `Edit User: ${existing.username}` : 'Create New User'}</span>`;
  const uInput = document.getElementById('ue-username');
  uInput.value = existing ? existing.username : '';
  uInput.disabled = !!existing;
  document.getElementById('ue-fullname').value = existing ? (existing.full_name || '') : '';
  document.getElementById('ue-role').value = existing ? existing.role : 'user';
  document.getElementById('ue-password').value = '';
  document.getElementById('ue-pw-hint').innerText = existing ? '(leave blank to keep current)' : '(min 6 chars, required)';
  document.getElementById('ue-active').checked = existing ? !!existing.active : true;

  // Populate device checkboxes + custom leftovers
  const knownDevs = adminOptionsCache.devices || [];
  const allowedDevsSet = new Set((sc.allowed_devices || []).map(x => String(x).toLowerCase()));
  const matchedDevKeys = new Set();
  document.getElementById('ue-devices-checks').innerHTML = knownDevs.map(d => {
    const val = d.hostname || d.device_id;
    const isChk = allowedDevsSet.has(String(d.device_id).toLowerCase()) || allowedDevsSet.has(String(d.hostname).toLowerCase());
    if (isChk) { matchedDevKeys.add(String(d.device_id).toLowerCase()); matchedDevKeys.add(String(d.hostname).toLowerCase()); }
    return `<label class="flex items-center space-x-2 text-slate-300 cursor-pointer"><input type="checkbox" class="ue-dev-chk rounded bg-slate-800 border-slate-600" value="${val}" ${isChk ? 'checked' : ''}><span class="truncate font-mono text-[11px]">${d.hostname} <span class="text-slate-500">(${d.site})</span></span></label>`;
  }).join('') || '<div class="text-slate-500 text-[11px]">No devices loaded yet</div>';
  const extraDevs = (sc.allowed_devices || []).filter(x => !matchedDevKeys.has(String(x).toLowerCase()));
  document.getElementById('ue-devices-text').value = extraDevs.join(', ');

  // Populate interface checkboxes + custom leftovers
  const knownIfs = adminOptionsCache.interfaces || [];
  const allowedIfsSet = new Set((sc.allowed_interfaces || []).map(x => String(x).toLowerCase()));
  const matchedIfKeys = new Set();
  document.getElementById('ue-ifaces-checks').innerHTML = knownIfs.map(name => {
    const isChk = allowedIfsSet.has(String(name).toLowerCase());
    if (isChk) matchedIfKeys.add(String(name).toLowerCase());
    return `<label class="flex items-center space-x-2 text-slate-300 cursor-pointer"><input type="checkbox" class="ue-if-chk rounded bg-slate-800 border-slate-600" value="${name}" ${isChk ? 'checked' : ''}><span class="truncate font-mono text-[11px]">${name}</span></label>`;
  }).join('') || '<div class="text-slate-500 text-[11px]">No interfaces cached yet</div>';
  const extraIfs = (sc.allowed_interfaces || []).filter(x => !matchedIfKeys.has(String(x).toLowerCase()));
  document.getElementById('ue-ifaces-text').value = extraIfs.join(', ');

  document.getElementById('ue-asns').value = (sc.allowed_asns || []).join(', ');
  document.getElementById('ue-prefixes').value = (sc.allowed_prefixes || []).join(', ');
  document.getElementById('ue-sites').value = (sc.allowed_sites || []).join(', ');
  document.getElementById('ue-upstreams').value = (sc.allowed_upstreams || []).join(', ');
  document.getElementById('ue-ip-version').value = sc.allowed_ip_versions || '';
  document.getElementById('ue-max-window').value = String(sc.max_time_window_minutes || 0);
  document.getElementById('ue-can-export').checked = sc.can_export_csv !== false;

  const tabs = adminOptionsCache.tabs || ['overview', 'upstreams', 'pattern', 'top-talkers', 'peering', 'interfaces', 'geomap', 'security', 'flowspec', 'qos', 'reports', 'capacity', 'billing', 'devices', 'explorer'];
  const allowedTabs = new Set(sc.allowed_tabs || []);
  document.getElementById('ue-tabs-checks').innerHTML = tabs.map(t => `
    <label class="flex items-center space-x-1.5 text-slate-300 cursor-pointer text-[11px] font-mono">
      <input type="checkbox" class="ue-tab-chk rounded bg-slate-800 border-slate-600" value="${t}" ${allowedTabs.has(t) ? 'checked' : ''}>
      <span>${t}</span>
    </label>
  `).join('');

  toggleUserScopeSection();
  document.getElementById('modal-user-editor')?.classList.remove('hidden');
}

function closeUserEditorModal() {
  document.getElementById('modal-user-editor')?.classList.add('hidden');
  editingUsername = null;
}

function _splitCsv(val) {
  return String(val || '').split(/[,;\n]+/).map(x => x.trim()).filter(Boolean);
}

async function saveUserAccount() {
  const uname = (document.getElementById('ue-username')?.value || '').trim().toLowerCase();
  const role = document.getElementById('ue-role')?.value || 'user';
  const pw = document.getElementById('ue-password')?.value || '';
  const fullName = document.getElementById('ue-fullname')?.value || '';
  const active = !!document.getElementById('ue-active')?.checked;

  const devChecks = Array.from(document.querySelectorAll('.ue-dev-chk:checked')).map(el => el.value);
  const ifChecks = Array.from(document.querySelectorAll('.ue-if-chk:checked')).map(el => el.value);
  const tabChecks = Array.from(document.querySelectorAll('.ue-tab-chk:checked')).map(el => el.value);

  const scope = role === 'admin' ? {} : {
    allowed_devices: [...new Set([...devChecks, ..._splitCsv(document.getElementById('ue-devices-text')?.value)])],
    allowed_interfaces: [...new Set([...ifChecks, ..._splitCsv(document.getElementById('ue-ifaces-text')?.value)])],
    allowed_asns: _splitCsv(document.getElementById('ue-asns')?.value),
    allowed_prefixes: _splitCsv(document.getElementById('ue-prefixes')?.value),
    allowed_sites: _splitCsv(document.getElementById('ue-sites')?.value),
    allowed_upstreams: _splitCsv(document.getElementById('ue-upstreams')?.value),
    allowed_ip_versions: document.getElementById('ue-ip-version')?.value || '',
    max_time_window_minutes: parseInt(document.getElementById('ue-max-window')?.value || '0', 10),
    can_export_csv: !!document.getElementById('ue-can-export')?.checked,
    allowed_tabs: tabChecks
  };

  try {
    const isEdit = !!editingUsername;
    const url = isEdit ? `/api/v1/admin/users/${encodeURIComponent(editingUsername)}` : '/api/v1/admin/users';
    const body = isEdit
      ? { role, full_name: fullName, active, scope, ...(pw ? { password: pw } : {}) }
      : { username: uname, password: pw, role, full_name: fullName, active, scope };
    const res = await fetch(url, {
      method: isEdit ? 'PUT' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Failed to save user', 'error');
      return;
    }
    closeUserEditorModal();
    showToast(`User '${data.user.username}' saved`, 'success');
    loadAdminUsers();
  } catch (e) {
    showToast('Failed to save user account', 'error');
  }
}

async function deleteUserAccount(username) {
  if (!confirm(`Delete user '${username}' permanently?`)) return;
  try {
    const res = await fetch(`/api/v1/admin/users/${encodeURIComponent(username)}`, { method: 'DELETE' });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Failed to delete user', 'error');
      return;
    }
    showToast(`Deleted user '${username}'`, 'success');
    loadAdminUsers();
  } catch (e) {
    showToast('Failed to delete user', 'error');
  }
}

async function loadAdminConfig() {
  try {
    const res = await fetch('/api/v1/admin/config');
    if (!res.ok) return;
    const data = await res.json();
    const cfg = data.config || {};
    document.getElementById('cfg-server-host').value = cfg.server?.host ?? '0.0.0.0';
    document.getElementById('cfg-server-port').value = cfg.server?.api_port ?? 8080;
    document.getElementById('cfg-port-nf5').value = cfg.listeners?.netflow_v5?.port ?? 2055;
    document.getElementById('cfg-port-nf9').value = cfg.listeners?.netflow_v9?.port ?? 2056;
    document.getElementById('cfg-port-ipfix').value = cfg.listeners?.ipfix?.port ?? 4739;
    document.getElementById('cfg-port-sflow').value = cfg.listeners?.sflow?.port ?? 6343;
    document.getElementById('cfg-db-threads').value = cfg.storage?.duckdb?.threads ?? 4;
    document.getElementById('cfg-batch-size').value = cfg.storage?.batch_size ?? 5000;
    document.getElementById('cfg-raw-hours').value = cfg.storage?.raw_retention_hours ?? 2;
    const agg1mEl = document.getElementById('cfg-agg-1m-days');
    if (agg1mEl) agg1mEl.value = cfg.storage?.agg_1m_retention_days ?? 7;
    document.getElementById('cfg-agg-days').value = cfg.storage?.retention_days ?? 90;
    loadRetentionStatus();
    document.getElementById('cfg-snmp-comm').value = cfg.enrichment?.default_snmp_community ?? '';
    document.getElementById('cfg-ddos-mbps').value = cfg.security?.ddos?.volumetric_threshold_mbps ?? 500;
    document.getElementById('cfg-ddos-syn').value = cfg.security?.ddos?.syn_flood_ratio_threshold ?? 0.85;
    document.getElementById('cfg-ddos-udp').value = cfg.security?.ddos?.udp_flood_pps_threshold ?? 50000;
    document.getElementById('cfg-ddos-dns').value = cfg.security?.ddos?.dns_amplification_threshold_pps ?? 20000;
    document.getElementById('cfg-ddos-icmp').value = cfg.security?.ddos?.icmp_flood_pps_threshold ?? 15000;
    document.getElementById('cfg-anom-z').value = cfg.security?.anomaly?.z_score_threshold ?? 3.0;
    document.getElementById('cfg-webhook-url').value = cfg.alerting?.dispatch_webhook ?? '';
    document.getElementById('cfg-email-notif').checked = !!cfg.alerting?.email_notifications;
    document.getElementById('cfg-slack-notif').checked = !!cfg.alerting?.slack_notifications;
    document.getElementById('cfg-sim-seed').checked = !!cfg.simulation?.seed_on_empty_db;
    document.getElementById('cfg-sim-ticker').checked = !!cfg.simulation?.live_ticker_enabled;
  } catch (e) {
    console.error('Failed to load admin config:', e);
  }
}

async function saveAdminConfig() {
  const notice = document.getElementById('admin-config-notice');
  if (notice) notice.classList.add('hidden');
  const payload = {
    server: {
      host: document.getElementById('cfg-server-host').value.trim(),
      api_port: parseInt(document.getElementById('cfg-server-port').value, 10)
    },
    listeners: {
      netflow_v5: { enabled: true, port: parseInt(document.getElementById('cfg-port-nf5').value, 10), buffer_size: 65535 },
      netflow_v9: { enabled: true, port: parseInt(document.getElementById('cfg-port-nf9').value, 10), buffer_size: 65535 },
      ipfix: { enabled: true, port: parseInt(document.getElementById('cfg-port-ipfix').value, 10), buffer_size: 65535 },
      sflow: { enabled: true, port: parseInt(document.getElementById('cfg-port-sflow').value, 10), buffer_size: 65535 }
    },
    storage: {
      duckdb: { path: 'data/aegisflow.duckdb', threads: parseInt(document.getElementById('cfg-db-threads').value, 10) },
      batch_size: parseInt(document.getElementById('cfg-batch-size').value, 10),
      raw_retention_hours: parseInt(document.getElementById('cfg-raw-hours').value, 10),
      agg_1m_retention_days: parseInt(document.getElementById('cfg-agg-1m-days')?.value || '7', 10),
      retention_days: parseInt(document.getElementById('cfg-agg-days').value, 10)
    },
    enrichment: {
      default_snmp_community: document.getElementById('cfg-snmp-comm').value.trim()
    },
    security: {
      ddos: {
        volumetric_threshold_mbps: parseFloat(document.getElementById('cfg-ddos-mbps').value),
        syn_flood_ratio_threshold: parseFloat(document.getElementById('cfg-ddos-syn').value),
        udp_flood_pps_threshold: parseInt(document.getElementById('cfg-ddos-udp').value, 10),
        dns_amplification_threshold_pps: parseInt(document.getElementById('cfg-ddos-dns').value, 10),
        icmp_flood_pps_threshold: parseInt(document.getElementById('cfg-ddos-icmp').value, 10)
      },
      anomaly: {
        z_score_threshold: parseFloat(document.getElementById('cfg-anom-z').value)
      }
    },
    alerting: {
      dispatch_webhook: document.getElementById('cfg-webhook-url').value.trim(),
      email_notifications: !!document.getElementById('cfg-email-notif').checked,
      slack_notifications: !!document.getElementById('cfg-slack-notif').checked
    },
    simulation: {
      seed_on_empty_db: !!document.getElementById('cfg-sim-seed').checked,
      live_ticker_enabled: !!document.getElementById('cfg-sim-ticker').checked
    }
  };
  try {
    const res = await fetch('/api/v1/admin/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ config: payload })
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Failed to save configuration', 'error');
      return;
    }
    showToast('System configuration saved', 'success');
    if (data.restart_required && notice) {
      notice.innerText = 'Saved! Server bind host or UDP collector ports were changed — restart the AegisFlow service for those changes to take effect.';
      notice.classList.remove('hidden');
    }
    loadRetentionStatus();
  } catch (e) {
    showToast('Failed to save configuration', 'error');
  }
}

async function loadRetentionStatus() {
  try {
    const res = await fetch('/api/v1/system/retention-status');
    if (!res.ok) return;
    const data = await res.json();
    const p = data.policy || {};
    const s = data.stats || {};
    const t = s.tables || {};
    const unrolledHours = Number(s.unrolled_hours || 0);
    const unrolled = Number(s.unrolled_days || 0);
    const dbGb = (Number(s.db_size_mb || 0) / 1024).toFixed(2);
    const h1 = t.flows_1h_agg || {};
    const m1 = t.flows_1m_agg || {};
    const hSpan = Number(h1.span_days || 0).toFixed(1);
    const mSpan = Number(m1.span_days || 0).toFixed(1);
    const syncTxt = unrolledHours > 0 ? `<span class="text-amber-300">Rollup syncing: ${unrolledHours}h (${unrolled.toFixed(1)}d) pending</span>` : `<span class="text-emerald-400">1h Rollup synced</span>`;

    const banner = document.getElementById('pat-retention-banner');
    if (banner) {
      banner.classList.remove('hidden');
      banner.innerHTML = `<span><i class="fa-solid fa-database text-cyan-400 mr-1"></i>Retention: Raw <b class="text-slate-200">${p.raw_retention_hours ?? 2}h</b> · 1m <b class="text-slate-200">${p.agg_1m_retention_days ?? 7}d</b> (${mSpan}d stored) · 1h <b class="text-slate-200">${p.retention_days ?? 90}d</b> (${hSpan}d stored)</span><span>${syncTxt}</span>`;
    }

    const summary = document.getElementById('admin-retention-summary');
    if (summary) {
      summary.innerHTML = `
        <div class="flex flex-wrap gap-x-4 gap-y-1">
          <span>DB Size: <b class="text-slate-200">${dbGb} GB</b></span>
          <span>raw_flows: <b class="text-slate-200">${Number((t.raw_flows || {}).rows || 0).toLocaleString()}</b></span>
          <span>1m agg: <b class="text-slate-200">${Number(m1.rows || 0).toLocaleString()}</b> (${mSpan}d)</span>
          <span>1h agg: <b class="text-emerald-300">${Number(h1.rows || 0).toLocaleString()}</b> (${hSpan}d)</span>
          <span>src 1h: <b class="text-cyan-300">${Number((t.src_prefix_1h_agg || {}).rows || 0).toLocaleString()}</b></span>
        </div>
        <div class="mt-1">${syncTxt}${h1.oldest ? ` · Oldest 1h: ${String(h1.oldest).slice(0, 10)}` : ''}</div>`;
    }
  } catch (e) {
    console.debug('Retention status fetch skipped:', e);
  }
}

async function triggerManualHourlyRollup() {
  const btn = document.getElementById('btn-run-hourly-rollup');
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i><span>Rolling up...</span>';
  }
  try {
    const res = await fetch('/api/v1/system/run-rollup', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Hourly rollup failed', 'error');
      return;
    }
    const r = data.rollup || {};
    if (r.status && r.status !== 'OK') {
      showToast(`Hourly rollup error: ${r.error || r.status}`, 'error');
    } else {
      const doneTxt = r.hours_backfilled !== undefined ? `${r.hours_backfilled}h` : `${r.days_backfilled || 0}d`;
      const remTxt = r.remaining_unrolled_hours !== undefined ? `${r.remaining_unrolled_hours}h (${r.remaining_unrolled_days || 0}d)` : `${r.remaining_unrolled_days || 0}d`;
      showToast(`Hourly rollup finished: ${doneTxt} backfilled, ${remTxt} remaining (${r.elapsed_sec || 0}s)`, 'success');
    }
    loadRetentionStatus();
  } catch (e) {
    showToast('Hourly rollup request failed', 'error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = '<i class="fa-solid fa-layer-group"></i><span>Run Hourly Rollup Now</span>';
    }
  }
}

// ================= CARRIER-GRADE BGP FLOWSPEC & RTBH CONSOLE =================

let fsRulesCache = [];
let fsPeersCache = [];
let fsPoliciesCache = [];
let fsCurrentRuleFilter = 'ALL';
let fsEditingPeerId = null;
let fsEditingPolicyId = null;
let fsPreviewTimer = null;
let fsLastPreviewData = null;
let fsConfigModalData = {};
let fsConfigModalVendor = 'huawei_vrp';

function _fsEsc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function _fsFormatTtl(expiresAt, status) {
  if (['WITHDRAWN', 'EXPIRED'].includes(status)) return status;
  const rem = Math.max(0, Math.floor((Number(expiresAt || 0) - Date.now() / 1000)));
  if (rem <= 0) return 'expiring';
  const m = Math.floor(rem / 60);
  const s = rem % 60;
  if (m >= 60) return `${Math.floor(m / 60)}h ${m % 60}m`;
  return `${m}m ${String(s).padStart(2, '0')}s`;
}

function _fsMatchSummary(m) {
  if (!m) return '--';
  const parts = [];
  if (m.source_prefix) parts.push(`src:${m.source_prefix}`);
  if (m.protocols && m.protocols.length) parts.push(`proto:${m.protocols.join(',')}`);
  if (m.destination_ports) parts.push(`dport:${m.destination_ports}`);
  if (m.source_ports) parts.push(`sport:${m.source_ports}`);
  if (m.tcp_flags) parts.push(`flags:${m.tcp_flags}`);
  if (m.packet_lengths) parts.push(`len:${m.packet_lengths}`);
  if (m.dscp) parts.push(`dscp:${m.dscp}`);
  if (m.fragment && m.fragment.length) parts.push(`frag:${m.fragment.join(',')}`);
  return parts.join(' · ') || 'Any L3/L4';
}

function _fsActionLabel(a) {
  if (!a) return '--';
  if (a.type === 'rate-limit') return `rate-limit ${a.rate_limit_mbps} Mbps`;
  if (a.type === 'redirect-vrf') return `redirect RT ${a.redirect_rt}`;
  if (a.type === 'redirect-ip') return `redirect ${a.redirect_next_hop}`;
  if (a.type === 'mark-dscp') return `mark dscp ${a.dscp}`;
  if (a.type === 'rtbh') return `RTBH (${(a.rtbh_communities || []).join(',')})`;
  return a.type;
}

async function refreshFlowSpecBadge() {
  try {
    const res = await fetch('/api/v1/flowspec/status');
    if (!res.ok) return;
    const st = await res.json();
    const b = document.getElementById('badge-active-mitigations');
    const count = (st.active_rules || 0) + (st.pending_approvals || 0);
    if (b) {
      b.innerText = String(count);
      b.classList.toggle('hidden', count === 0);
    }
  } catch (e) { }
}

async function loadFlowSpec() {
  try {
    const [stRes, cfgRes] = await Promise.all([
      fetch('/api/v1/flowspec/status'),
      fetch('/api/v1/flowspec/config')
    ]);
    if (!stRes.ok || !cfgRes.ok) return;
    const st = await stRes.json();
    const cfg = await cfgRes.json();

    window.fsEngineEnabled = !!st.enabled;
    window.fsAutoDryRun = !!st.auto_dry_run;
    const statePill = document.getElementById('fs-engine-state-pill');
    if (statePill) {
      if (st.enabled) {
        statePill.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-mono';
        statePill.innerText = st.detection_active ? '● RUNNING' : '● STANDBY';
      } else {
        statePill.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-300 border border-rose-500/40 font-mono';
        statePill.innerText = '● STOPPED';
      }
    }
    const engBtn = document.getElementById('btn-fs-toggle-engine');
    if (engBtn) {
      if (st.enabled) {
        engBtn.className = 'px-3 py-2 rounded-lg bg-rose-600/80 hover:bg-rose-600 text-white text-xs font-bold flex items-center space-x-1.5 border border-rose-500/40 transition';
        engBtn.innerHTML = '<i class="fa-solid fa-stop"></i><span>Stop FlowSpec</span>';
      } else {
        engBtn.className = 'px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center space-x-1.5 transition shadow-lg shadow-emerald-600/20';
        engBtn.innerHTML = '<i class="fa-solid fa-play"></i><span>Start FlowSpec</span>';
      }
    }
    const dryBtn = document.getElementById('btn-fs-toggle-autodry');
    if (dryBtn) {
      if (st.auto_dry_run && st.enabled) {
        dryBtn.className = 'px-3 py-2 rounded-lg bg-cyan-600/30 hover:bg-cyan-600/40 text-cyan-200 text-xs font-bold flex items-center space-x-1.5 border border-cyan-500/50 transition';
        dryBtn.innerHTML = '<i class="fa-solid fa-flask"></i><span>Auto DRY-RUN: ON</span>';
      } else {
        dryBtn.className = 'px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold flex items-center space-x-1.5 border border-slate-700 transition';
        dryBtn.innerHTML = '<i class="fa-solid fa-flask"></i><span>Auto DRY-RUN: OFF</span>';
      }
    }

    const modeEl = document.getElementById('fs-global-mode');
    if (modeEl) modeEl.value = st.mode || 'DRY_RUN';
    document.getElementById('fs-kpi-mode').innerText = st.enabled ? (st.mode || 'DRY_RUN') : 'STOPPED';
    document.getElementById('fs-kpi-speaker').innerText = `AS${st.local_asn} · RID ${st.router_id} (${st.speaker_running ? 'UP' : 'DOWN'})`;
    document.getElementById('fs-kpi-active').innerText = `${st.active_rules} / ${st.max_active_rules}`;
    document.getElementById('fs-kpi-dryrun').innerText = `${st.dry_run_rules} dry-run · ${st.failed_rules} failed`;
    document.getElementById('fs-kpi-pending').innerText = String(st.pending_approvals || 0);
    document.getElementById('fs-kpi-peers').innerText = `${st.established_peers || 0} / ${st.total_peers || 0}`;
    document.getElementById('fs-kpi-whitelist').innerText = `${st.whitelist_count || 0} whitelisted prefixes`;

    const badge = document.getElementById('badge-active-mitigations');
    const total = (st.active_rules || 0) + (st.pending_approvals || 0);
    if (badge) {
      badge.innerText = String(total);
      badge.classList.toggle('hidden', total === 0);
    }

    // Populate global guardrails form
    const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v ?? ''; };
    const setChk = (id, v) => { const el = document.getElementById(id); if (el) el.checked = !!v; };
    setVal('fs-cfg-asn', cfg.local_asn);
    setVal('fs-cfg-rid', cfg.router_id);
    setVal('fs-cfg-scan', cfg.scan_interval_seconds);
    setVal('fs-cfg-listen-port', cfg.listen_port);
    setChk('fs-cfg-listen-en', cfg.listen_enabled);
    setVal('fs-cfg-rtbh-v4', cfg.rtbh_next_hop_v4);
    setVal('fs-cfg-rtbh-v6', cfg.rtbh_next_hop_v6);
    setVal('fs-cfg-rate', cfg.default_rate_limit_mbps);
    setVal('fs-cfg-ttl', cfg.default_ttl_minutes);
    setVal('fs-cfg-rtbh-comms', (cfg.rtbh_communities || []).join(', '));
    setVal('fs-cfg-max-rules', cfg.max_active_rules);
    setVal('fs-cfg-min-v4', cfg.min_ipv4_prefix_len);
    setVal('fs-cfg-min-v6', cfg.min_ipv6_prefix_len);
    setChk('fs-cfg-protect-infra', cfg.auto_protect_infrastructure);
    setChk('fs-cfg-auto-extend', cfg.auto_extend_while_attack_active);
    setVal('fs-cfg-whitelist', (cfg.whitelist_prefixes || []).join(', '));

    await Promise.all([
      loadFlowSpecRules(fsCurrentRuleFilter),
      loadFlowSpecPeers(),
      loadFlowSpecPolicies(),
      loadFlowSpecAudit()
    ]);
  } catch (e) {
    console.error('Failed to load FlowSpec:', e);
  }
}

function switchFlowSpecSubTab(name) {
  ['rules', 'peers', 'policies', 'audit'].forEach(t => {
    document.getElementById(`fs-panel-${t}`)?.classList.toggle('hidden', t !== name);
    const btn = document.getElementById(`fs-subtab-${t}`);
    if (btn) {
      btn.className = t === name
        ? 'px-3 py-1.5 rounded-lg text-xs font-bold bg-cyan-600/20 text-cyan-300 border border-cyan-500/40'
        : 'px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800/70 text-slate-400 border border-slate-700 hover:text-white';
    }
  });
}

async function changeFlowSpecMode(mode) {
  try {
    const res = await fetch('/api/v1/flowspec/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode })
    });
    const data = await res.json();
    if (!res.ok) { showToast(data.error || 'Failed to update mode', 'error'); return; }
    showToast(`FlowSpec mode set to ${mode}`, 'success');
    loadFlowSpec();
  } catch (e) { showToast('Failed to update FlowSpec mode', 'error'); }
}

async function toggleFlowSpecEngine() {
  const isRunning = !!window.fsEngineEnabled;
  if (isRunning && !confirm('Stop the FlowSpec engine and BGP speaker? (Existing active router rules will remain unless withdrawn manually.)')) {
    return;
  }
  const url = isRunning ? '/api/v1/flowspec/stop' : '/api/v1/flowspec/start';
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { showToast(data.error || 'Action failed', 'error'); return; }
    showToast(isRunning ? 'FlowSpec engine stopped' : 'FlowSpec engine started', 'success');
    loadFlowSpec();
  } catch (e) {
    showToast('Failed to toggle FlowSpec engine', 'error');
  }
}

async function toggleFlowSpecAutoDryRun() {
  const nextVal = !(window.fsAutoDryRun && window.fsEngineEnabled);
  try {
    const res = await fetch('/api/v1/flowspec/auto-dry-run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: nextVal })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { showToast(data.error || 'Failed to toggle Auto DRY-RUN', 'error'); return; }
    showToast(nextVal ? 'Auto DRY-RUN started (simulation only, no router push)' : 'Auto DRY-RUN stopped', 'success');
    loadFlowSpec();
  } catch (e) {
    showToast('Failed to toggle Auto DRY-RUN', 'error');
  }
}

async function clearFlowSpecHistory() {
  if (!confirm('Clear all DRY_RUN, EXPIRED, WITHDRAWN, and FAILED FlowSpec rule history? (ACTIVE rules will not be touched.)')) return;
  try {
    const res = await fetch('/api/v1/flowspec/rules/clear-history', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ include_dry_run: true })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { showToast(data.error || 'Failed to clear history', 'error'); return; }
    showToast(`Cleared ${data.removed_count || 0} historical/dry-run rule(s)`, 'success');
    loadFlowSpec();
  } catch (e) {
    showToast('Failed to clear history', 'error');
  }
}

async function saveFlowSpecGlobalConfig() {
  const payload = {
    local_asn: parseInt(document.getElementById('fs-cfg-asn').value, 10),
    router_id: document.getElementById('fs-cfg-rid').value.trim(),
    scan_interval_seconds: parseInt(document.getElementById('fs-cfg-scan').value, 10),
    listen_port: parseInt(document.getElementById('fs-cfg-listen-port').value, 10),
    listen_enabled: !!document.getElementById('fs-cfg-listen-en').checked,
    rtbh_next_hop_v4: document.getElementById('fs-cfg-rtbh-v4').value.trim(),
    rtbh_next_hop_v6: document.getElementById('fs-cfg-rtbh-v6').value.trim(),
    default_rate_limit_mbps: parseFloat(document.getElementById('fs-cfg-rate').value),
    default_ttl_minutes: parseInt(document.getElementById('fs-cfg-ttl').value, 10),
    rtbh_communities: _splitCsv(document.getElementById('fs-cfg-rtbh-comms').value),
    max_active_rules: parseInt(document.getElementById('fs-cfg-max-rules').value, 10),
    min_ipv4_prefix_len: parseInt(document.getElementById('fs-cfg-min-v4').value, 10),
    min_ipv6_prefix_len: parseInt(document.getElementById('fs-cfg-min-v6').value, 10),
    auto_protect_infrastructure: !!document.getElementById('fs-cfg-protect-infra').checked,
    auto_extend_while_attack_active: !!document.getElementById('fs-cfg-auto-extend').checked,
    whitelist_prefixes: _splitCsv(document.getElementById('fs-cfg-whitelist').value)
  };
  try {
    const res = await fetch('/api/v1/flowspec/config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) { showToast(data.error || 'Failed to save guardrails', 'error'); return; }
    showToast('FlowSpec guardrails & BGP settings saved', 'success');
    loadFlowSpec();
  } catch (e) { showToast('Failed to save guardrails', 'error'); }
}

async function loadFlowSpecRules(status = 'ALL') {
  fsCurrentRuleFilter = status;
  document.querySelectorAll('.fs-filter-btn').forEach(b => {
    const active = b.dataset.status === status;
    b.className = active
      ? 'fs-filter-btn px-2.5 py-1 rounded bg-cyan-600/20 text-cyan-300 border border-cyan-500/30 font-semibold'
      : 'fs-filter-btn px-2.5 py-1 rounded bg-slate-800 text-slate-400 border border-slate-700';
  });
  const res = await fetch(`/api/v1/flowspec/rules?status=${encodeURIComponent(status)}`);
  if (!res.ok) return;
  const data = await res.json();
  fsRulesCache = data.rules || [];
  const tbody = document.getElementById('table-fs-rules');
  if (!tbody) return;
  if (fsRulesCache.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="py-5 text-center text-slate-500">No matching FlowSpec / RTBH rules.</td></tr>';
    return;
  }
  const stColor = {
    ACTIVE: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    PENDING_APPROVAL: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    DRY_RUN: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40',
    FAILED: 'bg-red-500/20 text-red-300 border-red-500/40',
    WITHDRAWN: 'bg-slate-800 text-slate-400 border-slate-700',
    EXPIRED: 'bg-slate-800 text-slate-500 border-slate-700'
  };
  const isAdmin = currentUser && currentUser.role === 'admin';
  tbody.innerHTML = fsRulesCache.map(r => {
    const deliv = r.delivery || [];
    const okCount = deliv.filter(d => d.ok).length;
    const delivText = deliv.length ? `${okCount}/${deliv.length} OK` : '--';
    return `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2.5 text-cyan-300">${_fsEsc(r.rule_id)}</td>
        <td class="py-2.5"><span class="px-2 py-0.5 rounded text-[10px] font-bold border ${stColor[r.status] || stColor.WITHDRAWN}">${_fsEsc(r.status)}</span></td>
        <td class="py-2.5 text-white font-semibold">${_fsEsc(r.match?.destination_prefix)}</td>
        <td class="py-2.5 text-slate-300 text-[11px]">${_fsEsc(_fsMatchSummary(r.match))}</td>
        <td class="py-2.5 text-amber-300 text-[11px]">${_fsEsc(_fsActionLabel(r.action))}</td>
        <td class="py-2.5 text-slate-400">${_fsEsc(_fsFormatTtl(r.expires_at, r.status))}</td>
        <td class="py-2.5 ${okCount > 0 ? 'text-emerald-400' : 'text-slate-500'}">${_fsEsc(delivText)}</td>
        <td class="py-2.5 text-right whitespace-nowrap space-x-1">
          <button onclick="viewFlowSpecRuleConfigs('${_fsEsc(r.rule_id)}')" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 text-[10px] border border-slate-700">Config</button>
          ${isAdmin && ['PENDING_APPROVAL', 'DRY_RUN', 'FAILED'].includes(r.status) ? `<button onclick="approveFlowSpecRule('${_fsEsc(r.rule_id)}')" class="px-2 py-1 rounded bg-emerald-600/80 hover:bg-emerald-600 text-white text-[10px] font-bold">Deploy</button>` : ''}
          ${isAdmin && ['ACTIVE', 'DRY_RUN'].includes(r.status) ? `<button onclick="extendFlowSpecRule('${_fsEsc(r.rule_id)}')" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[10px] border border-slate-700">+15m</button>` : ''}
          ${isAdmin && ['ACTIVE', 'PENDING_APPROVAL', 'DRY_RUN'].includes(r.status) ? `<button onclick="withdrawFlowSpecRule('${_fsEsc(r.rule_id)}')" class="px-2 py-1 rounded bg-red-600/80 hover:bg-red-600 text-white text-[10px] font-bold">Withdraw</button>` : ''}
        </td>
      </tr>
    `;
  }).join('');
}

async function approveFlowSpecRule(ruleId) {
  const res = await fetch(`/api/v1/flowspec/rules/${encodeURIComponent(ruleId)}/approve`, { method: 'POST' });
  const data = await res.json();
  if (!res.ok) { showToast(data.error || 'Deploy failed', 'error'); return; }
  showToast(`Rule ${ruleId}: ${data.rule?.status}`, data.rule?.status === 'ACTIVE' ? 'success' : 'error');
  loadFlowSpec();
}

async function extendFlowSpecRule(ruleId) {
  const res = await fetch(`/api/v1/flowspec/rules/${encodeURIComponent(ruleId)}/extend`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ extra_minutes: 15 })
  });
  if (res.ok) { showToast(`Extended ${ruleId} by +15m`, 'success'); loadFlowSpec(); }
}

async function withdrawFlowSpecRule(ruleId) {
  const res = await fetch(`/api/v1/flowspec/rules/${encodeURIComponent(ruleId)}/withdraw`, { method: 'POST' });
  const data = await res.json();
  if (!res.ok) { showToast(data.error || 'Withdraw failed', 'error'); return; }
  showToast(`Rule ${ruleId} withdrawn`, 'success');
  loadFlowSpec();
}

async function emergencyWithdrawAllFlowSpec() {
  if (!confirm('EMERGENCY KILL SWITCH: Withdraw ALL active and pending BGP FlowSpec & RTBH rules from all routers?')) return;
  const res = await fetch('/api/v1/flowspec/withdraw-all', { method: 'POST' });
  const data = await res.json();
  if (!res.ok) { showToast(data.error || 'Failed', 'error'); return; }
  showToast(`Emergency withdraw complete: ${data.withdrawn_count} rule(s) removed.`, 'success');
  loadFlowSpec();
}

function viewFlowSpecRuleConfigs(ruleId) {
  const rule = fsRulesCache.find(r => r.rule_id === ruleId);
  if (!rule) return;
  openFlowSpecConfigModal(`Rule ${ruleId} (${rule.match?.destination_prefix}) — Router Configs`, rule.vendor_configs || {}, 'exabgp');
}

// -------- Peers --------

async function loadFlowSpecPeers() {
  const res = await fetch('/api/v1/flowspec/peers');
  if (!res.ok) return;
  const data = await res.json();
  fsPeersCache = data.peers || [];
  const tbody = document.getElementById('table-fs-peers');
  if (!tbody) return;
  if (fsPeersCache.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="py-5 text-center text-slate-500">No router peers configured yet.</td></tr>';
    return;
  }
  const isAdmin = currentUser && currentUser.role === 'admin';
  tbody.innerHTML = fsPeersCache.map(p => {
    const bs = p.bgp_session || {};
    const stLabel = p.transport === 'native_bgp' ? (bs.state || 'IDLE') : p.transport.toUpperCase();
    const stCls = stLabel === 'ESTABLISHED' ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40' : (stLabel === 'IDLE' ? 'bg-slate-800 text-slate-400 border-slate-700' : 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40');
    const fams = (bs.negotiated_families || []).join(', ') || (p.capabilities?.ipv4_flowspec ? 'v4-FS' : '') + (p.capabilities?.ipv6_flowspec ? ' v6-FS' : '');
    return `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2.5 text-white font-semibold">${_fsEsc(p.name)} ${p.enabled ? '' : '<span class="text-[10px] text-slate-500">(disabled)</span>'}</td>
        <td class="py-2.5 text-cyan-300">${_fsEsc(p.peer_ip)}:${p.peer_port || 179}</td>
        <td class="py-2.5 text-slate-300">AS${p.remote_asn}</td>
        <td class="py-2.5 text-slate-300 text-[11px]">${_fsEsc(p.vendor)} / ${_fsEsc(p.transport)}</td>
        <td class="py-2.5"><span class="px-2 py-0.5 rounded text-[10px] font-bold border ${stCls}">${_fsEsc(stLabel)}</span></td>
        <td class="py-2.5 text-slate-400 text-[11px]">${_fsEsc(fams.trim() || '--')}</td>
        <td class="py-2.5 text-emerald-400">${bs.updates_tx ?? 0}</td>
        <td class="py-2.5 text-right whitespace-nowrap space-x-1">
          <button onclick="showPeerRouterConfig('${_fsEsc(p.peer_id)}')" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 text-[10px] border border-slate-700">Router Config</button>
          ${isAdmin ? `<button onclick="testFlowSpecPeer('${_fsEsc(p.peer_id)}')" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-amber-300 text-[10px] border border-slate-700">Test</button>` : ''}
          ${isAdmin ? `<button onclick="openFlowSpecPeerModal('${_fsEsc(p.peer_id)}')" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[10px] border border-slate-700">Edit</button>` : ''}
          ${isAdmin ? `<button onclick="deleteFlowSpecPeer('${_fsEsc(p.peer_id)}')" class="px-2 py-1 rounded bg-red-600/70 hover:bg-red-600 text-white text-[10px]">Del</button>` : ''}
        </td>
      </tr>
    `;
  }).join('');
}

function onFlowSpecTransportChange() {
  const tr = document.getElementById('fsp-transport').value;
  document.getElementById('fsp-pipe-wrap')?.classList.toggle('hidden', tr !== 'exabgp_pipe');
  document.getElementById('fsp-ssh-wrap')?.classList.toggle('hidden', tr !== 'ssh_cli');
}

function openFlowSpecPeerModal(peerId = null) {
  fsEditingPeerId = peerId;
  const p = peerId ? fsPeersCache.find(x => x.peer_id === peerId) : null;
  document.getElementById('fsp-modal-title').innerText = p ? `Edit Peer: ${p.name}` : 'Add FlowSpec Router Peer';
  document.getElementById('fsp-name').value = p?.name || '';
  document.getElementById('fsp-ip').value = p?.peer_ip || '';
  document.getElementById('fsp-asn').value = p?.remote_asn || 65001;
  document.getElementById('fsp-port').value = p?.peer_port || 179;
  document.getElementById('fsp-vendor').value = p?.vendor || 'huawei_vrp';
  document.getElementById('fsp-transport').value = p?.transport || 'native_bgp';
  document.getElementById('fsp-pipe').value = p?.pipe_path || '';
  document.getElementById('fsp-ssh-user').value = p?.ssh_username || '';
  document.getElementById('fsp-ssh-pass').value = '';
  document.getElementById('fsp-ssh-port').value = p?.ssh_port || 22;
  document.getElementById('fsp-cap-v4').checked = p ? (p.capabilities?.ipv4_flowspec !== false) : true;
  document.getElementById('fsp-cap-v6').checked = p ? (p.capabilities?.ipv6_flowspec !== false) : true;
  document.getElementById('fsp-cap-rtbh').checked = p ? (p.capabilities?.rtbh !== false) : true;
  document.getElementById('fsp-enabled').checked = p ? !!p.enabled : true;
  onFlowSpecTransportChange();
  document.getElementById('modal-flowspec-peer')?.classList.remove('hidden');
}

function closeFlowSpecPeerModal() {
  document.getElementById('modal-flowspec-peer')?.classList.add('hidden');
  fsEditingPeerId = null;
}

async function saveFlowSpecPeer() {
  const payload = {
    name: document.getElementById('fsp-name').value.trim(),
    peer_ip: document.getElementById('fsp-ip').value.trim(),
    remote_asn: parseInt(document.getElementById('fsp-asn').value, 10),
    peer_port: parseInt(document.getElementById('fsp-port').value, 10),
    vendor: document.getElementById('fsp-vendor').value,
    transport: document.getElementById('fsp-transport').value,
    pipe_path: document.getElementById('fsp-pipe').value.trim(),
    ssh_username: document.getElementById('fsp-ssh-user').value.trim(),
    ssh_password: document.getElementById('fsp-ssh-pass').value,
    ssh_port: parseInt(document.getElementById('fsp-ssh-port').value, 10) || 22,
    capabilities: {
      ipv4_flowspec: !!document.getElementById('fsp-cap-v4').checked,
      ipv6_flowspec: !!document.getElementById('fsp-cap-v6').checked,
      rtbh: !!document.getElementById('fsp-cap-rtbh').checked
    },
    enabled: !!document.getElementById('fsp-enabled').checked
  };
  const url = fsEditingPeerId ? `/api/v1/flowspec/peers/${encodeURIComponent(fsEditingPeerId)}` : '/api/v1/flowspec/peers';
  const method = fsEditingPeerId ? 'PUT' : 'POST';
  const res = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
  const data = await res.json();
  if (!res.ok) { showToast(data.error || 'Failed to save peer', 'error'); return; }
  showToast('Router peer saved', 'success');
  closeFlowSpecPeerModal();
  loadFlowSpec();
}

async function deleteFlowSpecPeer(peerId) {
  if (!confirm('Delete this FlowSpec router peer?')) return;
  const res = await fetch(`/api/v1/flowspec/peers/${encodeURIComponent(peerId)}`, { method: 'DELETE' });
  if (res.ok) { showToast('Peer deleted', 'success'); loadFlowSpec(); }
}

async function testFlowSpecPeer(peerId) {
  const res = await fetch(`/api/v1/flowspec/peers/${encodeURIComponent(peerId)}/test`, { method: 'POST' });
  const data = await res.json();
  showToast(`${data.status}: ${data.message}`, data.ok ? 'success' : 'error');
}

async function showPeerRouterConfig(peerId) {
  const res = await fetch(`/api/v1/flowspec/peers/${encodeURIComponent(peerId)}/router-config`);
  if (!res.ok) return;
  const data = await res.json();
  openFlowSpecConfigModal(`Router BGP Peering Guide — ${data.peer_name}`, data.configs || {}, data.vendor || 'huawei_vrp');
}

async function importDiscoveredRoutersAsPeers() {
  const res = await fetch('/api/v1/devices?limit=100');
  if (!res.ok) return;
  const data = await res.json();
  const existingIps = new Set(fsPeersCache.map(p => p.peer_ip));
  const vMap = { huawei: 'huawei_vrp', cisco: 'cisco_iosxr', juniper: 'juniper_junos', nokia: 'nokia_sros', arista: 'arista_eos' };
  let added = 0;
  for (const d of (data.devices || [])) {
    if (!d.ip || existingIps.has(d.ip)) continue;
    const vLow = String(d.vendor || '').toLowerCase();
    const vendorKey = Object.keys(vMap).find(k => vLow.includes(k));
    const r = await fetch('/api/v1/flowspec/peers', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: d.hostname || d.ip,
        peer_ip: d.ip,
        remote_asn: parseInt(document.getElementById('fs-cfg-asn')?.value || '65001', 10),
        vendor: vendorKey ? vMap[vendorKey] : 'cisco_iosxr',
        transport: 'dry_run',
        enabled: false
      })
    });
    if (r.ok) added++;
  }
  showToast(`Imported ${added} router(s) as disabled dry-run peers — edit to enable native BGP.`, 'success');
  loadFlowSpec();
}

// -------- Policies --------

async function loadFlowSpecPolicies() {
  const res = await fetch('/api/v1/flowspec/policies');
  if (!res.ok) return;
  const data = await res.json();
  fsPoliciesCache = data.policies || [];
  const tbody = document.getElementById('table-fs-policies');
  if (!tbody) return;
  const isAdmin = currentUser && currentUser.role === 'admin';
  tbody.innerHTML = fsPoliciesCache.map(pol => `
    <tr class="hover:bg-slate-800/40">
      <td class="py-2.5 text-slate-400">${pol.priority}</td>
      <td class="py-2.5 text-white font-semibold">${_fsEsc(pol.name)} ${pol.enabled ? '' : '<span class="text-[10px] text-slate-500">(off)</span>'}</td>
      <td class="py-2.5 text-cyan-300 text-[11px]">${_fsEsc((pol.protected_prefixes || []).join(', '))}</td>
      <td class="py-2.5 text-slate-300 text-[10px]">${_fsEsc((pol.attack_vectors || []).join(', '))}</td>
      <td class="py-2.5 text-amber-300 text-[11px]">${_fsEsc(pol.action_type)}${pol.rtbh_escalation_mbps > 0 ? ` · RTBH>=${pol.rtbh_escalation_mbps}M` : ''}</td>
      <td class="py-2.5 text-slate-400">${pol.ttl_minutes}m</td>
      <td class="py-2.5 text-slate-300 text-[10px]">${_fsEsc(pol.mode_override || 'GLOBAL')}</td>
      <td class="py-2.5 text-right whitespace-nowrap space-x-1">
        ${isAdmin ? `<button onclick="openFlowSpecPolicyModal('${_fsEsc(pol.policy_id)}')" class="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[10px] border border-slate-700">Edit</button>` : ''}
        ${isAdmin ? `<button onclick="deleteFlowSpecPolicy('${_fsEsc(pol.policy_id)}')" class="px-2 py-1 rounded bg-red-600/70 hover:bg-red-600 text-white text-[10px]">Del</button>` : ''}
      </td>
    </tr>
  `).join('') || '<tr><td colspan="8" class="py-4 text-center text-slate-500">No policies configured.</td></tr>';
}

function openFlowSpecPolicyModal(policyId = null) {
  fsEditingPolicyId = policyId;
  const pol = policyId ? fsPoliciesCache.find(x => x.policy_id === policyId) : null;
  document.getElementById('fspol-modal-title').innerText = pol ? `Edit Policy: ${pol.name}` : 'Add Protection Policy';
  document.getElementById('fspol-name').value = pol?.name || '';
  document.getElementById('fspol-prefixes').value = (pol?.protected_prefixes || ['0.0.0.0/0', '::/0']).join(', ');
  document.getElementById('fspol-prio').value = pol?.priority ?? 100;
  document.getElementById('fspol-ttl').value = pol?.ttl_minutes ?? 15;
  document.getElementById('fspol-action').value = pol?.action_type || 'discard';
  document.getElementById('fspol-rate').value = pol?.rate_limit_mbps ?? 100;
  document.getElementById('fspol-rtbh-mbps').value = pol?.rtbh_escalation_mbps ?? 10000;
  document.getElementById('fspol-mode').value = pol?.mode_override || '';
  document.getElementById('fspol-min-mbps').value = pol?.min_trigger_mbps ?? 0;
  document.getElementById('fspol-rt').value = pol?.redirect_rt || '';
  document.getElementById('fspol-enabled').checked = pol ? !!pol.enabled : true;
  const vset = new Set(pol?.attack_vectors || ['TCP_SYN', 'UDP_AMP', 'UDP_FLOOD', 'ICMP_FLOOD', 'ICMPV6_FLOOD', 'VOLUMETRIC']);
  document.querySelectorAll('.fspol-vec').forEach(c => { c.checked = vset.has(c.value); });
  document.getElementById('modal-flowspec-policy')?.classList.remove('hidden');
}

function closeFlowSpecPolicyModal() {
  document.getElementById('modal-flowspec-policy')?.classList.add('hidden');
  fsEditingPolicyId = null;
}

async function saveFlowSpecPolicy() {
  const vectors = Array.from(document.querySelectorAll('.fspol-vec:checked')).map(c => c.value);
  const payload = {
    name: document.getElementById('fspol-name').value.trim(),
    protected_prefixes: _splitCsv(document.getElementById('fspol-prefixes').value),
    priority: parseInt(document.getElementById('fspol-prio').value, 10) || 100,
    ttl_minutes: parseInt(document.getElementById('fspol-ttl').value, 10) || 15,
    action_type: document.getElementById('fspol-action').value,
    rate_limit_mbps: parseFloat(document.getElementById('fspol-rate').value) || 100,
    rtbh_escalation_mbps: parseFloat(document.getElementById('fspol-rtbh-mbps').value) || 0,
    mode_override: document.getElementById('fspol-mode').value,
    min_trigger_mbps: parseFloat(document.getElementById('fspol-min-mbps').value) || 0,
    redirect_rt: document.getElementById('fspol-rt').value.trim(),
    attack_vectors: vectors,
    enabled: !!document.getElementById('fspol-enabled').checked
  };
  const url = fsEditingPolicyId ? `/api/v1/flowspec/policies/${encodeURIComponent(fsEditingPolicyId)}` : '/api/v1/flowspec/policies';
  const method = fsEditingPolicyId ? 'PUT' : 'POST';
  const res = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
  const data = await res.json();
  if (!res.ok) { showToast(data.error || 'Failed to save policy', 'error'); return; }
  showToast('Policy saved', 'success');
  closeFlowSpecPolicyModal();
  loadFlowSpecPolicies();
}

async function deleteFlowSpecPolicy(policyId) {
  if (!confirm('Delete this protection policy?')) return;
  const res = await fetch(`/api/v1/flowspec/policies/${encodeURIComponent(policyId)}`, { method: 'DELETE' });
  if (res.ok) { showToast('Policy deleted', 'success'); loadFlowSpecPolicies(); }
}

// -------- Audit --------

async function loadFlowSpecAudit() {
  const res = await fetch('/api/v1/flowspec/audit?limit=100');
  if (!res.ok) return;
  const data = await res.json();
  const tbody = document.getElementById('table-fs-audit');
  if (!tbody) return;
  tbody.innerHTML = (data.entries || []).map(e => `
    <tr class="hover:bg-slate-800/40">
      <td class="py-2 text-slate-400 whitespace-nowrap">${new Date(e.timestamp * 1000).toLocaleString()}</td>
      <td class="py-2 text-cyan-300">${_fsEsc(e.actor)}</td>
      <td class="py-2 text-amber-300 text-[10px] font-bold">${_fsEsc(e.event)}</td>
      <td class="py-2 text-slate-400">${_fsEsc(e.rule_id || '--')}</td>
      <td class="py-2 text-slate-200 text-[11px]">${_fsEsc(e.summary)}</td>
    </tr>
  `).join('') || '<tr><td colspan="5" class="py-4 text-center text-slate-500">No mitigation audit events yet.</td></tr>';
}

// -------- Rule Builder Modal --------

function onFlowSpecActionChange() {
  const a = document.getElementById('fsr-action').value;
  document.getElementById('fsr-param-rate')?.classList.toggle('hidden', a !== 'rate-limit');
  document.getElementById('fsr-param-rt')?.classList.toggle('hidden', a !== 'redirect-vrf');
  document.getElementById('fsr-param-nh')?.classList.toggle('hidden', a !== 'redirect-ip');
  document.getElementById('fsr-param-dscp')?.classList.toggle('hidden', a !== 'mark-dscp');
}

function openFlowSpecRuleModal(match = {}, action = { type: 'discard' }) {
  document.getElementById('fsr-dst').value = match.destination_prefix || '';
  document.getElementById('fsr-src').value = match.source_prefix || '';
  document.getElementById('fsr-proto').value = Array.isArray(match.protocols) ? match.protocols.join(',') : (match.protocols || '');
  document.getElementById('fsr-flags').value = match.tcp_flags || '';
  document.getElementById('fsr-dports').value = match.destination_ports || '';
  document.getElementById('fsr-sports').value = match.source_ports || '';
  document.getElementById('fsr-pktlen').value = match.packet_lengths || '';
  document.getElementById('fsr-dscp').value = match.dscp || '';
  document.getElementById('fsr-frag').value = Array.isArray(match.fragment) ? (match.fragment[0] || '') : (match.fragment || '');
  document.getElementById('fsr-ttl').value = 15;
  document.getElementById('fsr-action').value = action.type || 'discard';
  if (action.rate_limit_mbps) document.getElementById('fsr-rate').value = action.rate_limit_mbps;
  if (action.redirect_rt) document.getElementById('fsr-rt').value = action.redirect_rt;
  if (action.redirect_next_hop) document.getElementById('fsr-nh').value = action.redirect_next_hop;
  if (action.dscp !== undefined) document.getElementById('fsr-action-dscp').value = action.dscp;
  onFlowSpecActionChange();

  const listEl = document.getElementById('fsr-peers-list');
  if (listEl) {
    listEl.innerHTML = fsPeersCache.filter(p => p.enabled).map(p => `
      <label class="flex items-center space-x-1 px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300 cursor-pointer">
        <input type="checkbox" class="fsr-peer-chk rounded bg-slate-800" value="${_fsEsc(p.peer_id)}">
        <span>${_fsEsc(p.name)}</span>
      </label>
    `).join('') || '<span class="text-slate-500">No enabled peers yet — configure in Router Peers tab.</span>';
  }
  document.getElementById('modal-flowspec-rule')?.classList.remove('hidden');
  previewFlowSpecRule();
}

function closeFlowSpecRuleModal() {
  document.getElementById('modal-flowspec-rule')?.classList.add('hidden');
}

function _buildFlowSpecRulePayload() {
  const actionType = document.getElementById('fsr-action').value;
  const action = { type: actionType };
  if (actionType === 'rate-limit') action.rate_limit_mbps = parseFloat(document.getElementById('fsr-rate').value) || 50;
  if (actionType === 'redirect-vrf') action.redirect_rt = document.getElementById('fsr-rt').value.trim();
  if (actionType === 'redirect-ip') action.redirect_next_hop = document.getElementById('fsr-nh').value.trim();
  if (actionType === 'mark-dscp') action.dscp = parseInt(document.getElementById('fsr-action-dscp').value, 10) || 0;

  const frag = document.getElementById('fsr-frag').value;
  return {
    match: {
      destination_prefix: document.getElementById('fsr-dst').value.trim(),
      source_prefix: document.getElementById('fsr-src').value.trim(),
      protocols: document.getElementById('fsr-proto').value.trim(),
      tcp_flags: document.getElementById('fsr-flags').value.trim(),
      destination_ports: document.getElementById('fsr-dports').value.trim(),
      source_ports: document.getElementById('fsr-sports').value.trim(),
      packet_lengths: document.getElementById('fsr-pktlen').value.trim(),
      dscp: document.getElementById('fsr-dscp').value.trim(),
      fragment: frag ? [frag] : []
    },
    action,
    ttl_minutes: parseInt(document.getElementById('fsr-ttl').value, 10) || 15,
    target_peer_ids: Array.from(document.querySelectorAll('.fsr-peer-chk:checked')).map(c => c.value)
  };
}

function previewFlowSpecRuleDebounced() {
  clearTimeout(fsPreviewTimer);
  fsPreviewTimer = setTimeout(previewFlowSpecRule, 250);
}

async function previewFlowSpecRule() {
  const payload = _buildFlowSpecRulePayload();
  const codeEl = document.getElementById('fsr-preview-code');
  const hexEl = document.getElementById('fsr-preview-hex');
  const warnEl = document.getElementById('fsr-whitelist-warn');
  if (!payload.match.destination_prefix) {
    if (codeEl) codeEl.textContent = 'Enter a destination prefix (IPv4 or IPv6) to preview router config...';
    if (hexEl) hexEl.textContent = '--';
    warnEl?.classList.add('hidden');
    return;
  }
  try {
    const res = await fetch('/api/v1/flowspec/preview', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      if (codeEl) codeEl.textContent = `Validation error: ${data.error}`;
      return;
    }
    fsLastPreviewData = data.configs || {};
    renderFlowSpecRulePreviewText();
    if (hexEl) hexEl.textContent = fsLastPreviewData.nlri_hex || '(RTBH unicast UPDATE)';
    if (warnEl) {
      if (data.whitelisted) {
        warnEl.textContent = `Guardrail warning: ${data.whitelist_reason}`;
        warnEl.classList.remove('hidden');
      } else {
        warnEl.classList.add('hidden');
      }
    }
  } catch (e) { }
}

function renderFlowSpecRulePreviewText() {
  const codeEl = document.getElementById('fsr-preview-code');
  const v = document.getElementById('fsr-preview-vendor')?.value || 'exabgp';
  if (!codeEl || !fsLastPreviewData) return;
  const obj = fsLastPreviewData[v];
  codeEl.textContent = obj ? (typeof obj === 'object' ? (obj.announce || '') : String(obj)) : '';
}

async function submitFlowSpecRule(mode) {
  const payload = _buildFlowSpecRulePayload();
  payload.mode = mode;
  try {
    const res = await fetch('/api/v1/flowspec/rules', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) { showToast(data.error || 'Failed to create rule', 'error'); return; }
    showToast(`Rule ${data.rule?.rule_id}: ${data.rule?.status}`, data.rule?.status === 'FAILED' ? 'error' : 'success');
    closeFlowSpecRuleModal();
    loadFlowSpec();
  } catch (e) { showToast('Failed to submit rule', 'error'); }
}

// -------- Vendor Config Viewer Modal --------

function openFlowSpecConfigModal(title, configsMap, initialVendor) {
  fsConfigModalData = configsMap || {};
  const keys = Object.keys(fsConfigModalData).filter(k => k !== 'nlri_hex');
  fsConfigModalVendor = keys.includes(initialVendor) ? initialVendor : (keys[0] || '');
  document.getElementById('fscv-title').innerText = title;
  const tabsEl = document.getElementById('fscv-vendor-tabs');
  tabsEl.innerHTML = keys.map(k => `
    <button onclick="selectFlowSpecConfigVendor('${_fsEsc(k)}')" data-vendor="${_fsEsc(k)}" class="fscv-tab px-2.5 py-1 rounded text-[11px] font-semibold border ${k === fsConfigModalVendor ? 'bg-cyan-600/20 text-cyan-300 border-cyan-500/40' : 'bg-slate-800 text-slate-400 border-slate-700'}">${_fsEsc(k)}</button>
  `).join('');
  selectFlowSpecConfigVendor(fsConfigModalVendor);
  document.getElementById('modal-flowspec-config-view')?.classList.remove('hidden');
}

function selectFlowSpecConfigVendor(vendor) {
  fsConfigModalVendor = vendor;
  document.querySelectorAll('.fscv-tab').forEach(b => {
    const active = b.dataset.vendor === vendor;
    b.className = active
      ? 'fscv-tab px-2.5 py-1 rounded text-[11px] font-semibold border bg-cyan-600/20 text-cyan-300 border-cyan-500/40'
      : 'fscv-tab px-2.5 py-1 rounded text-[11px] font-semibold border bg-slate-800 text-slate-400 border-slate-700';
  });
  const val = fsConfigModalData[vendor];
  const codeEl = document.getElementById('fscv-code');
  if (codeEl) {
    if (typeof val === 'object' && val !== null) {
      codeEl.textContent = `# === ANNOUNCE ===\n${val.announce || ''}\n\n# === WITHDRAW ===\n${val.withdraw || ''}`;
    } else {
      codeEl.textContent = String(val || '');
    }
  }
}

function closeFlowSpecConfigModal() {
  document.getElementById('modal-flowspec-config-view')?.classList.add('hidden');
}

async function copyFlowSpecConfigText() {
  const txt = document.getElementById('fscv-code')?.textContent || '';
  try {
    await navigator.clipboard.writeText(txt);
    showToast('Router configuration copied to clipboard', 'success');
  } catch (e) {
    showToast('Select text and copy manually', 'error');
  }
}

// ================= PREFIX PEAK BW UTILIZATION ANALYZER =================

let chartPrefixPeakBw = null;
let pbwLastResult = null;
let pbwLastConvData = null;
let pbwActiveConvTarget = 'ALL';
let pbwActiveConvPeakTime = null;
let pbwUseCustomRange = false;

function _pbwLocalDateStr(dateObj) {
  const y = dateObj.getFullYear();
  const m = String(dateObj.getMonth() + 1).padStart(2, '0');
  const d = String(dateObj.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function initPrefixPeakBWDefaults() {
  const dateEl = document.getElementById('pbw-date');
  if (dateEl && !dateEl.value) {
    dateEl.value = _pbwLocalDateStr(new Date());
  }
  const pfxEl = document.getElementById('pbw-prefixes');
  if (pfxEl && !pfxEl.value.trim()) {
    const existing = document.getElementById('pat-dst-prefix')?.value.trim() || '';
    if (existing) pfxEl.value = existing;
  }
}

function setPbwDatePreset(which) {
  pbwUseCustomRange = false;
  document.getElementById('pbw-custom-range')?.classList.add('hidden');
  const d = new Date();
  if (which === 'yesterday') d.setDate(d.getDate() - 1);
  const el = document.getElementById('pbw-date');
  if (el) el.value = _pbwLocalDateStr(d);
}

function togglePbwCustomRange() {
  const box = document.getElementById('pbw-custom-range');
  if (!box) return;
  box.classList.toggle('hidden');
  pbwUseCustomRange = !box.classList.contains('hidden');
}

function _pbwBuildTimeParams() {
  const tzOffsetMin = -new Date().getTimezoneOffset(); // e.g. GMT+6 -> +360
  if (pbwUseCustomRange) {
    const sRaw = document.getElementById('pbw-start')?.value;
    const eRaw = document.getElementById('pbw-end')?.value;
    if (sRaw && eRaw) {
      return {
        start_time: new Date(sRaw).toISOString(),
        end_time: new Date(eRaw).toISOString(),
        date: null,
        tz_offset_minutes: tzOffsetMin
      };
    }
  }
  const dateVal = document.getElementById('pbw-date')?.value || _pbwLocalDateStr(new Date());
  return {
    date: dateVal,
    start_time: null,
    end_time: null,
    tz_offset_minutes: tzOffsetMin
  };
}

function _pbwFormatLocalTs(isoStr) {
  if (!isoStr) return '--';
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return isoStr;
  return d.toLocaleString([], { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

function _pbwFormatLocalTimeOnly(isoStr) {
  if (!isoStr) return '--';
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return isoStr;
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function _pbwActiveDevIfFilters() {
  const devSingle = document.getElementById('pat-device')?.value || '';
  const device_ids = (typeof patSelectedDeviceIds !== 'undefined' && patSelectedDeviceIds.size > 0)
    ? Array.from(patSelectedDeviceIds)
    : (devSingle ? [devSingle] : null);
  const inIfText = document.getElementById('pat-in-if')?.value.trim() || '';
  const interfaces = (typeof patSelectedInterfaces !== 'undefined' && patSelectedInterfaces.size > 0)
    ? Array.from(patSelectedInterfaces)
    : (inIfText ? _splitCsv(inIfText) : null);
  return { device_ids, interfaces };
}

async function runPrefixPeakAnalysis() {
  const prefixes = document.getElementById('pbw-prefixes')?.value.trim() || '';
  if (!prefixes) {
    showToast('Please enter at least one IPv4 or IPv6 prefix (e.g. 27.147.200.0/24)', 'error');
    return;
  }
  const badge = document.getElementById('pbw-status-badge');
  const errBanner = document.getElementById('pbw-error-banner');
  const showPbwBanner = (msg, kind = 'error') => {
    if (!errBanner) return;
    if (!msg) { errBanner.classList.add('hidden'); errBanner.textContent = ''; return; }
    errBanner.className = kind === 'error'
      ? 'p-3 rounded-xl text-xs font-mono bg-red-950/50 border border-red-500/40 text-red-200'
      : 'p-3 rounded-xl text-xs font-mono bg-amber-950/40 border border-amber-500/40 text-amber-200';
    errBanner.textContent = msg;
    errBanner.classList.remove('hidden');
  };
  showPbwBanner('');
  if (badge) badge.innerText = 'Calculating peak BW...';

  const tParams = _pbwBuildTimeParams();
  const { device_ids, interfaces } = _pbwActiveDevIfFilters();
  const payload = {
    prefixes,
    ...tParams,
    direction: document.getElementById('pbw-direction')?.value || 'dst',
    bucket_seconds: parseInt(document.getElementById('pbw-bucket')?.value || '0', 10),
    device_ids,
    interfaces
  };

  try {
    const res = await fetch('/api/v1/pattern/prefix-utilization', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = res.status === 404
        ? 'Backend API route /api/v1/pattern/prefix-utilization not found (HTTP 404) — restart the AegisFlow backend service on the server after git pull, then hard-refresh.'
        : (data.error || data.detail || `Prefix analysis failed (HTTP ${res.status})`);
      showPbwBanner(msg, 'error');
      showToast(msg, 'error');
      if (badge) badge.innerText = `Error (${res.status})`;
      return;
    }

    pbwLastResult = data;
    const agg = data.aggregated || {};
    document.getElementById('pbw-results')?.classList.remove('hidden');
    // Initially show aggregated output only; keep conversations panel closed until clicked!
    document.getElementById('pbw-conversations-panel')?.classList.add('hidden');
    if (data.hint) showPbwBanner(data.hint, 'warn');

    document.getElementById('pbw-agg-title').innerText =
      (data.prefixes || []).length === 1 ? data.prefixes[0] : `${data.prefixes.length} Combined Prefixes`;
    document.getElementById('pbw-source-badge').innerText =
      data.data_source === 'flows_1m_agg' ? '1m Rollup (Dst)' : (data.data_source === 'src_prefix_1m_agg' ? '1m Rollup (Src)' : 'Raw Flows');
    document.getElementById('pbw-kpi-max').innerText = `${Number(agg.max_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('pbw-kpi-peak-time').innerText = agg.peak_time ? `at ${_pbwFormatLocalTs(agg.peak_time)}` : 'No traffic in date';
    document.getElementById('pbw-kpi-avg').innerText = `${Number(agg.avg_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('pbw-kpi-p95').innerText = `${Number(agg.p95_mbps || 0).toLocaleString()} Mbps`;
    document.getElementById('pbw-kpi-vol').innerText = `${Number(agg.total_gb || 0).toLocaleString()} GB`;
    document.getElementById('pbw-kpi-flows').innerText = `${Number(agg.total_flows || 0).toLocaleString()} flows`;
    document.getElementById('pbw-kpi-pps').innerText = `${Number(agg.peak_pps || 0).toLocaleString()} PPS`;
    document.getElementById('pbw-kpi-count').innerText = `${agg.prefix_count || 0} prefix(es)`;
    document.getElementById('pbw-chart-window').innerText =
      `${_pbwFormatLocalTs(data.start_time)} → ${_pbwFormatLocalTs(data.end_time)} (${Math.round((data.bucket_seconds || 60) / 60)}m buckets)`;

    if (badge) badge.innerText = `Done · ${agg.prefix_count} prefix(es) · ${data.data_source}`;

    // Render per-prefix aggregated breakdown table
    const tbody = document.getElementById('table-pbw-prefixes');
    if (tbody) {
      tbody.innerHTML = (data.per_prefix || []).map(p => {
        const safeP = _fsEsc(p.prefix);
        return `
          <tr onclick="openPrefixConversations('${safeP}')" class="hover:bg-slate-800/60 cursor-pointer transition">
            <td class="py-2.5 text-cyan-300 font-bold">${safeP}</td>
            <td class="py-2.5 text-right text-emerald-400 font-bold">${Number(p.max_mbps || 0).toLocaleString()} Mbps</td>
            <td class="py-2.5 text-amber-300 text-[11px]">${_pbwFormatLocalTs(p.peak_time)}</td>
            <td class="py-2.5 text-right text-slate-200">${Number(p.avg_mbps || 0).toLocaleString()} Mbps</td>
            <td class="py-2.5 text-right text-amber-400">${Number(p.p95_mbps || 0).toLocaleString()} Mbps</td>
            <td class="py-2.5 text-right text-purple-300">${Number(p.total_gb || 0).toLocaleString()} GB</td>
            <td class="py-2.5 text-right text-slate-300">${Number(p.share_pct || 0).toFixed(1)}%</td>
            <td class="py-2.5 text-right">
              <button type="button" onclick="event.stopPropagation(); openPrefixConversations('${safeP}')" class="px-2.5 py-1 rounded bg-cyan-600/20 hover:bg-cyan-600/40 text-cyan-300 border border-cyan-500/40 text-[10px] font-bold">
                View Conversations
              </button>
            </td>
          </tr>
        `;
      }).join('') || '<tr><td colspan="8" class="py-4 text-center text-slate-500">No prefix data found for selected date.</td></tr>';
    }

    renderPrefixPeakChart(data);
  } catch (e) {
    console.error('Prefix peak BW failed:', e);
    showToast('Failed to calculate prefix peak BW', 'error');
    if (badge) badge.innerText = 'Error';
  }
}

function renderPrefixPeakChart(data) {
  const dom = document.getElementById('chart-prefix-peak-bw');
  if (!dom || typeof echarts === 'undefined') return;
  if (!chartPrefixPeakBw) {
    chartPrefixPeakBw = echarts.init(dom);
  }
  const ts = data.timeseries || [];
  const xLabels = ts.map(p => _pbwFormatLocalTimeOnly(p.time_point));
  const yVals = ts.map(p => p.mbps);
  const peakPt = data.aggregated?.peak_time ? ts.findIndex(p => p.time_point === data.aggregated.peak_time) : -1;

  const option = {
    backgroundColor: 'transparent',
    tooltip: {
      trigger: 'axis',
      backgroundColor: '#0f172a',
      borderColor: '#334155',
      textStyle: { color: '#e2e8f0', fontSize: 12 },
      formatter: (params) => {
        const pt = params && params[0];
        if (!pt) return '';
        const item = ts[pt.dataIndex];
        return `<div style="font-family:monospace">
          <div style="color:#94a3b8">${_pbwFormatLocalTs(item.time_point)}</div>
          <div style="color:#34d399;font-weight:bold;margin-top:2px">Aggregated: ${Number(item.mbps).toLocaleString()} Mbps</div>
          <div style="color:#38bdf8">Rate: ${Number(item.pps || 0).toLocaleString()} PPS</div>
          <div style="color:#cbd5e1;font-size:10px;margin-top:3px">Click point for conversations ±15m</div>
        </div>`;
      }
    },
    grid: { left: 60, right: 24, top: 36, bottom: 32 },
    xAxis: {
      type: 'category',
      data: xLabels,
      axisLine: { lineStyle: { color: '#334155' } },
      axisLabel: { color: '#94a3b8', fontSize: 10 }
    },
    yAxis: {
      type: 'value',
      name: 'Mbps',
      nameTextStyle: { color: '#94a3b8', fontSize: 10 },
      splitLine: { lineStyle: { color: 'rgba(148,163,184,0.12)' } },
      axisLabel: { color: '#94a3b8', fontSize: 10 }
    },
    series: [{
      name: 'Aggregated BW (Mbps)',
      type: 'line',
      smooth: 0.25,
      showSymbol: ts.length <= 60,
      lineStyle: { color: '#10b981', width: 2 },
      areaStyle: {
        color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
          { offset: 0, color: 'rgba(16,185,129,0.35)' },
          { offset: 1, color: 'rgba(16,185,129,0.02)' }
        ])
      },
      markPoint: peakPt >= 0 ? {
        symbolSize: 54,
        itemStyle: { color: '#f59e0b' },
        label: { color: '#0f172a', fontWeight: 'bold', fontSize: 10 },
        data: [{
          name: 'Peak',
          coord: [peakPt, yVals[peakPt]],
          value: 'PEAK'
        }]
      } : undefined,
      data: yVals
    }]
  };

  chartPrefixPeakBw.setOption(option, true);
  chartPrefixPeakBw.off('click');
  chartPrefixPeakBw.on('click', (params) => {
    const item = ts[params.dataIndex];
    if (item && item.time_point) {
      openPrefixConversations('ALL', item.time_point);
    }
  });
  setTimeout(() => chartPrefixPeakBw?.resize(), 50);
}

async function openPrefixConversations(targetPrefix = 'ALL', focusIsoTime = null) {
  if (!pbwLastResult) return;
  pbwActiveConvTarget = targetPrefix;
  pbwActiveConvPeakTime = focusIsoTime;

  const panel = document.getElementById('pbw-conversations-panel');
  panel?.classList.remove('hidden');

  const prefixes = targetPrefix === 'ALL' ? pbwLastResult.prefixes : [targetPrefix];
  let start_time = pbwLastResult.start_time;
  let end_time = pbwLastResult.end_time;
  if (focusIsoTime) {
    const center = new Date(focusIsoTime).getTime();
    start_time = new Date(center - 15 * 60 * 1000).toISOString();
    end_time = new Date(center + 15 * 60 * 1000).toISOString();
  }

  document.getElementById('pbw-conv-title').innerText =
    targetPrefix === 'ALL' ? `Detailed Conversations — ${prefixes.length} Combined Prefix(es)` : `Detailed Conversations — ${targetPrefix}`;
  document.getElementById('pbw-conv-subtitle').innerText =
    `${_pbwFormatLocalTs(start_time)} → ${_pbwFormatLocalTs(end_time)} · Loading...`;

  const btnFull = document.getElementById('btn-pbw-win-full');
  const btnPeak = document.getElementById('btn-pbw-win-peak');
  if (btnFull && btnPeak) {
    btnFull.className = focusIsoTime
      ? 'px-2.5 py-1 rounded bg-slate-800 text-slate-300 border border-slate-700 font-semibold'
      : 'px-2.5 py-1 rounded bg-cyan-600/30 text-cyan-300 border border-cyan-500/50 font-semibold';
    btnPeak.className = focusIsoTime
      ? 'px-2.5 py-1 rounded bg-amber-500/30 text-amber-300 border border-amber-500/50 font-semibold'
      : 'px-2.5 py-1 rounded bg-slate-800 text-slate-300 border border-slate-700 font-semibold';
  }

  const { device_ids, interfaces } = _pbwActiveDevIfFilters();
  try {
    const res = await fetch('/api/v1/pattern/prefix-conversations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        prefixes,
        start_time,
        end_time,
        tz_offset_minutes: -new Date().getTimezoneOffset(),
        direction: pbwLastResult.direction || 'dst',
        device_ids,
        interfaces,
        limit: 150
      })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = res.status === 404
        ? 'Backend API route /api/v1/pattern/prefix-conversations not found (HTTP 404) — restart the AegisFlow backend service on the server.'
        : (data.error || data.detail || `Failed to load conversations (HTTP ${res.status})`);
      showToast(msg, 'error');
      document.getElementById('pbw-conv-subtitle').innerText = msg;
      return;
    }
    pbwLastConvData = data;
    document.getElementById('pbw-conv-subtitle').innerText =
      `${_pbwFormatLocalTs(data.start_time)} → ${_pbwFormatLocalTs(data.end_time)} · Source: ${data.data_source} · ${(data.conversations || []).length} rows`;

    const noteEl = document.getElementById('pbw-conv-note');
    if (noteEl) {
      if (data.note) {
        noteEl.textContent = data.note;
        noteEl.classList.remove('hidden');
      } else {
        noteEl.classList.add('hidden');
      }
    }

    const protoName = (p) => p === 6 ? 'TCP' : (p === 17 ? 'UDP' : (p === 58 ? 'ICMPv6' : (p === 1 ? 'ICMP' : (p ? `P/${p}` : ''))));
    document.getElementById('table-pbw-conv-ips').innerHTML = (data.conversations || []).map(c => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2 text-cyan-300">${_fsEsc(c.src_ip)}</td>
        <td class="py-2 text-slate-400 text-[11px]">${_fsEsc(c.src_as_name || 'AS' + c.src_as)}</td>
        <td class="py-2 text-blue-300 font-semibold">${_fsEsc(c.dst_ip)}</td>
        <td class="py-2 text-slate-400 text-[11px]">${_fsEsc(c.dst_as_name || 'AS' + c.dst_as)}</td>
        <td class="py-2 text-slate-200">${_fsEsc(c.device_name)}</td>
        <td class="py-2 text-cyan-300/90 text-[11px]">${_fsEsc(c.if_name)}${c.if_alias ? ` <span class="text-slate-500">(${_fsEsc(c.if_alias)})</span>` : ''}</td>
        <td class="py-2 text-slate-300 text-[11px]">${_fsEsc(c.application)}${c.dst_port ? ` <span class="text-slate-500">${protoName(c.protocol)}/${c.dst_port}</span>` : ''}</td>
        <td class="py-2 text-right text-emerald-400 font-bold">${Number(c.mbps || 0).toLocaleString()} Mbps</td>
        <td class="py-2 text-right text-purple-300">${formatBytes(c.bytes || 0)}</td>
        <td class="py-2 text-right text-slate-400">${Number(c.flows || 0).toLocaleString()}</td>
      </tr>
    `).join('') || '<tr><td colspan="10" class="py-4 text-center text-slate-500">No conversations found for this prefix and window.</td></tr>';

    document.getElementById('table-pbw-conv-asns').innerHTML = (data.top_asns || []).map(a => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2 text-slate-200">AS${a.src_as} (${_fsEsc(a.src_as_name)})</td>
        <td class="py-2 text-cyan-300 font-semibold">AS${a.dst_as} (${_fsEsc(a.dst_as_name)})</td>
        <td class="py-2 text-right text-emerald-400 font-bold">${Number(a.mbps || 0).toLocaleString()} Mbps</td>
        <td class="py-2 text-right text-purple-300">${formatBytes(a.bytes || 0)}</td>
        <td class="py-2 text-right text-slate-400">${Number(a.share_pct || 0).toFixed(1)}%</td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="py-4 text-center text-slate-500">No ASN pairs found.</td></tr>';

    document.getElementById('table-pbw-conv-ifaces').innerHTML = (data.top_interfaces || []).map(i => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2 text-slate-200">${_fsEsc(i.device_name)}</td>
        <td class="py-2 text-cyan-300 font-semibold">${_fsEsc(i.if_name)}${i.if_alias ? ` <span class="text-slate-400">(${_fsEsc(i.if_alias)})</span>` : ''}</td>
        <td class="py-2 text-right text-emerald-400 font-bold">${Number(i.mbps || 0).toLocaleString()} Mbps</td>
        <td class="py-2 text-right text-purple-300">${formatBytes(i.bytes || 0)}</td>
        <td class="py-2 text-right text-slate-400">${Number(i.share_pct || 0).toFixed(1)}%</td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="py-4 text-center text-slate-500">No interfaces found.</td></tr>';

    document.getElementById('table-pbw-conv-apps').innerHTML = (data.top_applications || []).map(a => `
      <tr class="hover:bg-slate-800/40">
        <td class="py-2 text-slate-200 font-semibold">${_fsEsc(a.application)}</td>
        <td class="py-2 text-slate-400">${a.dst_port || 'Any'}</td>
        <td class="py-2 text-right text-emerald-400 font-bold">${Number(a.mbps || 0).toLocaleString()} Mbps</td>
        <td class="py-2 text-right text-purple-300">${formatBytes(a.bytes || 0)}</td>
        <td class="py-2 text-right text-slate-400">${Number(a.share_pct || 0).toFixed(1)}%</td>
      </tr>
    `).join('') || '<tr><td colspan="5" class="py-4 text-center text-slate-500">No applications found.</td></tr>';

    panel?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } catch (e) {
    console.error('Failed to load prefix conversations:', e);
    showToast('Failed to load prefix conversations', 'error');
  }
}

function reloadPbwConvWindow(mode) {
  if (mode === 'peak') {
    const pt = pbwActiveConvPeakTime || pbwLastResult?.aggregated?.peak_time;
    if (!pt) {
      showToast('No peak timestamp available for this date', 'error');
      return;
    }
    openPrefixConversations(pbwActiveConvTarget, pt);
  } else {
    openPrefixConversations(pbwActiveConvTarget, null);
  }
}

function switchPbwConvTab(tab) {
  ['ips', 'asns', 'ifaces', 'apps'].forEach(t => {
    document.getElementById(`pbw-cpanel-${t}`)?.classList.toggle('hidden', t !== tab);
    const btn = document.getElementById(`pbw-ctab-${t}`);
    if (btn) {
      btn.className = t === tab
        ? 'px-3 py-1 rounded bg-cyan-600/20 text-cyan-300 border border-cyan-500/40 font-bold'
        : 'px-3 py-1 rounded bg-slate-800 text-slate-400 border border-slate-700 font-semibold';
    }
  });
}

function closePbwConversations() {
  document.getElementById('pbw-conversations-panel')?.classList.add('hidden');
}

function openPbwInSankey() {
  if (!pbwLastResult) return;
  const prefixes = pbwActiveConvTarget === 'ALL' ? pbwLastResult.prefixes : [pbwActiveConvTarget];
  const dstEl = document.getElementById('pat-dst-prefix');
  if (dstEl) dstEl.value = prefixes.join(', ');
  const sEl = document.getElementById('pat-start-datetime');
  const eEl = document.getElementById('pat-end-datetime');
  if (sEl && pbwLastResult.start_time) sEl.value = pbwLastResult.start_time.slice(0, 16);
  if (eEl && pbwLastResult.end_time) eEl.value = pbwLastResult.end_time.slice(0, 16);
  switchPatternStudioMode('multiview');
  switchGraphView('sankey');
  executePatternQuery();
}

function exportPbwConversationsCsv() {
  if (!pbwLastConvData || !pbwLastConvData.conversations?.length) {
    showToast('No conversation data to export', 'error');
    return;
  }
  const rows = [['Source IP', 'Src ASN', 'Dest IP', 'Dst ASN', 'Router', 'Interface', 'ifAlias', 'Application', 'Port', 'Rate Mbps', 'Bytes', 'Flows']];
  for (const c of pbwLastConvData.conversations) {
    rows.push([
      c.src_ip, c.src_as_name, c.dst_ip, c.dst_as_name, c.device_name,
      c.if_name, c.if_alias, c.application, c.dst_port, c.mbps, c.bytes, c.flows
    ]);
  }
  const csv = rows.map(r => r.map(v => `"${String(v ?? '').replace(/"/g, '""')}"`).join(',')).join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `aegisflow_prefix_conversations_${Date.now()}.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
}
