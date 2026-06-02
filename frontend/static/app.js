/* ═══════════════════════════════════════════════════════
   SecureVision Vulnerability Platform  —  app.js  v5
   FIXES:
   - Details button: vulns stored in JS Map, no JSON in onclick attr
   - Stat cards clickable: filter by severity on click
   - EPSS page removed
   - PDF improved
   NEW FEATURES:
   - Dark/Light mode toggle
   - Search-as-you-type with live highlight
   - Package comparison modal (compare 2 packages side by side)
   ═══════════════════════════════════════════════════════ */

const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;

// ── Vuln store: fixes Details button crash on special chars ──────────────────
// Instead of embedding JSON in onclick attrs (breaks on quotes/newlines),
// we store fetched vulns in a Map and reference by numeric index.
const VULN_STORE = new Map();   // id (int) → vuln object
let   VULN_STORE_SEQ = 0;

function storeVuln(v) {
  const key = VULN_STORE_SEQ++;
  VULN_STORE.set(key, v);
  return key;
}

let chartSeverity = null, chartScanner = null, chartPackages = null, chartHistory = null, chartCompliance = null, chartMitre = null;
let vulnPage = 1;
const PAGE_SIZE = 25;
let vulnTotal = 0;

/* ── API ─────────────────────────────────────────────── */
async function api(path, opts = {}) {
  const r = await fetch(API_BASE + path, {
    headers: { 'Content-Type': 'application/json' }, ...opts,
  });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

/* ── Target path ──────────────────────────────────────── */
function getTargetPath() {
  return (document.getElementById('targetPathInput')?.value || '').trim();
}

async function validateTargetPath() {
  const path     = getTargetPath();
  const statusEl = document.getElementById('targetPathStatus');
  const input    = document.getElementById('targetPathInput');
  if (!path) {
    statusEl.textContent = '⚠ Please enter a path first.';
    statusEl.className   = 'target-path-status error';
    return false;
  }
  statusEl.textContent = 'Checking path on server...';
  statusEl.className   = 'target-path-status';
  try {
    const r    = await fetch(`${API_BASE}/validate-path?path=${encodeURIComponent(path)}`);
    const data = await r.json();
    if (!data.valid) {
      input.className      = 'target-path-input invalid';
      statusEl.textContent = `✗ ${data.message}`;
      statusEl.className   = 'target-path-status error';
      return false;
    }
    input.className      = 'target-path-input valid';
    statusEl.textContent = `✓ Valid — ${data.requirements_file ? 'requirements.txt found: ' + data.requirements_file : 'directory exists'}`;
    statusEl.className   = 'target-path-status ok';
    toast('Path validated — ready to scan', 'success');
    return true;
  } catch {
    statusEl.textContent = '✗ Cannot reach backend API.';
    statusEl.className   = 'target-path-status error';
    return false;
  }
}

/* ── Connection ───────────────────────────────────────── */
async function checkConnection() {
  const dot = document.getElementById('statusDot');
  const txt = document.getElementById('statusText');
  try {
    // Use a 4-second timeout so it doesn't hang on a slow network
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    const r = await fetch(API_BASE + '/health', { signal: controller.signal });
    clearTimeout(timer);
    if (!r.ok) throw new Error('not ok');
    dot.className   = 'status-dot online';
    txt.textContent = 'API connected';
  } catch {
    dot.className   = 'status-dot offline';
    txt.textContent = 'API offline — start backend';
  }
}

/* ── Navigation ───────────────────────────────────────── */
function navigate(page) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  const pageEl = document.getElementById(`page-${page}`);
  const navEl  = document.querySelector(`[data-page="${page}"]`);
  if (pageEl) pageEl.classList.add('active');
  if (navEl)  navEl.classList.add('active');
  const loaders = {
    dashboard:       refreshDashboard,
    vulnerabilities: loadVulnerabilities,
    packages:        loadPackages,
    remediation:     loadRemediation,
    scanners:        loadScannerStatus,
    sbom:            loadSbomPage,
    reports:         loadReports,
    history:         loadHistory,
    compliance:      loadCompliance,
  };
  if (loaders[page]) loaders[page]();
}

/* ── Dashboard ────────────────────────────────────────── */
async function refreshDashboard() {
  try {
    const s = await api('/dashboard/stats');
    renderStats(s);
    renderCharts(s);
  } catch { toast('Stats load failed', 'error'); }
  try {
    const v = await api('/vulnerabilities?limit=10');
    renderRecentVulns(v.items || []);
  } catch {}
  updateRemBadge();
}

function renderStats(s) {
  const sev = s.by_severity || {}, tot = s.total_vulnerabilities || 0;
  ['critical','high','medium','low'].forEach(k => {
    setValue(`val${cap(k)}`, sev[k] || 0);
    setBar(`bar${cap(k)}`, sev[k] || 0, tot);
  });
  setValue('valTotal',    tot);
  setValue('valPackages', s.packages_count || 0);
}

function setValue(id, v) { const e = document.getElementById(id); if (e) e.textContent = v; }
function setBar(id, v, tot) { const e = document.getElementById(id); if (e) e.style.width = tot > 0 ? `${Math.round(v/tot*100)}%` : '0%'; }
function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }

/* ── Stat card clicks — FIX: navigate to vulnerabilities filtered by severity */
function filterBySeverity(sev) {
  navigate('vulnerabilities');
  setTimeout(() => {
    const sel = document.getElementById('filterSeverity');
    if (sel) { sel.value = sev; filterVulns(); }
  }, 150);
}

function renderCharts(s) {
  const sev = s.by_severity || {}, sc = s.by_scanner || {}, tp = s.top_packages || [];
  const C = id => document.getElementById(id);

  if (chartSeverity) chartSeverity.destroy();
  chartSeverity = new Chart(C('chartSeverity'), {
    type: 'doughnut',
    data: {
      labels: ['Critical','High','Medium','Low','Unknown'],
      datasets: [{
        data: [sev.critical||0, sev.high||0, sev.medium||0, sev.low||0, sev.unknown||0],
        backgroundColor: ['#ff2d55cc','#ff6b35cc','#fbbf24cc','#22c55ecc','#6b8aaacc'],
        borderColor:     ['#ff2d55',  '#ff6b35',  '#fbbf24',  '#22c55e',  '#6b8aaa'],
        borderWidth: 1,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false, cutout: '65%',
      onClick: (e, els) => {
        if (!els.length) return;
        const labels = ['critical','high','medium','low','unknown'];
        filterBySeverity(labels[els[0].index]);
      },
      plugins: {
        legend: { position:'bottom', labels:{ color:'#6b8aaa', font:{family:'JetBrains Mono',size:10}, boxWidth:12, padding:10 }},
        tooltip: { callbacks: { label: ctx => ` ${ctx.parsed} vulnerabilities` }},
      },
    },
  });

  if (chartScanner) chartScanner.destroy();
  chartScanner = new Chart(C('chartScanner'), {
    type: 'bar',
    data: {
      labels: Object.keys(sc),
      datasets: [{
        data: Object.values(sc),
        backgroundColor: ['#0ea5e9aa','#818cf8aa','#06d6a0aa'],
        borderColor:     ['#0ea5e9',  '#818cf8',  '#06d6a0'],
        borderWidth: 1, borderRadius: 4,
      }],
    },
    options: barOpts(),
  });

  if (chartPackages) chartPackages.destroy();
  chartPackages = new Chart(C('chartPackages'), {
    type: 'bar',
    data: {
      labels: tp.map(p => p.name),
      datasets: [{ label:'CVEs', data: tp.map(p => p.count),
        backgroundColor:'#0ea5e966', borderColor:'#0ea5e9', borderWidth:1, borderRadius:3 }],
    },
    options: {
      ...barOpts(), indexAxis:'y',
      onClick: (e, els) => {
        if (!els.length) return;
        const pkg = tp[els[0].index]?.name;
        if (pkg) {
          navigate('vulnerabilities');
          setTimeout(() => {
            document.getElementById('searchInput').value = pkg;
            filterVulns();
          }, 150);
        }
      },
    },
  });
}

function barOpts() {
  return {
    responsive: true, maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: {
      x: { ticks:{ color:'#6b8aaa', font:{family:'JetBrains Mono',size:10} }, grid:{ color:'#1e2d4233' } },
      y: { ticks:{ color:'#6b8aaa', font:{family:'JetBrains Mono',size:10} }, grid:{ color:'#1e2d4233' } },
    },
  };
}

function renderRecentVulns(items) {
  const tb = document.getElementById('recentVulnsBody');
  if (!tb) return;
  if (!items.length) {
    tb.innerHTML = '<tr><td colspan="7" class="empty-row">No vulnerabilities yet — go to Scanners, set the target path, and run a scan.</td></tr>';
    return;
  }
  tb.innerHTML = items.map(v => {
    const k = storeVuln(v);
    return `<tr>
      <td><strong>${esc(v.package_name)}</strong></td>
      <td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/${esc(v.vulnerability_id)}" target="_blank">${esc(v.vulnerability_id)}</a></td>
      <td><span class="badge badge-${v.severity}">${v.severity}</span></td>
      <td>${esc(v.scanner)}</td>
      <td style="color:var(--accent-teal)">${esc(v.fixed_version)}</td>
      <td>${v.cvss_score > 0 ? cvssSpan(v.cvss_score) : '—'}</td>
      <td><button class="btn-detail" onclick="openCveModal(${k})">Details</button></td>
    </tr>`;
  }).join('');
}

/* ── CVE Modal — FIX: key-based lookup, no JSON in html attr ─────────────── */
function openCveModal(key) {
  const v = VULN_STORE.get(key);
  if (!v) { toast('Could not load vulnerability details', 'error'); return; }

  document.getElementById('modalTitle').textContent = v.vulnerability_id;
  const nvdUrl = v.vulnerability_id.startsWith('CVE')
    ? `https://nvd.nist.gov/vuln/detail/${v.vulnerability_id}`
    : `https://osv.dev/vulnerability/${v.vulnerability_id}`;

  const fixCmd = v.fixed_version && v.fixed_version !== 'N/A'
    ? `pip install "${v.package_name}>=${v.fixed_version}"`
    : `# No fixed version available yet for ${v.package_name}`;

  document.getElementById('modalBody').innerHTML = `
    <div class="modal-row">
      <div class="modal-field">
        <div class="modal-field-label">Package</div>
        <div class="modal-field-value"><strong>${esc(v.package_name)}</strong></div>
      </div>
      <div class="modal-field">
        <div class="modal-field-label">Installed Version</div>
        <div class="modal-field-value">${esc(v.current_version)}</div>
      </div>
      <div class="modal-field">
        <div class="modal-field-label">Fixed In</div>
        <div class="modal-field-value" style="color:var(--accent-teal);font-weight:600">${esc(v.fixed_version)}</div>
      </div>
    </div>
    <div class="modal-row">
      <div class="modal-field">
        <div class="modal-field-label">Severity</div>
        <div class="modal-field-value"><span class="badge badge-${v.severity}">${v.severity}</span></div>
      </div>
      <div class="modal-field">
        <div class="modal-field-label">CVSS Score</div>
        <div class="modal-field-value">${v.cvss_score > 0 ? cvssSpan(v.cvss_score) : '<span style="color:var(--text-muted)">Not scored</span>'}</div>
      </div>
      <div class="modal-field">
        <div class="modal-field-label">Detected By</div>
        <div class="modal-field-value">${esc(v.scanner)}</div>
      </div>
    </div>
    <div class="modal-field">
      <div class="modal-field-label">Description</div>
      <div class="modal-field-value" style="line-height:1.6">${esc(v.description) || 'No description available.'}</div>
    </div>
    <div class="modal-field">
      <div class="modal-field-label">Fix Command</div>
      <div class="modal-field-value code" style="display:flex;align-items:center;gap:10px">
        <span id="modalFixCmd">${esc(fixCmd)}</span>
        <button class="btn-copy-small" onclick="copyText('modalFixCmd')">⎘ Copy</button>
      </div>
    </div>
    <div style="margin-top:16px;display:flex;gap:12px;align-items:center">
      <a class="cve-link" href="${nvdUrl}" target="_blank" rel="noopener" style="font-size:12px">
        ↗ View on ${v.vulnerability_id.startsWith('CVE') ? 'NVD' : 'OSV.dev'}
      </a>
      <button class="btn-copy-small" onclick="copyText('modalFixCmd');toast('Command copied','success')">⎘ Copy Fix Command</button>
    </div>`;

  document.getElementById('cveModal').classList.add('active');
}
function closeCveModal() { document.getElementById('cveModal').classList.remove('active'); }

/* ── Vulnerabilities ──────────────────────────────────── */
async function loadVulnerabilities() {
  const search = document.getElementById('searchInput')?.value   || '';
  const sev    = document.getElementById('filterSeverity')?.value || '';
  const sc     = document.getElementById('filterScanner')?.value  || '';
  const skip   = (vulnPage - 1) * PAGE_SIZE;
  let url = `/vulnerabilities?skip=${skip}&limit=${PAGE_SIZE}`;
  if (search) url += `&search=${encodeURIComponent(search)}`;
  if (sev)    url += `&severity=${sev}`;
  if (sc)     url += `&scanner=${sc}`;

  const tb = document.getElementById('vulnsBody');
  if (tb) tb.innerHTML = '<tr><td colspan="8" class="empty-row">Loading...</td></tr>';
  try {
    const data = await api(url);
    vulnTotal = data.total || 0;
    setValue('resultCount', `${vulnTotal} results`);
    if (!data.items?.length) {
      tb.innerHTML = '<tr><td colspan="8" class="empty-row">No vulnerabilities match the filters.</td></tr>';
      return;
    }
    const term = search.toLowerCase();
    tb.innerHTML = data.items.map(v => {
      const k = storeVuln(v);
      // Live highlight matching term
      const hlPkg = term ? highlight(v.package_name, term) : esc(v.package_name);
      const hlCve = term ? highlight(v.vulnerability_id, term) : esc(v.vulnerability_id);
      return `<tr>
        <td><strong>${hlPkg}</strong></td>
        <td style="color:var(--text-secondary)">${esc(v.current_version)}</td>
        <td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/${esc(v.vulnerability_id)}" target="_blank">${hlCve}</a></td>
        <td><span class="badge badge-${v.severity}">${v.severity}</span></td>
        <td style="color:var(--text-muted)">${esc(v.scanner)}</td>
        <td style="color:var(--accent-teal)">${esc(v.fixed_version)}</td>
        <td>${v.cvss_score > 0 ? cvssSpan(v.cvss_score) : '—'}</td>
        <td><button class="btn-detail" onclick="openCveModal(${k})">Details</button></td>
      </tr>`;
    }).join('');
    renderPagination(vulnTotal, PAGE_SIZE, vulnPage, 'vulnPagination', p => { vulnPage = p; loadVulnerabilities(); });
  } catch {
    tb.innerHTML = '<tr><td colspan="8" class="empty-row log-error">Failed to load vulnerabilities.</td></tr>';
  }
}
function filterVulns() { vulnPage = 1; loadVulnerabilities(); }

/* highlight matching text */
function highlight(text, term) {
  if (!term) return esc(text);
  const escaped = esc(text);
  const re = new RegExp(`(${term.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')})`, 'gi');
  return escaped.replace(re, '<mark style="background:rgba(251,191,36,0.3);color:inherit;border-radius:2px">$1</mark>');
}

/* ── Packages ─────────────────────────────────────────── */
async function loadPackages() {
  const tb = document.getElementById('packagesBody');
  if (tb) tb.innerHTML = '<tr><td colspan="7" class="empty-row">Loading...</td></tr>';
  try {
    const data = await api('/packages?limit=100');
    if (!data.items?.length) {
      tb.innerHTML = '<tr><td colspan="7" class="empty-row">No packages yet. Run a scan first.</td></tr>';
      return;
    }
    tb.innerHTML = data.items.map(p => {
      const risk = p.risk_score || 0;
      const lvl  = risk >= 8 ? 'critical' : risk >= 6 ? 'high' : risk >= 4 ? 'medium' : 'low';
      const col  = { critical:'#ff2d55', high:'#ff6b35', medium:'#fbbf24', low:'#22c55e' }[lvl];
      return `<tr>
        <td><strong>${esc(p.name)}</strong></td>
        <td style="color:var(--text-secondary)">${esc(p.version)}</td>
        <td style="color:var(--accent-blue)">${p.vulnerability_count}</td>
        <td>
          <div class="risk-bar-wrap">
            <span style="color:${col};font-weight:600">${risk.toFixed(1)}</span>
            <div class="risk-bar-bg"><div class="risk-bar-fill" style="width:${Math.min(risk*10,100)}%;background:${col}"></div></div>
          </div>
        </td>
        <td><span class="badge badge-${lvl}">${lvl}</span></td>
        <td><button class="btn-detail" onclick="filterBySeverity_pkg('${esc(p.name)}')">View CVEs</button></td>
        <td><button class="btn-copy-small" onclick="addToCompare('${esc(p.name)}','${esc(p.version)}',${p.vulnerability_count},${risk.toFixed(1)})">+ Compare</button></td>
      </tr>`;
    }).join('');
  } catch {
    tb.innerHTML = '<tr><td colspan="7" class="empty-row log-error">Failed to load packages.</td></tr>';
  }
}

function filterBySeverity_pkg(name) {
  navigate('vulnerabilities');
  setTimeout(() => {
    document.getElementById('searchInput').value = name;
    filterVulns();
  }, 150);
}

/* ═══════════════════════════════════════════════════════
   NEW FEATURE 1 — Package Comparison
   Click "+ Compare" on any 2 packages to see them side by side
   ═══════════════════════════════════════════════════════ */
let compareList = [];

function addToCompare(name, version, vulnCount, risk) {
  if (compareList.find(p => p.name === name)) {
    toast(`${name} is already in the comparison`, 'info');
    return;
  }
  if (compareList.length >= 2) {
    compareList.shift();  // replace oldest
  }
  compareList.push({ name, version, vulnCount, risk });
  toast(`${name} added to comparison (${compareList.length}/2)`, 'success');
  if (compareList.length === 2) {
    showCompareModal();
  } else {
    const btn = document.getElementById('compareBannerBtn');
    if (btn) { btn.style.display = 'inline-block'; btn.textContent = `Compare (1/2 selected)`; }
  }
}

async function showCompareModal() {
  if (compareList.length < 2) {
    toast('Select 2 packages first using the + Compare button', 'info');
    return;
  }
  const [a, b] = compareList;

  // Fetch CVE details for both
  const fetchPkg = async name => {
    try {
      const data = await api(`/vulnerabilities?search=${encodeURIComponent(name)}&limit=200`);
      return data.items || [];
    } catch { return []; }
  };

  showOverlay('Loading package comparison...');
  const [aVulns, bVulns] = await Promise.all([fetchPkg(a.name), fetchPkg(b.name)]);
  hideOverlay();

  const sevCount = (vulns, sev) => vulns.filter(v => v.severity === sev).length;
  const maxCvss  = vulns => vulns.length ? Math.max(...vulns.map(v => v.cvss_score || 0)) : 0;

  const col = (risk) => risk >= 8 ? 'var(--sev-critical)' : risk >= 6 ? 'var(--sev-high)' : risk >= 4 ? 'var(--sev-medium)' : 'var(--sev-low)';

  const pkgBlock = (pkg, vulns) => `
    <div style="flex:1;min-width:0">
      <div style="font-family:var(--font-ui);font-size:18px;font-weight:700;color:var(--text-bright);margin-bottom:4px">${esc(pkg.name)}</div>
      <div style="font-size:11px;color:var(--text-muted);margin-bottom:16px">v${esc(pkg.version)}</div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:14px">
        ${['critical','high','medium','low'].map(s => `
          <div style="background:var(--bg-base);border:1px solid var(--border);border-radius:4px;padding:8px 10px">
            <div style="font-size:10px;color:var(--text-muted);letter-spacing:1px;text-transform:uppercase">${s}</div>
            <div style="font-family:var(--font-ui);font-size:22px;font-weight:700;color:var(--sev-${s})">${sevCount(vulns,s)}</div>
          </div>`).join('')}
      </div>
      <div style="background:var(--bg-base);border:1px solid var(--border);border-radius:4px;padding:10px 12px;margin-bottom:10px">
        <div style="font-size:10px;color:var(--text-muted);margin-bottom:4px">MAX CVSS</div>
        <div style="font-size:20px;font-weight:700;color:${col(maxCvss(vulns))}">${maxCvss(vulns).toFixed(1)}</div>
      </div>
      <div style="font-size:11px;color:var(--text-secondary);margin-bottom:6px">Top CVEs:</div>
      ${vulns.slice(0,5).map(v => `
        <div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--border)44;font-size:11px">
          <span style="color:var(--accent-blue)">${esc(v.vulnerability_id)}</span>
          <span class="badge badge-${v.severity}">${v.severity}</span>
        </div>`).join('')}
    </div>`;

  document.getElementById('modalTitle').textContent = `Package Comparison`;
  document.getElementById('modalBody').innerHTML = `
    <div style="display:flex;gap:20px;flex-wrap:wrap">
      ${pkgBlock(a, aVulns)}
      <div style="width:1px;background:var(--border);flex-shrink:0;align-self:stretch"></div>
      ${pkgBlock(b, bVulns)}
    </div>
    <div style="margin-top:16px;padding-top:12px;border-top:1px solid var(--border);font-size:11px;color:var(--text-muted)">
      ${a.name} has ${aVulns.length} total CVEs &nbsp;·&nbsp; ${b.name} has ${bVulns.length} total CVEs
      &nbsp;·&nbsp; ${aVulns.length > bVulns.length ? a.name : b.name} has more vulnerabilities
    </div>
    <button class="btn-secondary" style="margin-top:12px" onclick="compareList=[];closeCveModal();toast('Comparison cleared','info')">Clear Comparison</button>`;
  document.getElementById('cveModal').classList.add('active');
}

/* ═══════════════════════════════════════════════════════
   NEW FEATURE 2 — Quick Stats widget on Dashboard
   Clicking stat cards now filters the vulnerability table
   (already wired via filterBySeverity above)
   This adds a "winner ribbon" to the most critical package
   ═══════════════════════════════════════════════════════ */
// Handled inline in renderStats — stat cards now have onclick in the HTML

/* ── Remediation ──────────────────────────────────────── */
async function loadRemediation() {
  try {
    const data = await api('/remediation');
    const s = data.summary || {};
    setValue('remAffected', s.packages_affected || 0);
    setValue('remFixable',  s.packages_fixable  || 0);
    setValue('remNoFix',    s.packages_no_fix   || 0);
    setValue('remTotal',    s.total_cves        || 0);
    setValue('remCount',    `${(data.items || []).length} packages`);

    const allCmds = (data.items || []).filter(r => r.best_fix).map(r => `${r.package}>=${r.best_fix}`);
    document.getElementById('pipAllLine').textContent =
      allCmds.length ? `pip install ${allCmds.join(' ')}` : '# No fixable packages found';

    const list = document.getElementById('remList');
    if (!(data.items || []).length) {
      list.innerHTML = '<div style="padding:40px;text-align:center;color:var(--text-muted)">No data. Run a scan first.</div>';
      return;
    }
    list.innerHTML = data.items.map(r => {
      const chips = r.cves.map(c =>
        `<span class="cve-chip chip-${c.severity}" title="${esc(c.severity)} — fixed in ${esc(c.fix)}">${esc(c.id)}</span>`
      ).join('');
      const fixHtml = r.best_fix
        ? `<div class="rem-pkg-cmd"><code id="rcmd-${esc(r.package)}">${esc(r.pip_command)}</code>
           <button class="btn-copy-small" onclick="copyText('rcmd-${esc(r.package)}')">⎘</button></div>`
        : `<div style="font-size:11px;color:var(--text-muted);margin-top:6px">⚠ No fix published yet</div>`;
      return `<div class="rem-pkg-row">
        <div class="rem-pkg-header">
          <span class="rem-pkg-name">${esc(r.package)}</span>
          <span class="rem-pkg-ver">${esc(r.current_version)}</span>
          <span class="badge badge-${r.worst_severity}">${r.worst_severity}</span>
          ${r.best_fix ? `<span style="color:var(--accent-teal);font-size:12px">→ ${esc(r.best_fix)}</span>` : ''}
          <span class="rem-pkg-count">${r.total_cves} CVE${r.total_cves !== 1 ? 's' : ''}</span>
        </div>
        ${fixHtml}
        <div class="rem-cve-chips">${chips}</div>
      </div>`;
    }).join('');
  } catch (e) {
    document.getElementById('remList').innerHTML = `<div style="padding:40px;text-align:center;color:var(--sev-critical)">Failed: ${e.message}</div>`;
  }
}

async function updateRemBadge() {
  try {
    const data  = await api('/remediation');
    const badge = document.getElementById('remBadge');
    const n     = data.summary?.packages_affected || 0;
    if (badge) { badge.textContent = n; badge.className = n > 0 ? 'nav-badge visible' : 'nav-badge'; }
  } catch {}
}

async function downloadFixedRequirements() {
  window.open(`${API_BASE}/remediation/pip-requirements`, '_blank');
}

function copyCmd(id) {
  const el = document.getElementById(id);
  if (el) navigator.clipboard.writeText(el.textContent.trim()).then(() => toast('Copied!', 'success'));
}
function copyText(id) { copyCmd(id); }

/* ── Scanners ─────────────────────────────────────────── */
async function loadScannerStatus() {
  try {
    const data = await api('/scanners/status');
    (data.scanners || []).forEach(s => {
      const name  = s.name.split(' ')[0];
      const badge = document.getElementById(`badge-${name}`);
      if (badge) {
        badge.textContent = s.available ? 'READY' : 'NOT INSTALLED';
        badge.className   = `scanner-badge ${s.available ? 'ready' : 'unavailable'}`;
      }
    });
  } catch {}
  try {
    const h = await api('/scan-history');
    const by = {};
    (h || []).forEach(r => {
      if (!by[r.scanner] || r.scan_date > by[r.scanner].scan_date) by[r.scanner] = r;
    });
    Object.entries(by).forEach(([sc, h]) => {
      const el = document.getElementById(`last-${sc}`);
      if (el) el.textContent = `Last: ${fmtDate(h.scan_date)}`;
    });
  } catch {}
}

async function runScanner(scanner) {
  const path = getTargetPath();
  if (!path) { toast('Set a target project path first', 'error'); document.getElementById('targetPathInput')?.focus(); return; }
  const btn = document.querySelector(`#sc-${scanner} .btn-run`);
  if (btn) { btn.disabled = true; btn.textContent = '⟳ Running...'; }
  showOverlay(`Running ${scanner}…`);
  logLine(`\n<span class="log-prompt">$</span> ${scanner} → ${path}`);
  const ep = { 'pip-audit':'/scan/pip-audit', trivy:'/scan/trivy', safety:'/scan/safety' };
  try {
    const res = await api(`${ep[scanner]}?target_path=${encodeURIComponent(path)}`, { method:'POST' });
    hideOverlay();
    const n = res.vulnerabilities_found || 0;
    if (res.status === 'success' || res.vulnerabilities_found !== undefined) {
      logLine(`<span class="log-success">✓ ${scanner} — ${n} vulnerabilities (${res.duration_seconds||0}s)</span>`);
      if (res.requirements_file) logLine(`  <span style="color:var(--text-muted)">File: ${esc(res.requirements_file)}</span>`);
      toast(`${scanner}: ${n} vulns found`, 'success');
      const lastEl = document.getElementById(`last-${scanner}`);
      if (lastEl) lastEl.textContent = 'Last: just now';
      refreshDashboard();
    } else {
      logLine(`<span class="log-warn">⚠ ${scanner}: ${res.message || 'warning'}</span>`);
      toast(res.message || `${scanner} warning`, 'info');
    }
  } catch (e) {
    hideOverlay();
    logLine(`<span class="log-error">✗ ${scanner}: ${e.message}</span>`);
    toast(`${scanner} failed`, 'error');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '▶ Run Scan'; }
  }
}

async function runAllScans() {
  const path = getTargetPath();
  if (!path) { toast('Set a target project path first', 'error'); navigate('scanners'); setTimeout(() => document.getElementById('targetPathInput')?.focus(), 300); return; }
  showOverlay(`Running all scanners…`);
  logLine(`\n<span class="log-prompt">$</span> All scanners → ${path}`);
  try {
    const res = await api(`/scan/run?target_path=${encodeURIComponent(path)}`, { method:'POST' });
    hideOverlay();
    const tot = res.total_vulnerabilities_found || 0;
    logLine(`<span class="log-success">✓ All scans done — ${tot} total vulnerabilities</span>`);
    Object.entries(res.results || {}).forEach(([sc, r]) => {
      const ok = r.status === 'success';
      logLine(`  <span class="${ok ? 'log-success' : 'log-warn'}">→ ${sc}: ${ok ? (r.vulnerabilities_found + ' vulns') : r.message}</span>`);
    });
    toast(`All scans complete — ${tot} vulns found`, 'success');
    refreshDashboard();
  } catch (e) { hideOverlay(); logLine(`<span class="log-error">✗ ${e.message}</span>`); toast('Scan failed', 'error'); }
}
function clearLog() { document.getElementById('scanLog').innerHTML = '<span class="log-prompt">$</span> Log cleared.'; }

/* ── SBOM ─────────────────────────────────────────────── */
async function loadSbomPage() {
  try {
    const stats = await api('/sbom/stats');
    setValue('sbomComponents', stats.components || 0);
    setValue('sbomVulns',      stats.vulnerabilities || 0);
    const sev = stats.severity || {};
    setValue('sbomCritical', sev.critical || 0);
    setValue('sbomHigh',     sev.high     || 0);
    setValue('sbomMedium',   sev.medium   || 0);
    setValue('sbomLow',      sev.low      || 0);
    const saved    = stats.saved_reports || [];
    const savedSec = document.getElementById('sbomSavedSection');
    if (saved.length) {
      savedSec.style.display = 'block';
      document.getElementById('sbomSavedBody').innerHTML = saved.map(r => `<tr>
        <td style="font-family:var(--font-mono);font-size:11px">${esc(r.filename)}</td>
        <td style="color:var(--text-muted)">${r.size_kb} KB</td>
        <td style="color:var(--text-muted)">${fmtDate(r.generated)}</td>
        <td><button class="btn-export" style="padding:3px 10px;font-size:10px" onclick="downloadSbomJson()">⬇ JSON</button></td>
      </tr>`).join('');
    } else { savedSec.style.display = 'none'; }
    document.getElementById('sbomPrompt').style.display = stats.ready ? 'none' : 'block';
  } catch { toast('Failed to load SBOM stats', 'error'); }
  try {
    const data  = await api('/sbom?limit=200');
    const items = data.items || [];
    setValue('sbomCount', `${data.total || 0} components`);
    const tb = document.getElementById('sbomBody');
    if (!items.length) { tb.innerHTML = '<tr><td colspan="5" class="empty-row">No components yet — click ⚙ Generate SBOM.</td></tr>'; return; }
    tb.innerHTML = items.map(c => `<tr>
      <td><strong>${esc(c.component_name)}</strong></td>
      <td style="color:var(--text-secondary)">${esc(c.version)}</td>
      <td><span class="badge badge-unknown">${esc(c.type)}</span></td>
      <td style="color:var(--text-muted);font-size:11px">${esc(c.purl) || '—'}</td>
      <td><button class="btn-detail" onclick="filterBySeverity_pkg('${esc(c.component_name)}')">CVEs</button></td>
    </tr>`).join('');
  } catch {}
}

async function generateSbom() {
  const btn = document.getElementById('btnGenerateSbom');
  if (btn) { btn.disabled = true; btn.textContent = '⟳ Generating...'; }
  showOverlay('Generating CycloneDX SBOM...');
  try {
    const path = getTargetPath();
    const res  = await api(`/sbom/generate?target_path=${encodeURIComponent(path)}`, { method:'POST' });
    hideOverlay();
    if (res.status === 'success') { toast(`SBOM generated — ${res.components} components`, 'success'); loadSbomPage(); }
    else toast(res.message || 'Failed', 'error');
  } catch (e) { hideOverlay(); toast(`SBOM error: ${e.message}`, 'error'); }
  finally { if (btn) { btn.disabled = false; btn.textContent = '⚙ Generate SBOM'; } }
}
function downloadSbomJson() { window.open(`${API_BASE}/sbom/export/json?target_path=${encodeURIComponent(getTargetPath())}`, '_blank'); }
function downloadSbomCsv()  { window.open(`${API_BASE}/sbom/export/csv`, '_blank'); }

/* ── Reports ──────────────────────────────────────────── */
async function loadReports() {
  const tb = document.getElementById('reportsBody');
  if (tb) tb.innerHTML = '<tr><td colspan="4" class="empty-row">Loading...</td></tr>';
  try {
    const data = await api('/reports');
    const reps = data.reports || [];
    if (!reps.length) { tb.innerHTML = '<tr><td colspan="4" class="empty-row">No reports yet.</td></tr>'; return; }
    tb.innerHTML = reps.map(r => `<tr>
      <td><span class="badge badge-unknown">${esc(r.scanner)}</span></td>
      <td style="font-family:var(--font-mono);font-size:11px">${esc(r.filename)}</td>
      <td style="color:var(--text-muted)">${r.size_kb} KB</td>
      <td style="color:var(--text-muted)">${fmtDate(r.modified)}</td>
    </tr>`).join('');
  } catch { tb.innerHTML = '<tr><td colspan="4" class="empty-row log-error">Failed.</td></tr>'; }
}

/* ── History ──────────────────────────────────────────── */
async function loadHistory() {
  const tb = document.getElementById('historyBody');
  if (tb) tb.innerHTML = '<tr><td colspan="5" class="empty-row">Loading...</td></tr>';
  try {
    const items = await api('/scan-history');
    if (!(items || []).length) { tb.innerHTML = '<tr><td colspan="5" class="empty-row">No scan history yet.</td></tr>'; }
    else tb.innerHTML = (items || []).map(h => `<tr>
      <td>${esc(h.scanner)}</td>
      <td style="color:var(--text-secondary)">${fmtDate(h.scan_date)}</td>
      <td style="color:var(--accent-blue)">${h.vulnerabilities_found}</td>
      <td style="color:var(--text-muted)">${h.duration}s</td>
      <td><span class="badge badge-${h.status === 'success' ? 'low' : 'high'}">${h.status}</span></td>
    </tr>`).join('');
    renderHistoryChart(items || []);
  } catch { tb.innerHTML = '<tr><td colspan="5" class="empty-row log-error">Failed.</td></tr>'; }
}

function renderHistoryChart(items) {
  const ctx = document.getElementById('chartHistory');
  if (!ctx) return;
  if (chartHistory) chartHistory.destroy();
  const r = [...items].reverse().slice(-20);
  chartHistory = new Chart(ctx, {
    type: 'line',
    data: { labels: r.map(h => fmtShort(h.scan_date)),
      datasets: [{ label:'Vulns', data: r.map(h => h.vulnerabilities_found),
        borderColor:'#0ea5e9', backgroundColor:'#0ea5e922', tension:0.4, fill:true, pointRadius:4, pointBackgroundColor:'#0ea5e9' }] },
    options: { responsive:true, maintainAspectRatio:false, plugins:{ legend:{display:false} },
      scales: { x:{ticks:{color:'#6b8aaa',font:{family:'JetBrains Mono',size:10}},grid:{color:'#1e2d4233'}},
                y:{ticks:{color:'#6b8aaa',font:{family:'JetBrains Mono',size:10}},grid:{color:'#1e2d4233'}} } },
  });
}

/* ── Compliance ───────────────────────────────────────── */
async function loadCompliance() {
  const grid = document.getElementById('complianceGrid');
  if (grid) grid.innerHTML = '<div style="grid-column:1/-1;padding:40px;text-align:center;color:var(--text-muted)">Mapping vulnerabilities to OWASP Top 10...</div>';
  try {
    const data = await api('/compliance');
    const cats = data.categories || [];
    if (!cats.length) { grid.innerHTML = '<div style="grid-column:1/-1;padding:40px;text-align:center;color:var(--text-muted)">No data — run a scan first.</div>'; return; }
    grid.innerHTML = cats.map(cat => {
      const sevChips = Object.entries(cat.severity_breakdown || {}).map(([sev, n]) =>
        `<span class="compliance-sev-chip badge-${sev}">${sev}: ${n}</span>`).join('');
      const topCves = (cat.top_cves || []).slice(0, 3).map(c =>
        `<div class="compliance-cve-row"><span class="compliance-cve-id">${esc(c.vulnerability_id)}</span><span class="badge badge-${c.severity}" style="font-size:9px">${c.severity}</span></div>`
      ).join('');
      return `<div class="compliance-card">
        <div style="height:3px;background:${cat.color}"></div>
        <div class="compliance-card-header">
          <div class="compliance-cat-name">${esc(cat.category)}</div>
          <div><span class="compliance-count" style="color:${cat.color}">${cat.count}</span><span class="compliance-pct"> (${cat.percentage}%)</span></div>
        </div>
        <div class="compliance-card-body"><div class="compliance-sev-row">${sevChips}</div><div class="compliance-cves">${topCves}</div></div>
      </div>`;
    }).join('');
    const ctx = document.getElementById('chartCompliance');
    if (ctx) {
      if (chartCompliance) chartCompliance.destroy();
      chartCompliance = new Chart(ctx, { type:'bar',
        data: { labels: cats.map(c => c.category.split(' ').slice(0,2).join(' ')),
          datasets:[{ label:'Vulnerabilities', data: cats.map(c=>c.count),
            backgroundColor: cats.map(c=>c.color+'99'), borderColor: cats.map(c=>c.color), borderWidth:1, borderRadius:4 }] },
        options: { responsive:true, maintainAspectRatio:false, plugins:{legend:{display:false}},
          scales: { x:{ticks:{color:'#6b8aaa',font:{family:'JetBrains Mono',size:9}},grid:{color:'#1e2d4233'}},
                    y:{ticks:{color:'#6b8aaa',font:{family:'JetBrains Mono',size:9}},grid:{color:'#1e2d4233'}} } } });
    }
  } catch (e) {
    grid.innerHTML = `<div style="grid-column:1/-1;padding:40px;text-align:center;color:var(--sev-critical)">Failed: ${e.message}</div>`;
  }
}

/* ── Dedup & Clear ────────────────────────────────────── */
async function runDedup() {
  if (!confirm('Remove duplicate vulnerabilities from the database?')) return;
  showOverlay('Removing duplicates...');
  try {
    const res = await api('/vulnerabilities/dedup', { method:'POST' });
    hideOverlay();
    toast(`Removed ${res.rows_removed} duplicate rows (${res.duplicate_groups_found} groups)`, 'success');
    refreshDashboard();
  } catch (e) { hideOverlay(); toast(`Dedup failed: ${e.message}`, 'error'); }
}

async function clearVulnerabilities() {
  if (!confirm('Clear ALL vulnerabilities from the database?')) return;
  try {
    await api('/vulnerabilities/clear', { method:'DELETE' });
    toast('Cleared', 'success');
    loadVulnerabilities();
    refreshDashboard();
  } catch { toast('Failed', 'error'); }
}

/* ── CSV / PDF ────────────────────────────────────────── */
async function exportCSV() {
  try {
    const data  = await api('/vulnerabilities?limit=2000');
    const items = data.items || [];
    if (!items.length) { toast('No data', 'info'); return; }
    const h    = ['package_name','current_version','vulnerability_id','severity','fixed_version','scanner','cvss_score','description'];
    const rows = items.map(v => h.map(k => `"${String(v[k]||'').replace(/"/g,'""')}"`).join(','));
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([[h.join(','), ...rows].join('\n')], { type:'text/csv' }));
    a.download = `vulnerabilities_${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
    toast('CSV exported', 'success');
  } catch { toast('Export failed', 'error'); }
}

function downloadPDF() {
  toast('Generating PDF report...', 'info');
  window.open(`${API_BASE}/report/pdf`, '_blank');
}

/* ── Pagination ───────────────────────────────────────── */
function renderPagination(total, pageSize, current, cid, onPage) {
  const el = document.getElementById(cid);
  if (!el) return;
  const pages = Math.ceil(total / pageSize);
  if (pages <= 1) { el.innerHTML = ''; return; }
  let h = '';
  const s = Math.max(1, current-2), e = Math.min(pages, current+2);
  if (current > 1)    h += `<button class="page-btn" onclick="(${onPage.toString()})(${current-1})">‹</button>`;
  for (let p=s; p<=e; p++) h += `<button class="page-btn${p===current?' active':''}" onclick="(${onPage.toString()})(${p})">${p}</button>`;
  if (current < pages) h += `<button class="page-btn" onclick="(${onPage.toString()})(${current+1})">›</button>`;
  el.innerHTML = h;
}

/* ── Toast / Overlay / Log ────────────────────────────── */
function toast(msg, type='info', ms=4500) {
  const c  = document.getElementById('toastContainer');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.innerHTML = `<span>${{success:'✓',error:'✗',info:'ℹ'}[type]||'ℹ'}</span><span>${esc(msg)}</span>`;
  c.appendChild(el);
  setTimeout(() => { el.style.opacity='0'; el.style.transition='opacity 0.3s'; setTimeout(()=>el.remove(),300); }, ms);
}
function showOverlay(msg) { document.getElementById('scanLabel').textContent=msg; document.getElementById('scanOverlay').classList.add('active'); }
function hideOverlay()    { document.getElementById('scanOverlay').classList.remove('active'); }
function logLine(html) { const l=document.getElementById('scanLog'); if(!l)return; l.innerHTML+='\n'+html; l.scrollTop=l.scrollHeight; }

/* ── Utils ────────────────────────────────────────────── */
function esc(s) { return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
function fmtDate(iso)  { try { return new Date(iso).toLocaleString(); }  catch { return iso||'—'; } }
function fmtShort(iso) { try { const d=new Date(iso); return `${d.getMonth()+1}/${d.getDate()} ${d.getHours()}:${String(d.getMinutes()).padStart(2,'0')}`; } catch { return ''; } }
function cvssSpan(s)   { const v=parseFloat(s); const c=v>=9?'var(--sev-critical)':v>=7?'var(--sev-high)':v>=4?'var(--sev-medium)':'var(--sev-low)'; return `<span style="color:${c};font-weight:600">${v.toFixed(1)}</span>`; }

/* ── Init ─────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  checkConnection();
  refreshDashboard();
  setInterval(checkConnection, 30000);
  setInterval(() => {
    checkConnection();
    if (document.querySelector('.page.active')?.id === 'page-dashboard') refreshDashboard();
  }, 5*60*1000);
});

/* ═══════════════════════════════════════════════════════
   INTELLIGENCE FEATURES
   1. MITRE ATT&CK Mapping
   2. One-Click Fix Script
   3. Remediation Tracking
   ═══════════════════════════════════════════════════════ */

/* ── 1. MITRE ATT&CK Mapping ─────────────────────────── */
async function loadMitre() {
  const grid = document.getElementById('mitreTacticGrid');
  if (grid) grid.innerHTML = '<div style="grid-column:1/-1;padding:40px;text-align:center;color:var(--text-muted)">Mapping CVEs to MITRE ATT&CK...</div>';

  try {
    const data = await api('/mitre');

    if (data.status === 'no_data') {
      if (grid) grid.innerHTML = '<div style="grid-column:1/-1;padding:40px;text-align:center;color:var(--text-muted)">No data — run a scan first.</div>';
      return;
    }

    const tactics = data.tactics || [];
    if (!tactics.length) {
      if (grid) grid.innerHTML = '<div style="grid-column:1/-1;padding:40px;text-align:center;color:var(--text-muted)">No tactic data yet.</div>';
      return;
    }

    // ── Render tactic cards — identical structure to loadCompliance ──────────
    grid.innerHTML = tactics.map(t => {
      // Severity breakdown chips — same as compliance-sev-chip
      const sevChips = Object.entries(t.severity_breakdown || {}).map(([sev, n]) =>
        `<span class="compliance-sev-chip badge-${sev}">${sev}: ${n}</span>`
      ).join('');

      // Top CVEs — same as compliance-cve-row
      const topCves = (t.top_cves || []).slice(0, 3).map(c => {
        const cveId  = c.vulnerability_id || c.id || '';
        const cveSev = c.severity || 'unknown';
        return `<div class="compliance-cve-row">
          <span class="compliance-cve-id">${esc(cveId)}</span>
          <span class="badge badge-${cveSev}" style="font-size:9px">${cveSev}</span>
        </div>`;
      }).join('');

      // Technique pills — extra info below CVEs, unique to ATT&CK
      const techPills = (t.techniques || []).slice(0, 3).map(tech => {
        const parts  = (tech.id_name || '').split(' ');
        const tid    = parts[0];
        const tname  = parts.slice(1).join(' ');
        return `<div style="display:flex;align-items:center;gap:6px;padding:3px 0;border-bottom:1px solid var(--border-subtle)">
          <span style="color:var(--accent);font-family:var(--font-mono);font-size:10px;flex-shrink:0;min-width:44px">${esc(tid)}</span>
          <span style="color:var(--text-secondary);font-size:10px;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(tname)}</span>
          <span style="color:var(--text-muted);font-family:var(--font-mono);font-size:10px">${tech.count}</span>
        </div>`;
      }).join('');

      return `<div class="compliance-card">
        <div style="height:3px;background:${t.color}"></div>
        <div class="compliance-card-header">
          <div class="compliance-cat-name">${esc(t.tactic)}</div>
          <div>
            <span class="compliance-count" style="color:${t.color}">${t.count}</span>
            <span class="compliance-pct"> (${t.percentage || 0}%)</span>
          </div>
        </div>
        <div class="compliance-card-body">
          <div class="compliance-sev-row">${sevChips}</div>
          <div class="compliance-cves">${topCves}</div>
          ${techPills ? `<div style="margin-top:8px">${techPills}</div>` : ''}
        </div>
      </div>`;
    }).join('');

    // ── ATT&CK Coverage chart — identical to OWASP Coverage chart ───────────
    const ctx = document.getElementById('chartMitre');
    if (ctx) {
      if (chartMitre) chartMitre.destroy();
      chartMitre = new Chart(ctx, {
        type: 'bar',
        data: {
          labels: tactics.map(t => t.tactic.split(' ').slice(0, 2).join(' ')),
          datasets: [{
            label: 'CVEs mapped',
            data:  tactics.map(t => t.count),
            backgroundColor: tactics.map(t => t.color + '99'),
            borderColor:     tactics.map(t => t.color),
            borderWidth: 1, borderRadius: 4,
          }],
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { ticks: { color:'#6b8aaa', font:{ family:'JetBrains Mono', size:9 } }, grid: { color:'#1e2d4233' } },
            y: { ticks: { color:'#6b8aaa', font:{ family:'JetBrains Mono', size:9 } }, grid: { color:'#1e2d4233' } },
          },
        },
      });
    }

  } catch (e) {
    if (grid) grid.innerHTML = `<div style="grid-column:1/-1;padding:40px;text-align:center;color:var(--sev-critical)">Error: ${e.message}</div>`;
  }
}

/* ── 2. One-Click Fix Script ─────────────────────────────────────────────── */

async function loadFixScript() {
  const pre = document.getElementById('fixScriptContent');
  const tb  = document.getElementById('fixBreakdownBody');
  if (pre) pre.textContent = 'Generating script...';
  if (tb)  tb.innerHTML    = '<tr><td colspan="5" class="empty-row">Loading...</td></tr>';

  try {
    // Backend GET /fix-script returns:
    // { status, total, fixable, no_fix, critical, packages: [{package, current_version, best_fix, worst_severity, total_cves, fixable}], script }
    const data = await api('/fix-script');

    if (data.status === 'no_data') {
      if (pre) pre.textContent = data.packages?.[0]?.script || '# No vulnerabilities found — run a scan first.';
      if (tb)  tb.innerHTML    = '<tr><td colspan="5" class="empty-row">No vulnerability data. Run a scan first.</td></tr>';
      setValue('fixTotal', 0); setValue('fixFixable', 0); setValue('fixNoFix', 0); setValue('fixCritical', 0);
      return;
    }

    // Populate stat counters
    setValue('fixTotal',    data.total    || 0);
    setValue('fixFixable',  data.fixable  || 0);
    setValue('fixNoFix',    data.no_fix   || 0);
    setValue('fixCritical', data.critical || 0);

    // Script preview
    if (pre) pre.textContent = data.script || '# No script generated';

    // Package breakdown table
    const items = data.packages || [];
    setValue('fixPlanCount', `${items.length} packages`);
    if (!items.length) {
      if (tb) tb.innerHTML = '<tr><td colspan="5" class="empty-row">No packages found.</td></tr>';
    } else {
      tb.innerHTML = items.map(p => `<tr>
        <td><strong>${esc(p.package)}</strong></td>
        <td style="color:var(--text-secondary);font-family:var(--font-mono);font-size:11px">${esc(p.current_version)}</td>
        <td style="color:${p.best_fix ? 'var(--accent-teal)' : 'var(--text-muted)'}">
          ${p.best_fix ? esc(p.best_fix) : '<em style="color:var(--text-muted)">No fix published yet</em>'}
        </td>
        <td style="color:var(--accent);font-weight:600">${p.total_cves}</td>
        <td><span class="badge badge-${p.worst_severity}">${p.worst_severity}</span></td>
      </tr>`).join('');
    }
  } catch (e) {
    if (pre) pre.textContent = `# Error loading fix script: ${e.message}`;
    if (tb)  tb.innerHTML    = `<tr><td colspan="5" class="empty-row log-error">Failed to load: ${e.message}</td></tr>`;
  }
}

function downloadFixScript() {
  window.open(`${API_BASE}/fix-script/download`, '_blank');
  toast('Downloading fix script...', 'info');
}

function _setFixBtns(disabled) {
  ['btnExecute','btnDryRun','btnVerify','btnRescan'].forEach(id => {
    const b = document.getElementById(id);
    if (b) b.disabled = disabled;
  });
}

async function executeFixes(dryRun = false) {
  const path = (document.getElementById('fixTargetPath')?.value || '').trim();
  if (!path) {
    toast('Enter the project path first (above the buttons)', 'error');
    document.getElementById('fixTargetPath')?.focus();
    return;
  }

  _setFixBtns(true);
  const card = document.getElementById('fixResultCard');
  const title = document.getElementById('fixResultTitle');
  const summary = document.getElementById('fixResultSummary');
  const chips = document.getElementById('fixResultCards');
  const log = document.getElementById('fixExecutionLog');

  if (card) card.style.display = 'block';
  if (title) title.textContent = dryRun ? 'Dry Run Preview' : 'Executing Fixes...';
  if (chips) chips.innerHTML = '<span style="color:var(--text-muted);font-size:12px">Running...</span>';
  if (log) log.textContent = dryRun ? 'Simulating...' : 'Installing packages...';

  showOverlay(dryRun ? 'Previewing fixes...' : 'Executing fixes — do not close...');

  try {
    const res = await api(
      `/fix-script/execute?target_path=${encodeURIComponent(path)}&dry_run=${dryRun}`,
      { method: 'POST' }
    );
    hideOverlay();

    if (res.status === 'error' || res.status === 'no_fixes') {
      toast(res.message || 'No fixes to apply', 'info');
      if (log) log.textContent = res.message || 'No fixable packages found.';
      _setFixBtns(false);
      return;
    }

    // Update title and summary
    if (title) title.textContent = dryRun ? 'Dry Run Results' : 'Execution Results';
    if (summary) {
      summary.textContent = dryRun
        ? `${res.total} packages previewed`
        : `${res.succeeded} fixed · ${res.failed} failed · ${res.skipped} already fixed`;
      summary.style.color = res.failed > 0 ? 'var(--sev-critical)' : 'var(--accent-teal)';
    }

    // Per-package chips
    if (chips) {
      chips.innerHTML = (res.results || []).map(r => {
        let cls = 'fix-chip-skipped', icon = '—', detail = r.version_before || '';
        if (r.dry_run) {
          cls = 'fix-chip-dryrun'; icon = '◎';
          detail = `→ ${r.target_version}`;
        } else if (r.already_fixed) {
          cls = 'fix-chip-skipped'; icon = '✓';
          detail = `already at ${r.version_after}`;
        } else if (r.success) {
          cls = 'fix-chip-success'; icon = '✓';
          detail = `${r.version_before || '?'} → ${r.version_after || r.target_version}`;
        } else {
          cls = 'fix-chip-failed'; icon = '✗';
          detail = r.error ? r.error.slice(0, 60) : 'failed';
        }
        return `<div class="fix-result-chip ${cls}" title="${esc(r.error || '')}">
          <span>${icon}</span>
          <span><strong>${esc(r.package)}</strong> ${esc(detail)}</span>
        </div>`;
      }).join('');
    }

    // Full log
    if (log) log.textContent = res.log || '';

    // Toast
    if (dryRun) {
      toast(`Dry run: ${res.total} packages would be processed`, 'info');
    } else if (res.failed === 0) {
      toast(`All ${res.succeeded} packages fixed successfully!`, 'success');
    } else {
      toast(`${res.succeeded} fixed, ${res.failed} failed — see log below`, 'info');
    }

    // Auto-refresh tracking if not dry run
    if (!dryRun) {
      refreshDashboard();
      // Show rescan button so user can verify changes took effect
      const btnRescan = document.getElementById('btnRescan');
      if (btnRescan) btnRescan.style.display = '';
    }

  } catch (e) {
    hideOverlay();
    toast(`Execution failed: ${e.message}`, 'error');
    if (log) log.textContent = `Error: ${e.message}`;
  } finally {
    _setFixBtns(false);
  }
}

async function verifyFixes() {
  const path = (document.getElementById('fixTargetPath')?.value || '').trim();
  if (!path) {
    toast('Enter the project path first', 'error');
    document.getElementById('fixTargetPath')?.focus();
    return;
  }

  _setFixBtns(true);
  showOverlay('Checking installed versions...');

  const card    = document.getElementById('fixResultCard');
  const title   = document.getElementById('fixResultTitle');
  const summary = document.getElementById('fixResultSummary');
  const chips   = document.getElementById('fixResultCards');
  const log     = document.getElementById('fixExecutionLog');

  if (card)  card.style.display = 'block';
  if (title) title.textContent  = 'Verification Results';
  if (chips) chips.innerHTML    = '<span style="color:var(--text-muted);font-size:12px">Checking...</span>';
  if (log)   log.textContent    = 'Checking installed versions...';

  try {
    const res = await api(
      `/fix-script/verify?target_path=${encodeURIComponent(path)}`,
      { method: 'POST' }
    );
    hideOverlay();

    if (res.status === 'error') {
      toast(res.message, 'error');
      _setFixBtns(false);
      return;
    }

    if (summary) {
      summary.textContent = `${res.verified_fixed} verified fixed · ${res.still_vulnerable} still vulnerable`;
      summary.style.color = res.still_vulnerable === 0 ? 'var(--accent-teal)' : 'var(--sev-medium)';
    }

    if (chips) {
      chips.innerHTML = (res.results || []).map(r => {
        let cls, icon, detail;
        if (!r.has_fix_available) {
          cls = 'fix-chip-skipped'; icon = '—';
          detail = `${r.installed_version || 'unknown'} (no fix available)`;
        } else if (r.is_fixed) {
          cls = 'fix-chip-success'; icon = '✓';
          detail = `${r.installed_version} ≥ ${r.required_version}`;
        } else {
          cls = 'fix-chip-failed'; icon = '✗';
          detail = `${r.installed_version || 'not installed'} < ${r.required_version}`;
        }
        return `<div class="fix-result-chip ${cls}">
          <span>${icon}</span>
          <span><strong>${esc(r.package)}</strong> ${esc(detail)}</span>
        </div>`;
      }).join('');
    }

    // Log
    const logLines = [
      `Verification — ${res.target}`,
      `pip: ${res.pip_bin}`,
      `─────────────────────────────────────────`,
      ...(res.results || []).map(r => {
        if (!r.has_fix_available) return `—  ${r.package}: no fix available`;
        if (r.is_fixed)  return `✓  ${r.package}: ${r.installed_version} >= ${r.required_version}`;
        return `✗  ${r.package}: ${r.installed_version || 'not installed'} < ${r.required_version} (need upgrade)`;
      }),
      `─────────────────────────────────────────`,
      `${res.verified_fixed} fixed · ${res.still_vulnerable} still vulnerable`,
    ];
    if (log) log.textContent = logLines.join('\n');

    if (res.still_vulnerable === 0) {
      toast('All packages verified — no vulnerabilities remaining!', 'success');
    } else {
      toast(`${res.still_vulnerable} package(s) still need fixing`, 'info');
    }

    // Refresh tracking table if visible
    if (document.getElementById('page-tracking')?.classList.contains('active')) {
      loadTracking();
    }

  } catch (e) {
    hideOverlay();
    toast(`Verify failed: ${e.message}`, 'error');
    if (log) log.textContent = `Error: ${e.message}`;
  } finally {
    _setFixBtns(false);
  }
}



/* ── 2b. Rescan After Fix ────────────────────────────────────────────────── */
async function rescanAfterFix() {
  const path = (document.getElementById('fixTargetPath')?.value || '').trim();
  if (!path) {
    toast('Enter the project path first', 'error');
    document.getElementById('fixTargetPath')?.focus();
    return;
  }

  const btn = document.getElementById('btnRescan');
  if (btn) { btn.disabled = true; btn.textContent = 'Checking…'; }

  const log   = document.getElementById('fixExecutionLog');
  const title = document.getElementById('fixResultTitle');
  const summ  = document.getElementById('fixResultSummary');
  const chips = document.getElementById('fixResultCards');
  const card  = document.getElementById('fixResultCard');

  if (card)  card.style.display = 'block';
  if (title) title.textContent  = 'Verifying Fixes…';
  if (chips) chips.innerHTML    = '<span style="color:var(--text-muted);font-size:12px">Checking installed versions…</span>';
  if (log)   log.textContent    = 'Comparing installed versions against required fix versions…';

  showOverlay('Verifying installed versions…');

  try {
    const res = await api(
      `/fix-script/rescan?target_path=${encodeURIComponent(path)}`,
      { method: 'POST' }
    );
    hideOverlay();

    const remaining  = res.unique_cves_remaining ?? '?';
    const fixedCount = (res.confirmed_fixed || []).length;
    const stillVuln  = (res.still_vulnerable || []).length;

    if (title) title.textContent = 'Verification Complete (read-only — no data changed)';
    if (summ) {
      summ.textContent = `${remaining} unique CVEs in DB · ${fixedCount} packages confirmed fixed · ${stillVuln} still need fixing`;
      summ.style.color = stillVuln === 0 ? 'var(--accent-teal)' : 'var(--sev-medium)';
    }

    if (chips) {
      const fixedChips = (res.confirmed_fixed || []).map(p =>
        `<div class="fix-result-chip fix-chip-success"><span>✓</span><span>${esc(p)}</span></div>`
      ).join('');
      const vulnChips = (res.still_vulnerable || []).map(p =>
        `<div class="fix-result-chip fix-chip-failed"><span>✗</span><span><strong>${esc(p.package)}</strong> — ${esc(p.installed || '')} ${p.required ? '→ needs ' + esc(p.required) : esc(p.reason || '')}</span></div>`
      ).join('');
      const scannerInfo = Object.entries(res.scanner_row_counts || {}).map(([s, n]) =>
        `<div style="font-size:11px;color:var(--text-muted);margin-top:4px">${esc(s)}: ${n} rows in DB</div>`
      ).join('');
      chips.innerHTML = fixedChips + vulnChips + scannerInfo;
    }

    if (log) {
      const lines = [`Verification target: ${res.target}`, `pip used: ${res.pip_bin}`, ''];
      if (res.confirmed_fixed?.length) {
        lines.push('Confirmed fixed (installed version >= required fix):');
        res.confirmed_fixed.forEach(p => lines.push(`  ✓ ${p}`));
        lines.push('');
      }
      if (res.still_vulnerable?.length) {
        lines.push('Still vulnerable:');
        res.still_vulnerable.forEach(p => {
          const detail = p.installed ? `${p.installed} < ${p.required}` : (p.reason || '');
          lines.push(`  ✗ ${p.package}: ${detail}`);
        });
        lines.push('');
      }
      lines.push(`Unique CVEs remaining in DB: ${remaining}`);
      lines.push(`Packages still vulnerable: ${res.packages_still_vuln}`);
      lines.push('');
      lines.push('Scanner row counts (raw, includes cross-scanner duplicates):');
      Object.entries(res.scanner_row_counts || {}).forEach(([s, n]) => lines.push(`  ${s}: ${n}`));
      lines.push('');
      lines.push(res.note || '');
      log.textContent = lines.join('\n');
    }

    if (stillVuln === 0) {
      toast('All packages verified fixed!', 'success');
    } else {
      toast(`${fixedCount} fixed · ${stillVuln} still need fixing`, 'info');
    }

  } catch (e) {
    hideOverlay();
    toast(`Verify failed: ${e.message}`, 'error');
    if (log) log.textContent = `Error: ${e.message}`;
  } finally {
    if (btn) { btn.disabled = false; btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg> Rescan After Fix'; }
  }
}


/* ── 3. Remediation Tracking ──────────────────────────── */
async function loadTracking() {
  const tb = document.getElementById('trackingBody');
  if (tb) tb.innerHTML = '<tr><td colspan="7" class="empty-row">Loading...</td></tr>';

  try {
    // Backend GET /tracking returns:
    // { status, total, fixed, in_progress, accepted, open, pct_done,
    //   items: [{ package, version, vuln_count, worst_severity, fix_available, risk_score, status, notes, updated }] }
    const data = await api('/tracking');

    // Progress bar
    const pct  = data.pct_done || 0;
    const fill = document.getElementById('trackProgressFill');
    const lbl  = document.getElementById('trackPctLabel');
    const cnt  = document.getElementById('trackFixedCount');
    if (fill) fill.style.width = `${pct}%`;
    if (lbl)  lbl.textContent  = `${Math.round(pct)}%`;
    if (cnt)  cnt.textContent  = `${(data.fixed||0) + (data.accepted||0)} / ${data.total||0} resolved`;
    setValue('trackCount', `${data.total||0} packages`);

    if (!data.items?.length) {
      if (tb) tb.innerHTML = '<tr><td colspan="7" class="empty-row">No packages found. Run a scan first.</td></tr>';
      return;
    }

    // Status colour mapping
    const STATUS_COLOR = {
      'open':        'var(--text-muted)',
      'in-progress': 'var(--accent)',
      'fixed':       'var(--sev-low)',
      'accepted':    'var(--sev-medium)',
    };

    tb.innerHTML = data.items.map(item => {
      const pkg      = item.package;
      const safePkg  = esc(pkg);
      const selColor = STATUS_COLOR[item.status] || 'var(--text-muted)';
      const statusOpts = [
        { v: 'open',        l: 'Open' },
        { v: 'in-progress', l: 'In Progress' },
        { v: 'fixed',       l: 'Fixed ✓' },
        { v: 'accepted',    l: 'Accepted Risk' },
      ].map(o => `<option value="${o.v}" ${item.status===o.v?'selected':''}>${o.l}</option>`).join('');

      const fixCell = item.fix_available
        ? `<span style="color:var(--accent-teal);font-family:var(--font-mono);font-size:11px">${esc(item.fix_available)}</span>`
        : `<span style="color:var(--text-muted)">None yet</span>`;

      return `<tr id="trk-${safePkg}">
        <td><strong>${safePkg}</strong></td>
        <td style="color:var(--text-secondary);font-family:var(--font-mono);font-size:11px">${esc(item.version)}</td>
        <td style="color:var(--accent);font-weight:600">${item.vuln_count}</td>
        <td><span class="badge badge-${item.worst_severity}">${item.worst_severity}</span></td>
        <td>${fixCell}</td>
        <td>
          <select class="track-status-select" style="color:${selColor}"
            onchange="updateTrackingStatus('${safePkg}', this.value)">
            ${statusOpts}
          </select>
        </td>
        <td>
          <input class="track-notes-input" type="text"
            placeholder="Add a note..."
            value="${esc(item.notes)}"
            onblur="updateTrackingNotes('${safePkg}', this.value)"
            onkeydown="if(event.key==='Enter'){this.blur()}"/>
        </td>
      </tr>`;
    }).join('');

  } catch (e) {
    if (tb) tb.innerHTML = `<tr><td colspan="7" class="empty-row log-error">Failed: ${e.message}</td></tr>`;
  }
}

async function updateTrackingStatus(pkg, status) {
  // Update the select colour immediately for feedback
  const row = document.getElementById(`trk-${pkg}`);
  const STATUS_COLOR = {'open':'var(--text-muted)','in-progress':'var(--accent)','fixed':'var(--sev-low)','accepted':'var(--sev-medium)'};
  if (row) {
    const sel = row.querySelector('.track-status-select');
    if (sel) sel.style.color = STATUS_COLOR[status] || 'var(--text-muted)';
  }
  try {
    // Backend expects: POST /tracking/update?package=X&status=Y
    await api(`/tracking/update?package=${encodeURIComponent(pkg)}&status=${encodeURIComponent(status)}`, { method: 'POST' });
    toast(`${pkg} → ${status}`, 'success', 2000);
    // Refresh progress bar
    const data = await api('/tracking');
    const pct  = data.pct_done || 0;
    const fill = document.getElementById('trackProgressFill');
    const lbl  = document.getElementById('trackPctLabel');
    const cnt  = document.getElementById('trackFixedCount');
    if (fill) fill.style.width = `${pct}%`;
    if (lbl)  lbl.textContent  = `${Math.round(pct)}%`;
    if (cnt)  cnt.textContent  = `${(data.fixed||0)+(data.accepted||0)} / ${data.total||0} resolved`;
  } catch (e) {
    toast(`Failed to update: ${e.message}`, 'error');
  }
}

async function updateTrackingNotes(pkg, notes) {
  try {
    // Get current status from the row's select element to avoid extra API call
    const row    = document.getElementById(`trk-${pkg}`);
    const sel    = row?.querySelector('.track-status-select');
    const status = sel?.value || 'open';
    await api(`/tracking/update?package=${encodeURIComponent(pkg)}&status=${encodeURIComponent(status)}&notes=${encodeURIComponent(notes)}`, { method: 'POST' });
    toast(`Note saved`, 'success', 1800);
  } catch (e) {
    toast(`Failed to save note: ${e.message}`, 'error');
  }
}

async function exportTrackingCSV() {
  window.open(`${API_BASE}/tracking/export/csv`, '_blank');
  toast('Exporting tracking CSV...', 'info');
}

/* ── Wire new pages into navigate() ─────────────────── */
const _coreNavigate = navigate;
window.navigate = function(page) {
  const extra = {
    mitre:       loadMitre,
    'fix-script': loadFixScript,
    tracking:    loadTracking,
  };
  if (extra[page]) {
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    const pageEl = document.getElementById(`page-${page}`);
    const navEl  = document.querySelector(`[data-page="${page}"]`);
    if (pageEl) pageEl.classList.add('active');
    if (navEl)  navEl.classList.add('active');
    extra[page]();
  } else {
    _coreNavigate(page);
  }
};
