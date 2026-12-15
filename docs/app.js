// docs/app.js
'use strict';

const BADGES_BASE =
  'https://raw.githubusercontent.com/conduktor/image-security-dashboard/badges';
const CATALOG_URL = 'https://cdn-conduktor-io.s3.eu-west-1.amazonaws.com/catalog/catalog.json';
const STALE_MS = 25 * 60 * 60 * 1000; // 25 hours

// Map catalog product keys → display config
const PRODUCT_CONFIG = [
  { key: 'gateway',               imageKey: 'gateway',                dockerImage: 'conduktor/conduktor-gateway',               label: 'conduktor/conduktor-gateway' },
  { key: 'console',               imageKey: 'console',                dockerImage: 'conduktor/conduktor-console',               label: 'conduktor/conduktor-console' },
  { key: 'console',               imageKey: 'cortex',                 dockerImage: 'conduktor/conduktor-console-cortex',        label: 'conduktor/conduktor-console-cortex' },
  { key: 'schema-registry-proxy', imageKey: 'schema-registry-proxy',  dockerImage: 'conduktor/conduktor-schema-registry-proxy', label: 'conduktor/conduktor-schema-registry-proxy' },
];

// --- CVE normalisation ---

function normaliseTrivy(trivy) {
  const findings = [];
  for (const result of (trivy.Results || [])) {
    for (const v of (result.Vulnerabilities || [])) {
      findings.push({
        id:        v.VulnerabilityID || '',
        url:       v.PrimaryURL || '',
        sev:       (v.Severity || '').toUpperCase(),
        pkg:       v.PkgName || '',
        installed: v.InstalledVersion || '',
        fixed:     v.FixedVersion || '',
      });
    }
  }
  return findings;
}

function normaliseGrype(grype) {
  return (grype.matches || []).map(m => ({
    id:        m.vulnerability?.id || '',
    url:       m.vulnerability?.dataSource || '',
    sev:       (m.vulnerability?.severity || '').toUpperCase(),
    pkg:       m.artifact?.name || '',
    installed: m.artifact?.version || '',
    fixed:     (m.vulnerability?.fix?.versions || []).join(', '),
  }));
}

function countsBySev(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (counts[f.sev] !== undefined) counts[f.sev]++;
  }
  return counts;
}

function worstCounts(trivyCounts, grypeCounts) {
  return {
    CRITICAL: Math.max(trivyCounts.CRITICAL, grypeCounts.CRITICAL),
    HIGH:     Math.max(trivyCounts.HIGH,     grypeCounts.HIGH),
    MEDIUM:   Math.max(trivyCounts.MEDIUM,   grypeCounts.MEDIUM),
    LOW:      Math.max(trivyCounts.LOW,      grypeCounts.LOW),
  };
}

// Deduplicate: same CVE id — keep highest severity
function dedupeFindings(trivy, grype) {
  const map = new Map();
  for (const f of [...trivy, ...grype]) {
    if (!map.has(f.id) || sevRank(f.sev) < sevRank(map.get(f.id).sev)) {
      map.set(f.id, f);
    }
  }
  return [...map.values()].sort((a, b) => sevRank(a.sev) - sevRank(b.sev) || a.id.localeCompare(b.id));
}

function sevRank(sev) {
  return { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }[sev] ?? 4;
}

// --- Catalog parsing ---

function extractProducts(catalog) {
  return PRODUCT_CONFIG.map(cfg => {
    const p = catalog.products[cfg.key];
    if (!p) return null;
    const ltsLines = (p.lines || [])
      .filter(l => l.lts)
      .map(l => ({
        version:      l.releases[0]?.version || null,
        status:       l.lts_status,
        endOfSupport: l.end_of_support || null,
      }))
      .filter(l => l.version)
      .sort((a, b) => (a.status === 'active' ? -1 : 1)); // active first
    return { ...cfg, latest: p.latest, ltsLines };
  }).filter(Boolean);
}

// --- Fetching ---

async function fetchJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw Object.assign(new Error(`HTTP ${res.status}`), { status: res.status });
  return res.json();
}

async function fetchScanResult(imageKey, version) {
  const url = `${BADGES_BASE}/data/${imageKey}/${version}.json`;
  try {
    return await fetchJSON(url);
  } catch (e) {
    if (e.status === 404) return null; // not yet scanned
    throw e;
  }
}

// --- Rendering helpers ---

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'className') node.className = v;
    else if (k === 'onclick') node.onclick = v;
    else node.setAttribute(k, v);
  }
  for (const child of children) {
    if (child == null) continue;
    node.append(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function severityBadge(counts) {
  if (counts === null) return el('span', { className: 'badge badge-loading' }, 'Loading…');
  if (counts === 'stale') return el('span', { className: 'badge badge-stale' }, 'Stale');
  if (counts === 'unscanned') return el('span', { className: 'badge badge-unknown' }, 'Not scanned');
  if (counts.CRITICAL > 0) return el('span', { className: 'badge badge-critical' }, `${counts.CRITICAL} CRITICAL`);
  if (counts.HIGH > 0)     return el('span', { className: 'badge badge-high' }, `${counts.HIGH} HIGH`);
  return el('span', { className: 'badge badge-clean' }, 'Clean');
}

function countLine(counts) {
  if (counts === null)        return el('span', { className: 'count-loading' }, 'Loading…');
  if (counts === 'stale')     return el('span', { className: 'count-stale' }, '⚠ Stale data');
  if (counts === 'unscanned') return el('span', { className: 'count-unknown' }, 'Not yet scanned');
  if (counts.CRITICAL > 0 || counts.HIGH > 0) {
    const parts = [];
    if (counts.CRITICAL > 0) parts.push(el('span', { className: 'count-critical' }, `● ${counts.CRITICAL} CRITICAL`));
    if (counts.HIGH > 0)     parts.push(el('span', { className: 'count-high' },     `▲ ${counts.HIGH} HIGH`));
    const wrap = el('span', { className: 'version-counts' });
    wrap.append(...parts);
    return wrap;
  }
  return el('span', { className: 'count-clean' }, '✓ Clean');
}

function cveTable(findings, scanResult) {
  if (!findings.length) {
    return el('p', { className: 'cve-empty' }, '✓ No vulnerabilities found');
  }
  const thead = el('thead', {},
    el('tr', {},
      el('th', {}, 'CVE'),
      el('th', {}, 'Severity'),
      el('th', {}, 'Package'),
      el('th', {}, 'Installed'),
      el('th', {}, 'Fixed in'),
    )
  );
  const tbody = el('tbody', {});
  for (const f of findings) {
    tbody.append(el('tr', {},
      el('td', {}, el('a', { href: f.url || '#', target: '_blank', rel: 'noopener' }, f.id)),
      el('td', { className: `sev-${f.sev}` }, f.sev),
      el('td', { className: 'pkg-name' }, f.pkg),
      el('td', { className: 'pkg-version' }, f.installed),
      el('td', {}, f.fixed
        ? el('span', { className: 'fixed-version' }, f.fixed)
        : el('span', { className: 'unfixed' }, '—')
      ),
    ));
  }
  const scannedAt = scanResult?.scanned_at
    ? new Date(scanResult.scanned_at).toUTCString()
    : 'unknown';
  return el('div', {},
    el('table', { className: 'cve-table' }, thead, tbody),
    el('p', { className: 'cve-meta' }, `Trivy (ignore-unfixed) · Grype · Scanned: ${scannedAt}`),
    el('p', { className: 'scanner-note' },
      'Trivy counts fixed vulnerabilities only; Grype includes unfixed, so its totals may differ.'
    ),
  );
}

// --- Product row ---

function renderProduct(product, versionsData) {
  // versionsData: { latest, lts0?, lts1? } each being { counts, findings, scanResult } or null/'unscanned'/'stale'

  const slots = [
    { label: 'Nightly',      labelClass: 'label-nightly',    key: 'nightly',   version: 'nightly',      lts: null },
    { label: 'Latest',       labelClass: 'label-latest',     key: 'latest',    version: product.latest, lts: null },
    ...(product.ltsLines[0] ? [{ label: 'LTS Active',   labelClass: 'label-lts-active', key: 'lts0', version: product.ltsLines[0].version, lts: product.ltsLines[0] }] : []),
    ...(product.ltsLines[1] ? [{ label: 'LTS Previous', labelClass: 'label-lts-prev',   key: 'lts1', version: product.ltsLines[1].version, lts: product.ltsLines[1] }] : []),
  ];

  // Worst counts across all versions for the header badge
  const allCounts = slots.map(s => versionsData[s.key]?.counts).filter(c => c && typeof c === 'object');
  const headerCounts = allCounts.length
    ? allCounts.reduce((acc, c) => worstCounts(acc, c), { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 })
    : (slots.some(s => versionsData[s.key] === null) ? null : 'unscanned');

  // Latest scanned_at across all versions
  const scannedAts = slots.map(s => versionsData[s.key]?.scanResult?.scanned_at).filter(Boolean);
  const latestScan = scannedAts.length
    ? new Date(Math.max(...scannedAts.map(d => new Date(d).getTime())))
    : null;
  const scannedText = latestScan
    ? `scanned ${timeAgo(latestScan)}`
    : 'not yet scanned';

  // Build version columns + detail rows
  const columnsEl = el('div', { className: 'version-columns open', 'data-cols': String(slots.length) });
  const detailMap = {}; // key → detail div

  for (const slot of slots) {
    const data = versionsData[slot.key];
    const colEl = el('div', { className: 'version-col' });
    colEl.append(
      el('div', { className: `version-label ${slot.labelClass}` }, slot.label),
      el('div', { className: 'version-num' }, slot.version),
      countLine(data?.counts ?? (data === 'unscanned' ? 'unscanned' : data === 'stale' ? 'stale' : null)),
    );
    if (slot.lts?.endOfSupport) {
      colEl.append(el('div', { className: 'eos-note' }, `EOS: ${slot.lts.endOfSupport}`));
    }

    // Detail panel
    const detailEl = el('div', { className: 'cve-detail' });
    if (data && typeof data === 'object' && data.findings) {
      const title = `${slot.label} ${slot.version}${slot.lts?.endOfSupport ? ` — End of support ${slot.lts.endOfSupport}` : ''}`;
      detailEl.append(
        el('div', { className: 'cve-detail-title' }, title),
        cveTable(data.findings, data.scanResult),
      );
    } else {
      detailEl.append(el('p', { className: 'cve-empty' }, data === 'unscanned' ? 'Not yet scanned' : 'No data available'));
    }

    colEl.onclick = () => {
      const isOpen = detailEl.classList.contains('open');
      // Close all details in this product
      for (const [, d] of Object.entries(detailMap)) {
        d.classList.remove('open');
      }
      columnsEl.querySelectorAll('.version-col').forEach(c => c.classList.remove('active'));
      if (!isOpen) {
        detailEl.classList.add('open');
        colEl.classList.add('active');
      }
    };

    detailMap[slot.key] = detailEl;
    columnsEl.append(colEl);
  }

  // Append detail panels after all columns (they span full width via grid-column: 1/-1)
  for (const slot of slots) {
    columnsEl.append(detailMap[slot.key]);
  }

  // Header
  const chevron = el('span', { className: 'chevron open' }, '▶');
  const headerEl = el('div', { className: 'product-header' },
    el('div', { className: 'product-name' }, product.label),
    el('div', { className: 'product-meta' },
      severityBadge(headerCounts),
      el('span', { className: 'product-scanned' }, scannedText),
      chevron,
    ),
  );

  const productEl = el('div', { className: 'product' }, headerEl, columnsEl);

  headerEl.onclick = () => {
    const open = columnsEl.classList.toggle('open');
    chevron.classList.toggle('open', open);
  };

  return productEl;
}

// --- Time helpers ---

function timeAgo(date) {
  const secs = Math.floor((Date.now() - date.getTime()) / 1000);
  if (secs < 60)   return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

// --- Main ---

async function main() {
  const root = document.getElementById('product-list');
  const updatedEl = document.getElementById('last-updated');

  // Fetch catalog
  let catalog;
  try {
    catalog = await fetchJSON(CATALOG_URL);
  } catch (e) {
    root.innerHTML = '';
    root.append(el('div', { className: 'error-banner' },
      `Failed to load catalog: ${e.message}. Please try refreshing.`
    ));
    return;
  }

  const products = extractProducts(catalog);

  // Remove the initial loading message
  document.getElementById('loading-msg')?.remove();

  // Render skeleton rows immediately (loading state)
  const productEls = [];
  for (const product of products) {
    const slots = ['nightly', 'latest', ...(product.ltsLines[0] ? ['lts0'] : []), ...(product.ltsLines[1] ? ['lts1'] : [])];
    const loadingData = Object.fromEntries(slots.map(k => [k, { counts: null, findings: [], scanResult: null }]));
    const el_ = renderProduct(product, loadingData);
    root.append(el_);
    productEls.push({ product, el: el_ });
  }

  // Fetch all scan results concurrently, then re-render each product
  const now = Date.now();
  let latestScannedAt = null;

  await Promise.all(productEls.map(async ({ product, el: productEl }) => {
    const slots = [
      { key: 'nightly', version: 'nightly' },
      { key: 'latest', version: product.latest },
      ...(product.ltsLines[0] ? [{ key: 'lts0', version: product.ltsLines[0].version }] : []),
      ...(product.ltsLines[1] ? [{ key: 'lts1', version: product.ltsLines[1].version }] : []),
    ];

    const versionsData = {};
    await Promise.all(slots.map(async ({ key, version }) => {
      let scanResult;
      try {
        scanResult = await fetchScanResult(product.imageKey, version);
      } catch (e) {
        versionsData[key] = 'unscanned';
        return;
      }
      if (!scanResult) { versionsData[key] = 'unscanned'; return; }

      const scannedAtDate = new Date(scanResult.scanned_at);
      if (latestScannedAt === null || scannedAtDate > latestScannedAt) {
        latestScannedAt = scannedAtDate;
      }

      const age = now - scannedAtDate.getTime();
      if (key !== 'nightly' && age > STALE_MS) { versionsData[key] = 'stale'; return; }

      const trivyFindings = normaliseTrivy(scanResult.trivy || {});
      const grypeFindings = normaliseGrype(scanResult.grype || {});
      const findings = dedupeFindings(trivyFindings, grypeFindings);
      const trivyCounts = countsBySev(trivyFindings);
      const grypeCounts = countsBySev(grypeFindings);
      versionsData[key] = {
        counts: worstCounts(trivyCounts, grypeCounts),
        findings,
        scanResult,
      };
    }));

    // Replace the skeleton row with the populated one
    const newEl = renderProduct(product, versionsData);
    productEl.replaceWith(newEl);
  }));

  if (latestScannedAt && updatedEl) {
    updatedEl.textContent = `Last updated: ${latestScannedAt.toUTCString()}`;
  }
}

document.addEventListener('DOMContentLoaded', main);
