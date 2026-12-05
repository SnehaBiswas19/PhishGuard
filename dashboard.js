const $ = (id) => document.getElementById(id);
const { el, icon } = PGUI;
const DEFAULTS = { protection: true, block: true, qr: true, visual: true, downloads: true, banner: true, history: true, apiKey: '' };
const TOGGLES = [
  ['protection', 'Real-time protection', 'Scan every page you open: address models, page analysis and rules.'],
  ['block', 'Block dangerous sites before they load', 'Show a warning page instead of sites whose address alone is rated very high risk.'],
  ['qr', 'QR-code scanning', 'Decode QR codes shown on pages and check where they lead.'],
  ['visual', 'Visual detection', 'Recognise brand logos and borrowed brand images on sign-in pages.'],
  ['downloads', 'Download protection', 'Pause risky downloads: disguised or executable files from untrusted sources.'],
  ['banner', 'Warning bar on dangerous pages', 'Show a floating warning on pages rated dangerous.'],
  ['history', 'Keep threat history', 'Store host names of flagged sites on this device.']
];
const TITLES = { overview: ['Overview', 'What PhishGuard has seen on this device.'], history: ['Threat history', 'Sites and downloads that were flagged or blocked. Safe sites are only counted.'],
  analytics: ['Analytics', 'Trends and the attack techniques behind the detections.'], email: ['Email check', 'Analyse a suspicious message without sending it anywhere.'], settings: ['Settings', 'Choose what PhishGuard does and what it keeps.'] };
let settings = { ...DEFAULTS }, data = { stats: null, history: [] }, models = null, shown = 50, filter = '';

// ---- navigation ------------------------------------------------------------------------------------------
function showTab(name) {
  if (!TITLES[name]) name = 'overview';
  document.querySelectorAll('#tabs button').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
  document.querySelectorAll('.tab').forEach((s) => (s.hidden = s.id !== 'tab-' + name));
  $('pageTitle').textContent = TITLES[name][0]; $('pageSub').textContent = TITLES[name][1];
  if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
}
document.querySelectorAll('#tabs button').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.tab)));
document.querySelectorAll('[data-goto]').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.goto)));
window.addEventListener('hashchange', () => showTab(location.hash.slice(1)));

async function load() {
  settings = { ...DEFAULTS, ...(await chrome.storage.sync.get(Object.keys(DEFAULTS))) };
  const loc = await chrome.storage.local.get(['stats', 'history']);
  data = { stats: loc.stats || null, history: loc.history || [] };
  try {
    const get = async (n) => (await fetch(chrome.runtime.getURL('models/' + n))).json();
    const [gbm, nn, meta, pop] = await Promise.all(['gbm.json', 'nn.json', 'meta.json', 'popular.json'].map(get));
    models = { gbm, nn, meta, popular: new Set(pop) };
  } catch { models = null; }
  render();
}
const dayKey = (d) => d.toISOString().slice(0, 10);
const fmtDay = (k) => new Date(k + 'T12:00:00').toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
const kindLabel = (h) => (h.kind === 'blocked' ? 'Blocked before loading' : h.kind === 'download' ? 'Download: ' + h.file : 'Page');

// ---- overview -----------------------------------------------------------------------------------------------------
function renderOverview() {
  const s = data.stats || { total: 0, safe: 0, suspicious: 0, dangerous: 0, downloadsFlagged: 0, blocked: 0 };
  const flagged = s.suspicious + s.dangerous, box = $('statline'); box.replaceChildren();
  const stat = (label, n, sub, cls) => { const d = el('div', 'stat ' + (cls || '')); d.append(el('label', '', label), el('b', 'num', n.toLocaleString()), el('small', '', sub)); box.append(d); };
  stat('Pages checked', s.total, s.since ? 'since ' + new Date(s.since).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : s.safe + ' safe');
  stat('Flagged', flagged, s.dangerous + ' dangerous, ' + s.suspicious + ' suspicious', flagged ? 'bad' : '');
  stat('Blocked before loading', s.blocked || 0, 'Warning page shown instead', s.blocked ? 'bad' : '');
  stat('Risky downloads', s.downloadsFlagged || 0, 'Paused or flagged', s.downloadsFlagged ? 'warn' : '');
  renderRibbon();
  const l = $('latest'); l.replaceChildren();
  if (!data.history.length) l.append(el('li', 'empty', 'Nothing flagged yet. That is good news.'));
  for (const h of data.history.slice(0, 5)) {
    const li = el('li'), mid = el('div'), host = el('span', 'host mono'); PGUI.setHost(host, h.host || h.file);
    mid.append(host, el('small', '', (h.reasons && h.reasons[0]) || h.tech)); li.append(el('span', 'vbar ' + h.verdict), mid, el('span', 'when', PGUI.rel(h.t))); l.append(li);
  }
  renderBars($('techShort'), 5);
}

function renderRibbon() {
  const daily = (data.stats && data.stats.daily) || {}, days = [];
  for (let i = 13; i >= 0; i--) { const k = dayKey(new Date(Date.now() - i * 86400000)), v = daily[k] || { scans: 0, suspicious: 0, dangerous: 0 }; days.push({ k, n: v.scans, s: v.suspicious, d: v.dangerous }); }
  const max = Math.max(1, ...days.map((d) => d.n)), ROWS = 9, W = 700, CW = W / 14, UH = 12, GAP = 3;
  const per = Math.max(1, Math.ceil(max / ROWS));                     // pages represented by one square (1 until a day exceeds 9 pages)
  $('ribbonNote').textContent = ' \u00b7 each square = ' + per + (per === 1 ? ' page' : ' pages');
  const NS = 'http://www.w3.org/2000/svg', svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', `0 0 ${W} 168`); svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', 'Pages checked per day for the last 14 days');
  const add = (p, tag, a, t) => { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(a)) e.setAttribute(k, v); if (t != null) e.textContent = t; p.append(e); return e; };
  days.forEach((d, i) => {
    const g = add(svg, 'g', { class: 'col' }), x = i * CW + 5, w = CW - 10;
    add(g, 'title', {}, `${fmtDay(d.k)}: ${d.n} checked` + (d.s ? `, ${d.s} suspicious` : '') + (d.d ? `, ${d.d} dangerous` : ''));
    const U = d.n ? Math.max(1, Math.round(d.n / per)) : 0;
    let nd = d.d ? Math.max(1, Math.round(d.d / per)) : 0, ns = d.s ? Math.max(1, Math.round(d.s / per)) : 0;
    while (nd + ns > U && ns > 0) ns--; while (nd + ns > U && nd > 0) nd--;
    const units = [...Array(U - nd - ns).fill('u-safe'), ...Array(ns).fill('u-warn'), ...Array(nd).fill('u-bad')];
    if (!units.length) add(g, 'rect', { class: 'u-none', x, y: 134, width: w, height: 3, rx: 1.5 });
    units.forEach((c, j) => add(g, 'rect', { class: c, x, y: 134 - (j + 1) * (UH + GAP) + GAP, width: w, height: UH, rx: 3 }));
    add(g, 'rect', { x: i * CW, y: 0, width: CW, height: 168, fill: 'transparent' });
    if (i % 2 === 1 || i === 13) add(svg, 'text', { x: x + w / 2, y: 160, 'text-anchor': 'middle' }, fmtDay(d.k).replace(' ', ' '));
  });
  $('ribbon').replaceChildren(svg);
}

function renderBars(box, limit) {
  box.replaceChildren();
  const tech = Object.entries((data.stats && data.stats.tech) || {}).sort((a, b) => b[1] - a[1]).slice(0, limit);
  if (!tech.length) { box.append(el('p', 'empty', 'No detections yet.')); return; }
  const top = tech[0][1];
  for (const [name, n] of tech) { const r = el('div', 'b'), t = el('div', 't'), i = el('i'); i.style.width = Math.round((n / top) * 100) + '%'; t.append(i); r.append(el('span', '', name), t, el('b', 'num', n)); box.append(r); }
}

// ---- history ----------------------------------------------------------------------------------------------------------
function filteredHistory() {
  const q = $('q').value.trim().toLowerCase();
  return data.history.filter((h) => (!filter || (filter === 'blocked' ? h.kind === 'blocked' : h.verdict === filter)) && (!q || (h.host + ' ' + (h.reasons || []).join(' ') + ' ' + h.tech).toLowerCase().includes(q)));
}
function renderHistory() {
  const rows = filteredHistory(), ul = $('histList'); ul.replaceChildren();
  for (const h of rows.slice(0, shown)) {
    const li = el('li'), site = el('div', 'site'), host = el('b', 'mono'); PGUI.setHost(host, h.host);
    site.append(host, el('small', '', kindLabel(h)));
    const why = el('div', 'why'); why.append(document.createTextNode((h.reasons || []).join('. ') || h.tech));
    const meta = el('div', 'meta'); meta.append(el('span', 'score num ' + h.verdict, h.score + '%'), el('span', 'when', PGUI.rel(h.t)));
    meta.querySelector('.when').title = new Date(h.t).toLocaleString();
    li.append(el('span', 'vbar ' + h.verdict), site, why, meta); ul.append(li);
  }
  $('histEmpty').hidden = rows.length > 0; ul.hidden = rows.length === 0; $('more').hidden = rows.length <= shown;
}
$('q').addEventListener('input', () => { shown = 50; renderHistory(); });
document.querySelectorAll('#vf button').forEach((b) => b.addEventListener('click', () => { filter = b.dataset.v; document.querySelectorAll('#vf button').forEach((x) => x.setAttribute('aria-pressed', String(x === b))); shown = 50; renderHistory(); }));
$('more').addEventListener('click', () => { shown += 50; renderHistory(); });
$('clearHistory').addEventListener('click', async () => { if (!confirm('Delete the whole threat history?')) return; await chrome.storage.local.set({ history: [] }); data.history = []; render(); });
function download(name, text, type) { const a = el('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; document.body.append(a); a.click(); a.remove(); }
$('exportCsv').addEventListener('click', () => {
  const esc = (v) => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  download('phishguard-history.csv', ['time,site,kind,verdict,score,category,reasons', ...filteredHistory().map((h) => [new Date(h.t).toISOString(), h.host, h.kind || 'page', h.verdict, h.score, h.tech, (h.reasons || []).join('; ')].map(esc).join(','))].join('\n'), 'text/csv');
});

// ---- analytics ---------------------------------------------------------------------------------------------------------
function renderAnalytics() {
  const daily = (data.stats && data.stats.daily) || {}, days = [];
  for (let i = 13; i >= 0; i--) { const v = daily[dayKey(new Date(Date.now() - i * 86400000))] || { scans: 0, suspicious: 0, dangerous: 0 }; days.push({ n: v.scans, f: v.suspicious + v.dangerous }); }
  const sum = (a) => a.reduce((x, d) => ({ n: x.n + d.n, f: x.f + d.f }), { n: 0, f: 0 }), tw = sum(days.slice(7)), lw = sum(days.slice(0, 7)), wk = $('weekly'); wk.replaceChildren();
  const delta = (a, b) => { if (!b) return [a ? 'new activity' : 'no change', '']; const p = Math.round(((a - b) / b) * 100); return [(p > 0 ? '+' : '') + p + '% vs last week', p > 0 ? 'up' : p < 0 ? 'down' : '']; };
  for (const [label, a, b, flaggedCard] of [['Pages checked', tw.n, lw.n, false], ['Flagged', tw.f, lw.f, true]]) {
    const d = el('div'), [txt, dir] = delta(a, b); d.append(el('label', '', label + ' this week'), el('b', 'num', a), el('span', 'delta ' + (flaggedCard ? dir : ''), txt)); wk.append(d);
  }
  const s = data.stats || { total: 0, safe: 0, suspicious: 0, dangerous: 0 }, tot = Math.max(1, s.safe + s.suspicious + s.dangerous), mix = $('mix'); mix.replaceChildren();
  const bar = el('div', 'mixbar'); for (const [k, n] of [['safe', s.safe], ['warn', s.suspicious], ['bad', s.dangerous]]) { const i = el('i', k); i.style.flex = Math.max(n, n ? 1 : 0.0001) / tot; bar.append(i); }
  const lg = el('div', 'mixlegend'); for (const [lab, n] of [['Safe', s.safe], ['Suspicious', s.suspicious], ['Dangerous', s.dangerous]]) { const d = el('div'); d.append(el('b', 'num', n.toLocaleString()), el('span', '', lab + ' (' + Math.round((n / tot) * 100) + '%)')); lg.append(d); }
  mix.append(bar, lg);
  renderBars($('tech'), 12);
}

// ---- email -----------------------------------------------------------------------------------------------------------------
const EXAMPLE = `From: "PayPal Security" <service@paypa1-secure.tk>
Reply-To: collect@mailbox-drop.ru
Subject: Urgent: your account has been suspended
Authentication-Results: mx.example.net; spf=fail; dkim=none; dmarc=fail

Dear customer,

We noticed unusual activity on your account. Verify your account within 24 hours to avoid suspension.

<a href="http://paypa1-secure.tk/verify">www.paypal.com/verify</a>

Content-Disposition: attachment; filename="invoice.pdf.exe"
`;
$('exampleEmail').addEventListener('click', () => { $('emailText').value = EXAMPLE; $('emailText').focus(); });
$('analyzeEmail').addEventListener('click', () => {
  const raw = $('emailText').value.trim(), out = $('emailResult'); if (!raw) return;
  const r = PG.analyzeEmail(raw, models); out.replaceChildren();
  const head = el('div', 'rverdict ' + r.risk); head.append(el('b', '', r.risk === 'high' ? 'Likely phishing' : r.risk === 'medium' ? 'Suspicious' : 'No strong warning signs'), el('span', 'muted num', 'risk score ' + r.score + '/100')); out.append(head);
  out.append(el('h3', 'sub', 'Checks'));
  const ul = el('ul', 'checks'); for (const c of r.components) { const li = el('li'), t = el('div'); t.append(el('b', '', c.name), el('small', '', c.note)); li.append(t, PGUI.level(c.level)); ul.append(li); } out.append(ul);
  if (r.findings.length) { out.append(el('h3', 'sub', 'What we found')); const f = el('div', 'finds'); for (const x of r.findings) { const d = el('div', 'find'), t = el('div'); t.append(el('b', '', x.title), el('span', '', x.detail)); d.append(el('span', 'vbar ' + x.level), t); f.append(d); } out.append(f); }
  else out.append(el('p', 'hint', 'No phishing indicators found. This is a rule-based check and cannot prove an email is safe.'));
  if (r.links.length) { out.append(el('h3', 'sub', 'Links (' + r.links.length + ')')); const f = el('div', 'finds'); for (const l of r.links) { const d = el('div', 'find'), t = el('div'), h = el('b', 'mono'); PGUI.setHost(h, l.host || l.url); t.append(h, el('span', '', l.verdict + (l.p != null ? ' · AI ' + Math.round(l.p * 100) + '%' : '') + (l.detail ? ' · ' + l.detail : ''))); d.append(el('span', 'vbar ' + (l.verdict === 'dangerous' ? 'high' : l.verdict === 'suspicious' ? 'medium' : '')), t); f.append(d); } out.append(f); }
  out.append(el('p', 'hint', 'Components overlap, so they are shown separately. Method: sender, authentication headers, wording, links (address AI models) and attachments. No text-classification model is used.'));
});

// ---- settings -------------------------------------------------------------------------------------------------------------------
async function setSetting(k, v) { settings[k] = v; await chrome.storage.sync.set({ [k]: v }); renderProt(); renderToggles(); }
function renderProt() { $('protToggle').checked = !!settings.protection; $('protLabel').textContent = settings.protection ? 'Protection on' : 'Protection off'; document.querySelector('.prot').classList.toggle('off', !settings.protection); }
function renderToggles() {
  const box = $('toggles'); box.replaceChildren();
  for (const [k, name, desc] of TOGGLES) {
    const row = el('label', 'setting'), t = el('div'); t.append(el('b', '', name), el('span', '', desc));
    const sw = el('span', 'switch'), i = el('input'); i.type = 'checkbox'; i.checked = !!settings[k]; i.setAttribute('aria-label', name); i.addEventListener('change', () => setSetting(k, i.checked)); sw.append(i);
    row.append(t, sw); box.append(row);
  }
}
$('protToggle').addEventListener('change', (e) => setSetting('protection', e.target.checked));
function renderSettings() {
  renderProt(); renderToggles(); $('apiKey').value = settings.apiKey || '';
  const dl = $('modelInfo'); dl.replaceChildren();
  if (!models) { dl.append(el('p', 'hint', 'Models could not be loaded.')); return; }
  const m = models.meta, ev = m.evaluation && m.evaluation.temporal;
  const row = (k, v) => { const d = el('div'); d.append(el('dt', '', k), el('dd', '', v)); dl.append(d); };
  row('Address AI', 'LightGBM trees (' + models.gbm.trees.length + ') with exact SHAP explanations, plus a regularised neural network (weight ' + m.w_nn + ').');
  row('Trained', m.trained + ' on ' + m.data.phishing_hosts.toLocaleString() + ' phishing and ' + m.data.benign_hosts.toLocaleString() + ' benign host names.');
  if (ev) row('Temporal test', 'ROC-AUC ' + ev.roc_auc.toFixed(3) + ', PR-AUC ' + ev.pr_auc.toFixed(3) + ', recall ' + (ev.recall * 100).toFixed(0) + '% at ' + (ev.fpr * 100).toFixed(1) + '% false positives (phishing first seen after training).');
  row('Page model', 'Logistic regression on link, resource and form structure, trained on labelled pages.');
  row('Retraining', 'Detection of brand-new phishing fades as models age. Retrain regularly (see README).');
}
$('saveKey').addEventListener('click', async () => { await chrome.storage.sync.set({ apiKey: $('apiKey').value.trim() }); settings.apiKey = $('apiKey').value.trim(); $('saved').textContent = settings.apiKey ? 'Saved. Safe Browsing is on.' : 'Key removed. Safe Browsing is off.'; setTimeout(() => ($('saved').textContent = ''), 2600); });
$('resetLearn').addEventListener('click', async () => { await chrome.storage.local.remove(['fusion', 'lists']); $('dataMsg').textContent = 'Learned feedback cleared.'; });
$('clearAll').addEventListener('click', async () => { if (!confirm('Delete history and statistics?')) return; await chrome.storage.local.remove(['history', 'stats']); data = { stats: null, history: [] }; $('dataMsg').textContent = 'History and statistics cleared.'; render(); });
$('exportAll').addEventListener('click', async () => download('phishguard-data.json', JSON.stringify(await chrome.storage.local.get(null), null, 1), 'application/json'));

function render() { renderOverview(); renderHistory(); renderAnalytics(); renderSettings(); }
chrome.storage.onChanged.addListener((_c, area) => { if (area === 'local') chrome.storage.local.get(['stats', 'history']).then((l) => { data = { stats: l.stats || null, history: l.history || [] }; renderOverview(); renderHistory(); renderAnalytics(); }); });
load().then(() => showTab(location.hash.slice(1) || 'overview'));
