importScripts('lib/common.js', 'lib/urlAnalyzer.js', 'lib/ml.js', 'lib/jsQR.js', 'lib/threats.js');

// ---- settings ---------------------------------------------------------------------------
const DEFAULTS = { protection: true, block: true, qr: true, visual: true, downloads: true, banner: true, history: true, apiKey: '' };
const BLOCK_SCORE = 85;       // sites whose address-only blended score is >= this are blocked before they load ...
const ML_BLOCK_P = 0.93;      // ... as are non-popular addresses the AI models rate >= this (0 of 24,808 legitimate hosts reached it in evaluation, docs/BLOCKING.md)
const getSettings = async () => ({ ...DEFAULTS, ...(await chrome.storage.sync.get(Object.keys(DEFAULTS))) });

// ---- per-tab state ------------------------------------------------------------------------
const key = (id) => 'r:' + id;
const load = async (id) => (await chrome.storage.session.get(key(id)))[key(id)];
const save = (id, st) => chrome.storage.session.set({ [key(id)]: st });

// ---- on-device models (lazy-loaded once per service-worker lifetime) -------------------------
let modelsPromise = null;
function loadModels() {
  if (!modelsPromise) {
    modelsPromise = (async () => {
      const get = async (n) => (await fetch(chrome.runtime.getURL('models/' + n))).json();
      const [gbm, nn, meta, pop, page] = await Promise.all(['gbm.json', 'nn.json', 'meta.json', 'popular.json', 'page.json'].map(get));
      return { gbm, nn, meta, popular: new Set(pop), page };
    })().catch(() => { modelsPromise = null; return null; });
  }
  return modelsPromise;
}

// ---- fusion layer: tiny logistic model blending AI + rule evidence --------------------------------
// x = [1, logit(p_ml), rule_score/25, page_llr (only on pages with a password/card form)]. Starts from sensible
// defaults and keeps learning on this device from the user's feedback (online SGD). Nothing is uploaded.
const DEFAULT_FUSION = { b: -2.0, w1: 0.55, w2: 1.75, w3: 0.4, n: 0 };
const allFindings = (st) => [...st.urlFindings, ...st.sbFindings, ...st.pageFindings, ...(st.qrFindings || [])];

function ruleScore(findings) {
  const privacy = Math.min(15, findings.filter((f) => f.category === 'privacy').reduce((s, f) => s + f.points, 0));
  const rest = findings.filter((f) => f.category !== 'privacy').reduce((s, f) => s + f.points, 0);
  return Math.min(100, privacy + rest);
}
function fuse(st, w) {
  const H = ruleScore(allFindings(st));
  const page = st.collects && typeof st.pageLLR === 'number' ? st.pageLLR : 0;
  const x = [1, st.ml ? PG.logit(st.ml.p) : 0, H / 25, page];
  return { H, x, p: PG.sigmoid(w.b * x[0] + w.w1 * x[1] + w.w2 * x[2] + w.w3 * x[3]) };
}

function buildReport(st, w, lists, s) {
  if (st.unsupported) return { url: st.url, verdict: 'unsupported', score: 0, rules: 0, ml: null, findings: [], components: [] };
  if (st.disabled) return { url: st.url, verdict: 'off', score: 0, rules: 0, ml: null, findings: [], components: [] };
  const { H, p } = fuse(st, w);
  let score = Math.round(p * 100);
  let verdict = score >= 70 ? 'dangerous' : score >= 35 ? 'suspicious' : 'safe';
  let host = ''; try { host = new URL(st.url).hostname; } catch {}
  const reg = PG.registrable(host);
  const userList = lists.allow.includes(reg) ? 'allow' : lists.block.includes(reg) ? 'block' : null;
  // A QR code that leads somewhere dangerous is independent, strong evidence: a clean-looking page must not hide it.
  if (verdict === 'safe' && (st.qr || []).some((q) => q.verdict === 'dangerous')) { verdict = 'suspicious'; score = Math.max(score, 50); }
  // Credentials sent in clear text are never "safe", whatever else the page looks like.
  if (verdict === 'safe' && st.pageFindings.some((f) => f.id === 'pw-http' || f.id === 'card-http')) { verdict = 'suspicious'; score = Math.max(score, 40); }
  if (userList === 'allow') { verdict = 'safe'; score = Math.min(score, 10); }
  if (userList === 'block') { verdict = 'dangerous'; score = Math.max(score, 90); }
  const findings = allFindings(st).map((f) => ({ ...f, severity: PG.severity(f.points) })).sort((a, b) => b.points - a.points);
  const page = { applied: !!st.collects && typeof st.pageLLR === 'number', p: typeof st.pageLLR === 'number' ? PG.sigmoid(st.pageLLR) : null, pct: st.pagePct || null };
  const r = { url: st.url, host, reg, verdict, score, rules: H, ml: st.ml || null, page, qr: st.qr || [], findings, userList, learned: w.n || 0 };
  r.components = PG.components(r, st, s);
  return r;
}

async function makeReport(st) {
  const [loc, s] = await Promise.all([chrome.storage.local.get(['fusion', 'lists']), getSettings()]);
  return buildReport(st, { ...DEFAULT_FUSION, ...(loc.fusion || {}) }, { allow: [], block: [], ...(loc.lists || {}) }, s);
}

function setBadge(tabId, r) {
  const m = { safe: ['OK', '#1f8a5b'], suspicious: ['!', '#c98a00'], dangerous: ['!!', '#c8372d'], unsupported: ['', '#777777'], off: ['off', '#777777'] }[r.verdict];
  chrome.action.setBadgeText({ tabId, text: m[0] }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: m[1] }).catch(() => {});
}

// ---- threat history + statistics (stored locally; host names only, never full URLs) ----------------
let recordQueue = Promise.resolve();
const newStats = () => ({ since: Date.now(), total: 0, safe: 0, suspicious: 0, dangerous: 0, downloadsFlagged: 0, daily: {}, tech: {} });

function techniquesOf(r) {
  const t = new Set(r.findings.filter((f) => f.category !== 'privacy' || f.points >= 12).map((f) => PG.techniqueOf(f.id)));
  if (r.ml && !r.ml.known && r.ml.p >= 0.6) t.add('AI address model flag');
  t.delete('Other');
  return [...t];
}
function record(st, r) {
  recordQueue = recordQueue.then(async () => {
    if (r.verdict === 'unsupported' || r.verdict === 'off') return;
    const s = await getSettings();
    const loc = await chrome.storage.local.get(['stats', 'history']);
    const stats = loc.stats || newStats(), history = loc.history || [];
    st.rec = st.rec || { id: st.url + '#' + st.nav, cat: null, techs: [] };
    const day = new Date().toISOString().slice(0, 10);
    const d = (stats.daily[day] = stats.daily[day] || { scans: 0, suspicious: 0, dangerous: 0 });
    const bump = (cat, n) => { stats[cat] += n; if (cat !== 'safe') d[cat] += n; };
    if (st.rec.cat === null) { stats.total++; d.scans++; bump(r.verdict, 1); }
    else if (st.rec.cat !== r.verdict) { bump(st.rec.cat, -1); bump(r.verdict, 1); }
    st.rec.cat = r.verdict;
    const techs = r.verdict === 'safe' ? [] : techniquesOf(r);
    for (const t of techs) if (!st.rec.techs.includes(t)) { stats.tech[t] = (stats.tech[t] || 0) + 1; st.rec.techs.push(t); }
    if (r.verdict !== 'safe' && s.history !== false) {
      const reasons = r.findings.filter((f) => f.category !== 'privacy').slice(0, 3).map((f) => f.title);
      if (!reasons.length && r.ml && !r.ml.known) reasons.push('AI model rates the address ' + Math.round(r.ml.p * 100) + '% likely phishing');
      const entry = { id: st.rec.id, t: Date.now(), host: r.host, verdict: r.verdict, score: r.score, tech: techs[0] || 'Other', techs, reasons, kind: 'page' };
      const i = history.findIndex((h) => h.id === entry.id);
      if (i >= 0) { entry.t = history[i].t; history[i] = entry; } else history.unshift(entry);
      history.length = Math.min(history.length, 500);
    }
    await chrome.storage.local.set({ stats, history });
  }).catch(() => {});
  return recordQueue;
}

async function update(tabId, st, opts) {
  await save(tabId, st);
  const r = await makeReport(st);
  setBadge(tabId, r);
  if (opts && opts.record) await record(st, r), await save(tabId, st);
  return r;
}

// ---- optional Google Safe Browsing lookup (needs the user's own API key) --------------------------
const sbCache = new Map();
async function safeBrowsing(url, force) {
  const { apiKey } = await getSettings();
  if (!apiKey) return [];
  const hit = sbCache.get(url);
  if (!force && hit && Date.now() - hit.t < 10 * 60 * 1000) return hit.f;
  let f = [];
  try {
    const res = await fetch('https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + encodeURIComponent(apiKey), {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client: { clientId: 'phishguard-extension', clientVersion: '3.0.0' },
        threatInfo: { threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'], platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: [{ url }] } })
    });
    const data = await res.json();
    if (data.matches && data.matches.length) {
      const kinds = [...new Set(data.matches.map((m) => m.threatType))].join(', ');
      f = [{ id: 'safebrowsing', points: 80, category: 'phishing', title: 'Listed by Google Safe Browsing', detail: 'Google flags this address as: ' + kinds.toLowerCase().replace(/_/g, ' ') + '.' }];
    }
  } catch {}
  sbCache.set(url, { t: Date.now(), f });
  return f;
}

async function runMl(url, explain) {
  try { const m = await loadModels(); return m ? PG.ml.analyzeHost(new URL(url).hostname, m, { explain: explain !== false }) : null; } catch { return null; }
}

// ---- page-structure model + QR codes --------------------------------------------------------------
async function applyPage(st, pf) {
  st.collects = !!(pf && pf.collects); st.pagePct = pf ? pf.pct : null; st.pageLLR = null;
  if (pf) { const m = await loadModels(); if (m) st.pageLLR = PG.pageLLR(m.page, pf.levels); }
}

async function decodeRemote(url) {      // cross-origin QR image: fetched with the extension's host permission, so it must be locked down
  try {
    const u = new URL(url);
    if (!/^https?:$/.test(u.protocol) || u.username || u.password || PG.isPrivateHost(u.hostname)) return null;   // never reach into internal networks for a web page
    const res = await fetch(u.href, { credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(6000) });
    if (!res.ok || !/^image\//i.test(res.headers.get('content-type') || '') || Number(res.headers.get('content-length') || 0) > 3e6) return null;
    const blob = await res.blob();
    if (blob.size > 3e6) return null;
    const bmp = await createImageBitmap(blob);
    const k = Math.min(1, 600 / Math.max(bmp.width, bmp.height));
    const c = new OffscreenCanvas(Math.max(1, Math.round(bmp.width * k)), Math.max(1, Math.round(bmp.height * k)));
    const x = c.getContext('2d'); x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height); x.drawImage(bmp, 0, 0, c.width, c.height);
    const d = x.getImageData(0, 0, c.width, c.height);
    const q = self.jsQR(d.data, d.width, d.height);
    return q ? q.data : null;
  } catch { return null; }
}

async function applyQr(st, qr, s) {
  st.qr = []; st.qrFindings = [];
  if (!qr || s.qr === false) return;
  const models = await loadModels();
  const texts = [...(qr.codes || [])];
  for (const u of (qr.remote || []).slice(0, 3)) if (/^https?:/i.test(u)) { const t = await decodeRemote(u); if (t) texts.push(t); }
  const seen = new Set();
  for (const t of texts.slice(0, 6)) {
    if (seen.has(t)) continue; seen.add(t);
    const a = PG.analyzeQrText(t, models);
    st.qr.push({ text: a.text, kind: a.kind, verdict: a.verdict, host: a.host || '', p: a.p == null ? null : a.p });
    if (a.points > 0) st.qrFindings.push({ id: a.kind === 'upi' ? 'qr-upi' : 'qr-url', points: a.points, category: 'phishing',
      title: a.kind === 'upi' ? 'QR code starts a UPI payment' : a.verdict === 'dangerous' ? 'QR code leads to a dangerous address' : 'QR code leads to a suspicious address',
      detail: (a.host ? a.host + ': ' : '') + (a.detail || '') });
  }
  st.qrFindings = st.qrFindings.sort((a, b) => b.points - a.points).slice(0, 2);
}

// ---- pre-load blocking -------------------------------------------------------------------------------
// The address alone (rules + AI, no page evidence) must reach BLOCK_SCORE. Everything else is judged after load.
const bypassKey = 'bypass';
async function isBypassed(reg) {
  const { bypass = {} } = await chrome.storage.session.get(bypassKey);
  return (bypass[reg] || 0) > Date.now();
}
async function decideBlock(url) {
  const s = await getSettings();
  if (s.protection === false || s.block === false) return null;
  const a = PG.analyzeUrl(url);
  if (a.unsupported) return null;
  const host = new URL(url).hostname, reg = PG.registrable(host);
  const loc = await chrome.storage.local.get(['fusion', 'lists']);
  const lists = { allow: [], block: [], ...(loc.lists || {}) };
  if (lists.allow.includes(reg) || await isBypassed(reg)) return null;
  const st = { url, urlFindings: a.findings, sbFindings: [], pageFindings: [], qrFindings: [], ml: await runMl(url, false) };
  const { p } = fuse(st, { ...DEFAULT_FUSION, ...(loc.fusion || {}) });
  const score = Math.round(p * 100);
  const mlBlock = !!(st.ml && !st.ml.known && st.ml.p >= ML_BLOCK_P);
  if (score < BLOCK_SCORE && !mlBlock && !lists.block.includes(reg)) return null;
  const reasons = a.findings.filter((f) => f.points >= 8).sort((x, y) => y.points - x.points).slice(0, 3).map((f) => f.title);
  if (st.ml && !st.ml.known && st.ml.p >= 0.5) reasons.push('AI models rate the address ' + Math.round(st.ml.p * 100) + '% likely phishing');
  if (lists.block.includes(reg)) reasons.unshift('You reported this site as phishing');
  return { url, host, reg, score: Math.max(score, mlBlock ? Math.round(st.ml.p * 100) : 0, lists.block.includes(reg) ? 90 : 0), reasons: reasons.slice(0, 4), tech: (a.findings[0] && PG.techniqueOf(a.findings[0].id)) || 'AI address model flag' };
}
chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0 || !/^https?:/i.test(d.url)) return;
  try {
    const b = await decideBlock(d.url);
    if (!b) return;
    await chrome.storage.session.set({ ['blk:' + d.tabId]: { ...b, ts: Date.now() } });
    chrome.tabs.update(d.tabId, { url: chrome.runtime.getURL('warning.html') });
    const loc = await chrome.storage.local.get(['stats', 'history']);
    const stats = loc.stats || newStats(), history = loc.history || [];
    stats.blocked = (stats.blocked || 0) + 1; stats.tech[b.tech] = (stats.tech[b.tech] || 0) + 1;
    if ((await getSettings()).history !== false) { history.unshift({ id: 'blk:' + d.tabId + ':' + Date.now(), t: Date.now(), host: b.host, verdict: 'dangerous', score: b.score, tech: b.tech, techs: [b.tech], reasons: b.reasons, kind: 'blocked' }); history.length = Math.min(history.length, 500); }
    await chrome.storage.local.set({ stats, history });
  } catch {}
});

// ---- navigation ---------------------------------------------------------------------------------------
async function startTab(tabId, url, keepPage) {
  const s = await getSettings();
  const prev = keepPage ? await load(tabId) : null;
  const a = PG.analyzeUrl(url);
  const st = { url, nav: Date.now(), unsupported: !!a.unsupported, disabled: s.protection === false, urlFindings: a.findings, sbFindings: [],
    pageFindings: prev ? prev.pageFindings : [], ml: null, collects: prev ? prev.collects : false, pageLLR: prev ? prev.pageLLR : null,
    pagePct: prev ? prev.pagePct : null, qr: prev ? prev.qr : [], qrFindings: prev ? prev.qrFindings : [] };
  await update(tabId, st);                       // instant rule-based verdict
  if (a.unsupported || st.disabled) return;
  st.ml = await runMl(url);                      // then the AI models
  await update(tabId, st, { record: true });
  const sb = await safeBrowsing(url, false);
  if (sb.length) { st.sbFindings = sb; await update(tabId, st, { record: true }); }
}

chrome.webNavigation.onCommitted.addListener((d) => { if (d.frameId === 0) startTab(d.tabId, d.url, false); });
chrome.webNavigation.onHistoryStateUpdated.addListener((d) => { if (d.frameId === 0) startTab(d.tabId, d.url, true); });
chrome.tabs.onRemoved.addListener((id) => chrome.storage.session.remove(key(id)));

async function getState(tabId) {
  let st = await load(tabId);
  if (!st) {
    const tab = await chrome.tabs.get(tabId);
    await startTab(tabId, tab.url || '', false);
    st = await load(tabId);
  }
  return st;
}

// ---- online learning from user feedback ------------------------------------------------------------
async function feedback(tabId, label) {
  const st = await getState(tabId);
  if (st.unsupported || st.disabled) return makeReport(st);
  const s = await chrome.storage.local.get(['fusion', 'lists']);
  const w = { ...DEFAULT_FUSION, ...(s.fusion || {}) };
  const lists = { allow: [], block: [], ...(s.lists || {}) };
  const { x, p } = fuse(st, w);
  const err = (label === 'phishing' ? 1 : 0) - p, lr = 0.2;       // one SGD step on the log-loss
  const clip = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  w.b = clip(w.b + lr * err * x[0], -6, 1);
  w.w1 = clip(w.w1 + lr * err * x[1], 0, 1.5);
  w.w2 = clip(w.w2 + lr * err * x[2], 0.3, 4);
  w.w3 = clip(w.w3 + lr * err * x[3], 0, 1.2);
  w.n = (w.n || 0) + 1;
  const reg = PG.registrable(new URL(st.url).hostname);
  lists.allow = lists.allow.filter((d) => d !== reg);
  lists.block = lists.block.filter((d) => d !== reg);
  (label === 'phishing' ? lists.block : lists.allow).push(reg);
  await chrome.storage.local.set({ fusion: w, lists });
  const r = await makeReport(st);
  setBadge(tabId, r);
  await record(st, r); await save(tabId, st);
  return r;
}

// ---- download protection ----------------------------------------------------------------------------
if (chrome.downloads) chrome.downloads.onCreated.addListener(async (item) => {
  try {
    const s = await getSettings();
    if (s.protection === false || s.downloads === false) return;
    const url = item.finalUrl || item.url;
    const models = await loadModels();
    let host = ''; try { host = new URL(url).hostname; } catch {}
    const ml = models && host ? PG.ml.analyzeHost(host, models) : null;
    const a = PG.assessDownload({ url, filename: item.filename }, ml);
    if (a.level === 'none') return;
    const loc = await chrome.storage.local.get(['stats', 'history']);
    const stats = loc.stats || newStats(), history = loc.history || [];
    stats.downloadsFlagged = (stats.downloadsFlagged || 0) + 1;
    stats.tech['Risky download'] = (stats.tech['Risky download'] || 0) + 1;
    if (s.history !== false) {
      history.unshift({ id: 'dl:' + item.id, t: Date.now(), host: a.host, verdict: a.level === 'high' ? 'dangerous' : 'suspicious', score: a.level === 'high' ? 90 : 45,
        tech: 'Risky download', techs: ['Risky download'], reasons: a.reasons.slice(0, 3), kind: 'download', file: a.file });
      history.length = Math.min(history.length, 500);
    }
    await chrome.storage.local.set({ stats, history });
    if (a.level === 'high') {
      try { await chrome.downloads.pause(item.id); } catch {}
      if (chrome.notifications) chrome.notifications.create({ type: 'basic', iconUrl: 'icons/icon128.png', title: 'PhishGuard paused a risky download',
        message: a.file + ' from ' + a.host + ': ' + (a.reasons[0] || 'looks unsafe') + '. Resume it from the Downloads page only if you trust the source.' });
    }
  } catch {}
});

// ---- messages ------------------------------------------------------------------------------------------
const fromExtensionPage = (sender) => sender.id === chrome.runtime.id && typeof sender.url === 'string' && sender.url.startsWith(chrome.runtime.getURL(''));
const fromContentScript = (sender) => sender.id === chrome.runtime.id && !!sender.tab && typeof sender.url === 'string' && /^https?:/i.test(sender.url);

chrome.runtime.onMessage.addListener((msg, sender, send) => {
  (async () => {
    if (!msg || typeof msg.type !== 'string') return send({ report: null });
    const s = await getSettings();
    if (msg.type === 'PAGE_REPORT') {
      if (!fromContentScript(sender)) return send({ report: null });          // only our own content scripts may submit page evidence
      const clean = PG.sanitizePageMsg(msg);
      const st = await getState(sender.tab.id);
      if (st.disabled) return send({ report: await makeReport(st) });
      st.pageFindings = clean.findings;
      await applyPage(st, clean.pf);
      await applyQr(st, clean.qr, s);
      return send({ report: await update(sender.tab.id, st, { record: true }) });
    }
    if (!fromExtensionPage(sender)) return send({ report: null });            // everything else: popup, dashboard, warning page only
    const tabId = Number.isInteger(msg.tabId) ? msg.tabId : null;
    if (msg.type === 'GET_REPORT' && tabId !== null) {
      send({ report: await makeReport(await getState(tabId)) });
    } else if (msg.type === 'FEEDBACK' && tabId !== null && (msg.label === 'safe' || msg.label === 'phishing')) {
      send({ report: await feedback(tabId, msg.label) });
    } else if (msg.type === 'RESCAN' && tabId !== null) {
      const tab = await chrome.tabs.get(tabId);
      await startTab(tabId, tab.url, false);
      const st = await load(tabId);
      if (!st.disabled && !st.unsupported) {
        st.sbFindings = await safeBrowsing(tab.url, true);
        try {
          const r = PG.sanitizePageMsg(await chrome.tabs.sendMessage(tabId, { type: 'RESCAN' }));
          st.pageFindings = r.findings;
          await applyPage(st, r.pf);
          await applyQr(st, r.qr, s);
        } catch {}
      }
      send({ report: await update(tabId, st, { record: true }) });
    } else if (msg.type === 'GET_BLOCK' && tabId !== null) {
      const b = (await chrome.storage.session.get('blk:' + tabId))['blk:' + tabId];
      send({ block: b ? { host: b.host, score: b.score, reasons: b.reasons } : null });
    } else if (msg.type === 'BYPASS' && tabId !== null) {                       // "continue anyway": 10 minutes for this domain
      const b = (await chrome.storage.session.get('blk:' + tabId))['blk:' + tabId];
      if (!b) return send({ url: null });
      const { bypass = {} } = await chrome.storage.session.get(bypassKey);
      bypass[b.reg] = Date.now() + 10 * 60 * 1000; await chrome.storage.session.set({ [bypassKey]: bypass });
      send({ url: b.url });
    } else if (msg.type === 'TRUST' && tabId !== null) {                        // "this site is safe": remember permanently
      const b = (await chrome.storage.session.get('blk:' + tabId))['blk:' + tabId];
      if (!b) return send({ url: null });
      const loc = await chrome.storage.local.get('lists'); const lists = { allow: [], block: [], ...(loc.lists || {}) };
      lists.block = lists.block.filter((d) => d !== b.reg); if (!lists.allow.includes(b.reg)) lists.allow.push(b.reg);
      await chrome.storage.local.set({ lists });
      send({ url: b.url });
    } else send({ report: null });
  })().catch(() => send({ report: null }));
  return true;
});
