const $ = (id) => document.getElementById(id);
const { el, icon } = PGUI;
const VERDICT = {
  safe: ['Looks safe', 'No major warning signs were found.'],
  suspicious: ['Be careful', 'Treat sign-in forms and downloads on this page with care.'],
  dangerous: ['Dangerous', 'Do not enter passwords, codes or payment details here.'],
  unsupported: ['Nothing to check', 'PhishGuard checks http and https pages only.'],
  off: ['Protection is off', 'Turn it on in the dashboard settings.']
};
const CHECK_ICON = { url: 'link', domain: 'globe', page: 'layout-template', behaviour: 'activity', visual: 'eye', qr: 'qr-code', sb: 'badge-check' };
const GROUPS = { phishing: 'Phishing signs', malware: 'Malware signs', privacy: 'Data collection', connection: 'Connection' };
PGUI.buildDial($('dial')); PGUI.setDial($('dial'), 0, { idle: true });

function reasonsOf(r) {
  const out = [];
  for (const f of r.findings.filter((x) => x.category !== 'privacy').slice(0, 3)) out.push({ tone: f.severity, icon: f.severity === 'high' ? 'circle-x' : 'triangle-alert', text: f.title });
  if (r.ml && !r.ml.known) for (const x of r.ml.reasons.slice(0, 2)) if (!out.some((o) => o.text.toLowerCase().includes(x.label.toLowerCase().slice(0, 14)))) out.push({ tone: 'ai', icon: 'brain-circuit', text: x.label + ' (AI)' });
  if (r.page && r.page.applied && r.page.p >= 0.7 && !out.some((o) => /page/i.test(o.text))) out.push({ tone: 'high', icon: 'layout-template', text: 'Page structure resembles a cloned login page' });
  return out.slice(0, 5);
}

function renderWhy(r) {
  const ul = $('why'); ul.replaceChildren();
  const list = reasonsOf(r);
  const on = r.verdict !== 'unsupported' && r.verdict !== 'off';
  $('whyBox').hidden = !on;
  if (!on) return;
  if (!list.length) { $('whyBox').hidden = true; return; }      // nothing to explain
  for (const x of list) { const li = el('li', x.tone); li.append(icon(x.icon), el('span', '', x.text)); ul.append(li); }
}

function renderChecks(r) {
  const ul = $('checks'); ul.replaceChildren();
  const comps = r.components || [], shown = comps.filter((c) => c.level !== 'na'), hidden = comps.filter((c) => c.level === 'na');
  $('checksBox').hidden = !comps.length;
  for (const c of shown) {
    const li = el('li'); const t = el('div'); t.append(el('b', '', c.name), el('small', '', c.note));
    li.append(icon(CHECK_ICON[c.id] || 'shield'), t, PGUI.level(c.level)); ul.append(li);
  }
  const na = $('naline'); na.hidden = !hidden.length;
  na.textContent = hidden.length ? 'Not applicable here: ' + hidden.map((c) => c.name).join(', ') : '';
}

function bar(label, p, ens) {
  const row = el('div', 'm' + (ens ? ' ens' : '')); row.dataset.zone = PGUI.zoneOf(p * 100);
  const t = el('div', 't'), i = el('i'); t.append(i);
  row.append(el('span', '', label), t, el('b', 'num', Math.round(p * 100) + '%'));
  requestAnimationFrame(() => requestAnimationFrame(() => (i.style.width = Math.max(2, Math.round(p * 100)) + '%')));
  return row;
}

function renderDetails(r) {
  const on = r.verdict !== 'unsupported' && r.verdict !== 'off';
  $('more').hidden = !on;
  const ai = $('ai'), models = $('models'); models.replaceChildren();
  const pageOn = r.page && r.page.applied;
  ai.hidden = !(r.ml || pageOn);
  if (r.ml) {
    if (r.ml.known) models.append(el('p', 'muted', 'A well-known, popular domain: the address models treat it as low risk.'));
    else models.append(bar('LightGBM trees', r.ml.gbm), bar('Neural network', r.ml.nn), bar('Combined', r.ml.p, true));
  }
  if (pageOn) models.append(bar('Page structure', r.page.p));
  $('aiNote').textContent = pageOn ? 'Page structure: ' + r.page.pct.anchor + '% of links lead elsewhere or nowhere, ' + r.page.pct.request + '% of files come from other sites.' : '';

  const q = $('qrList'); q.replaceChildren(); $('qr').hidden = !(r.qr && r.qr.length);
  for (const c of r.qr || []) { const li = el('li'); li.append(icon(c.kind === 'upi' ? 'sparkles' : 'qr-code'), document.createTextNode(' ')); const s = el('span', 'mono', c.kind === 'url' ? (c.host || 'link') : c.kind === 'upi' ? 'UPI payment request' : 'other data'); li.append(s, el('span', 'faint', c.kind === 'url' ? '  ' + c.verdict : '')); q.append(li); }

  const box = $('findings'); box.replaceChildren();
  for (const cat of Object.keys(GROUPS)) {
    const list = r.findings.filter((f) => f.category === cat); if (!list.length) continue;
    const g = el('div', 'fgroup'); g.append(el('h3', '', GROUPS[cat]));
    for (const f of list) {
      const d = el('details', 'finding'), s = el('summary');
      s.append(el('span', 'sev ' + f.severity), el('span', '', f.title), el('span', 'pts num', '+' + f.points));
      d.append(s, el('p', '', f.detail)); g.append(d);
    }
    box.append(g);
  }
}

function render(r) {
  document.body.dataset.v = r.verdict;
  const idle = r.verdict === 'unsupported' || r.verdict === 'off';
  PGUI.setDial($('dial'), r.score, { idle });
  const [word, line] = VERDICT[r.verdict] || VERDICT.unsupported;
  $('verdict').textContent = word;
  $('summary').textContent = r.userList === 'allow' ? 'You marked this site as safe.' : r.userList === 'block' ? 'You reported this site as phishing.' : line;
  $('hostline').hidden = !r.host || idle;
  if (r.host) { PGUI.setHost($('host'), r.host); const https = (r.url || '').startsWith('https:'); $('hostline').classList.toggle('insecure', !https); $('lockIcon').querySelector('use').setAttribute('href', 'icons/sprite.svg#' + (https ? 'lock' : 'lock-open')); $('hostline').title = https ? 'Encrypted connection' : 'Not encrypted'; }
  renderWhy(r); renderChecks(r); renderDetails(r);
  $('fb').hidden = idle;
  const learned = $('learned'); learned.hidden = !r.learned;
  learned.textContent = r.learned ? 'The blending model has adapted to ' + r.learned + ' of your feedback ' + (r.learned === 1 ? 'click' : 'clicks') + ' (stored only on this device).' : '';
}

async function activeTabId() { const [t] = await chrome.tabs.query({ active: true, currentWindow: true }); return t && t.id; }
async function send(type, extra) {
  const tabId = await activeTabId();
  if (tabId == null) return;
  const res = await chrome.runtime.sendMessage({ type, tabId, ...extra });
  if (res && res.report) render(res.report);
  else { $('verdict').textContent = 'Could not check this page'; $('summary').textContent = 'Reload the tab and try again.'; }
}

$('rescan').addEventListener('click', async () => {
  const b = $('rescan'); b.disabled = true; b.classList.add('spinning');
  await send('RESCAN');
  b.disabled = false; b.classList.remove('spinning');
});
$('markSafe').addEventListener('click', () => send('FEEDBACK', { label: 'safe' }));
$('markBad').addEventListener('click', () => send('FEEDBACK', { label: 'phishing' }));
$('dashboard').addEventListener('click', () => chrome.runtime.openOptionsPage());
send('GET_REPORT');
