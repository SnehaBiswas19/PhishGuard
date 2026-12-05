// Shown instead of a site rated dangerous BEFORE it loads. Content comes from the service worker (session storage), never from the URL.
const $ = (id) => document.getElementById(id);
const { el, icon } = PGUI;
PGUI.buildDial($('dial')); PGUI.setDial($('dial'), 0, { idle: true });
const safeGo = (url) => { try { const u = new URL(url); if (u.protocol === 'http:' || u.protocol === 'https:') location.replace(u.href); } catch {} };   // never navigate to javascript:, data:, file: ...
(async () => {
  const tab = await chrome.tabs.getCurrent();
  const { block } = await chrome.runtime.sendMessage({ type: 'GET_BLOCK', tabId: tab.id });
  if (!block) { $('host').textContent = 'This page'; $('reasons').append(el('li', '', 'The warning details are no longer available. Close this tab or go back.')); return; }
  PGUI.setHost($('host'), block.host);
  setTimeout(() => PGUI.setDial($('dial'), block.score), 150);
  for (const r of block.reasons) { const li = el('li'); li.append(icon('circle-x'), el('span', '', r)); $('reasons').append(li); }
  $('back').addEventListener('click', () => { if (history.length > 1) history.back(); else location.replace('about:blank'); });
  $('continue').addEventListener('click', async () => { const r = await chrome.runtime.sendMessage({ type: 'BYPASS', tabId: tab.id }); if (r && r.url) safeGo(r.url); });
  $('trust').addEventListener('click', async () => { const r = await chrome.runtime.sendMessage({ type: 'TRUST', tabId: tab.id }); if (r && r.url) safeGo(r.url); });
  $('back').focus();
})();
