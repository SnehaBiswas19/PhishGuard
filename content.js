// Isolated-world content script: inspects the page DOM and reports to the service worker.
(() => {
  'use strict';
  if (window.top !== window || !self.PG) return;
  const PG = self.PG;

  // ---- signals coming from hook.js -------------------------------------------------
  const signals = new Set();
  window.addEventListener('__pg_signal', (e) => { if (typeof e.detail === 'string') signals.add(e.detail); });

  const SIGNAL_FINDINGS = {
    canvas_fp: [12, 'privacy', 'Canvas fingerprinting', 'The page draws on a hidden canvas and reads it back, a technique used to identify your device without cookies.'],
    audio_fp: [8, 'privacy', 'Audio fingerprinting', 'The page probes your audio stack to build a device fingerprint.'],
    webrtc: [6, 'privacy', 'Opens a WebRTC connection', 'WebRTC can expose your real IP address, even behind a VPN.'],
    geo: [5, 'privacy', 'Asks for your location', 'The page requested geolocation access.'],
    clip_read: [12, 'privacy', 'Reads your clipboard', 'The page tried to read what you last copied.'],
    clip_write: [15, 'phishing', 'Writes to your clipboard without a click', 'Scam pages plant commands in the clipboard and then tell you to paste them. Do not paste anything you did not copy yourself.'],
    keylisten: [6, 'privacy', 'Listens to every keystroke on the page', 'Several page-wide key listeners were registered. Many sites do this for shortcuts, but keyloggers work the same way.'],
    auto_download: [15, 'malware', 'Starts a download on its own', 'A file download was triggered by script without you clicking anything.']
  };

  // ---- DOM scan --------------------------------------------------------------------
  function scan() {
    const out = [];
    const add = (id, points, category, title, detail) => out.push({ id, points, category, title, detail });
    const host = location.hostname.toLowerCase();
    if (PG.isLocalHost(host)) return out;
    const hereReg = PG.registrable(host);
    const isHttp = location.protocol === 'http:';
    const regOf = (h) => PG.registrable(h);

    const pwField = document.querySelector('input[type="password"]');
    const cardField = document.querySelector('input[autocomplete^="cc-"], input[name*="cvv" i], input[name*="cvc" i], input[name*="cardnumber" i]');

    if (isHttp && pwField) add('pw-http', 30, 'phishing', 'Password box on an unencrypted page', 'Your password would travel in plain text.');
    if (isHttp && cardField) add('card-http', 30, 'phishing', 'Payment fields on an unencrypted page', 'Card details would travel in plain text.');

    // Forms that collect passwords
    let crossForm = false, insecureForm = false, ipForm = false;
    document.querySelectorAll('form').forEach((f) => {
      if (!f.querySelector('input[type="password"]')) return;
      let a;
      try { a = new URL(f.getAttribute('action') || location.href, location.href); } catch { return; }
      if (!/^https?:$/.test(a.protocol)) return;
      const ar = regOf(a.hostname);
      if (PG.isIp(a.hostname)) ipForm = true;
      else if (ar !== hereReg && !PG.isKnownBrandDomain(ar)) crossForm = true;
      if (location.protocol === 'https:' && a.protocol === 'http:') insecureForm = true;
    });
    if (crossForm) add('form-cross', 35, 'phishing', 'Login form sends your password to another site', 'The form on this page submits to a different domain than the one in your address bar.');
    if (ipForm) add('form-ip', 30, 'phishing', 'Login form sends data to a raw IP address', 'Legitimate services do not collect passwords on bare IP addresses.');
    if (insecureForm) add('form-insecure', 20, 'phishing', 'Login form submits over HTTP', 'The page is secure but the form posts to an unencrypted address.');

    // Page claims to be a known brand
    if (pwField) {
      const meta = document.querySelector('meta[property="og:site_name"]');
      const text = ((document.title || '') + ' ' + (meta ? meta.content : '')).toLowerCase();
      for (const brand of Object.keys(PG.BRANDS)) {
        if (!PG.isLegitFor(brand, hereReg) && new RegExp('\\b' + brand + '\\b').test(text)) {
          add('brand-page-' + brand, 30, 'phishing', 'Sign-in page imitates ' + brand, 'The page title mentions ' + brand + ' and asks for a password, but the site is ' + hereReg + '.');
          break;
        }
      }
    }

    // Hidden third-party iframes
    let hiddenFrames = 0;
    document.querySelectorAll('iframe[src]').forEach((fr) => {
      let h; try { h = new URL(fr.src, location.href).hostname; } catch { return; }
      if (regOf(h) === hereReg) return;
      const r = fr.getBoundingClientRect(); const cs = getComputedStyle(fr);
      if ((r.width <= 2 && r.height <= 2) || cs.display === 'none' || cs.visibility === 'hidden') hiddenFrames++;
    });
    if (hiddenFrames) add('hidden-iframe', 15, 'malware', 'Hidden frame from another site', hiddenFrames + ' invisible frame(s) load content from outside this site, a trick used for drive-by attacks and silent tracking.');

    // Links whose visible text lies about the destination
    let mism = 0;
    for (const a of Array.from(document.links).slice(0, 600)) {
      const m = (a.textContent || '').trim().match(/^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[\/:?#]|$)/i);
      if (!m) continue;
      let h; try { h = new URL(a.href).hostname; } catch { continue; }
      if (regOf(m[1].toLowerCase()) !== regOf(h)) mism++;
    }
    if (mism) add('link-mismatch', mism >= 3 ? 15 : 12, 'phishing', 'Links that show one address but go to another', mism + ' link(s) display a web address that differs from where they lead.');

    // Scripts
    const scripts = Array.from(document.scripts);
    const minerRe = /coinhive|coin-hive|cryptoloot|crypto-loot|minero\.cc|webminepool|jsecoin|authedmine/i;
    let miner = false, obf = false, mixed = false;
    const thirdParty = new Set();
    for (const s of scripts) {
      if (s.src) {
        if (minerRe.test(s.src)) miner = true;
        try {
          const u = new URL(s.src, location.href);
          if (location.protocol === 'https:' && u.protocol === 'http:') mixed = true;
          const r = regOf(u.hostname);
          if (r !== hereReg) thirdParty.add(r);
        } catch {}
      } else {
        const t = s.textContent || '';
        if (t.length > 20000) { if (minerRe.test(t.slice(0, 20000))) miner = true; }
        else if (minerRe.test(t)) miner = true;
        if (/eval\(\s*(atob|unescape|String\.fromCharCode)/.test(t) || /document\.write\(\s*unescape/.test(t) || /(\\x[0-9a-f]{2}){20,}/i.test(t) || (t.match(/_0x[a-f0-9]{4,6}/g) || []).length > 40) obf = true;
      }
    }
    document.querySelectorAll('iframe[src]').forEach((fr) => { try { const r = regOf(new URL(fr.src, location.href).hostname); if (r !== hereReg) thirdParty.add(r); } catch {} });

    if (miner) add('miner', 45, 'malware', 'Cryptocurrency miner detected', 'A script that mines coins with your CPU was found on this page.');
    if (obf) add('obfuscated', 10, 'malware', 'Heavily obfuscated JavaScript', 'The page runs scrambled code that is hard to inspect. Malware often does this; some legitimate protection tools do too.');
    if (mixed) add('mixed', 10, 'connection', 'Loads scripts over HTTP on a secure page', 'Anyone on the network can swap those scripts for malicious ones.');

    // Meta-refresh redirect to another site
    const mr = document.querySelector('meta[http-equiv="refresh" i]');
    if (mr) {
      const m = (mr.content || '').match(/url\s*=\s*['"]?([^'"]+)/i);
      try { if (m && regOf(new URL(m[1], location.href).hostname) !== hereReg) add('meta-redirect', 10, 'phishing', 'Automatically redirects to another site', 'The page forwards you elsewhere without a click.'); } catch {}
    }

    if (document.oncontextmenu || (document.body && document.body.oncontextmenu) || (document.body && /return\s+false/.test(document.body.getAttribute('oncontextmenu') || ''))) {
      add('no-rightclick', 4, 'phishing', 'Right-click is disabled', 'Scam pages often block right-click to stop you from inspecting them.');
    }

    // Page-structure features common in phishing-detection research (only meaningful with a password box)
    if (pwField) {
      const icon = document.querySelector('link[rel~="icon" i]');
      try { if (icon && regOf(new URL(icon.href, location.href).hostname) !== hereReg) add('ext-favicon', 10, 'phishing', 'Icon borrowed from another site', 'The tab icon is loaded from a different domain, a common sign of a cloned page.'); } catch {}
      const anchors = Array.from(document.querySelectorAll('a')).slice(0, 400);
      const dead = anchors.filter((a) => { const h = (a.getAttribute('href') || '').trim().toLowerCase(); return h === '' || h === '#' || h.startsWith('javascript:'); }).length;
      if (anchors.length >= 5 && dead / anchors.length > 0.5) add('dead-links', 10, 'phishing', 'Most links go nowhere', Math.round((dead / anchors.length) * 100) + '% of links are empty or do nothing. Cloned pages often keep the layout but not the links.');
      const res = Array.from(document.querySelectorAll('img[src], script[src], link[rel="stylesheet"][href]')).slice(0, 300);
      const ext = res.filter((n) => { try { return regOf(new URL(n.src || n.href, location.href).hostname) !== hereReg; } catch { return false; } }).length;
      if (res.length >= 8 && ext / res.length > 0.85) add('ext-resources', 10, 'phishing', 'Page is built from other sites\' files', Math.round((ext / res.length) * 100) + '% of images, scripts and styles come from other domains.');
    }

    // Trackers
    const trackers = [...thirdParty].filter((d) => PG.TRACKERS.has(d));
    const replay = trackers.filter((d) => PG.SESSION_REPLAY.has(d));
    if (replay.length) add('replay', 6, 'privacy', 'Session recording', 'Tools like ' + replay.join(', ') + ' can record your clicks, scrolling and sometimes typing.');
    if (trackers.length >= 5) add('trackers', 6, 'privacy', 'Many third-party trackers (' + trackers.length + ')', trackers.slice(0, 6).join(', ') + (trackers.length > 6 ? ', ...' : ''));
    else if (trackers.length) add('trackers', 2, 'privacy', 'Third-party trackers (' + trackers.length + ')', trackers.join(', '));

    // Signals from hook.js
    for (const s of signals) {
      const d = SIGNAL_FINDINGS[s];
      if (d) add('sig-' + s, d[0], d[1], d[2], d[3]);
    }
    return out;
  }

  // ---- page-structure features for the trained page model (definitions follow the UCI dataset) ----
  function pageFeatures() {
    const hereReg = PG.registrable(location.hostname.toLowerCase());
    const external = (u) => {
      try { const x = new URL(u, location.href); return /^https?:$/.test(x.protocol) && PG.registrable(x.hostname) !== hereReg; } catch { return false; }
    };
    const pct = (arr, test) => (arr.length ? (arr.filter(test).length / arr.length) * 100 : 0);

    const anchors = Array.from(document.querySelectorAll('a')).slice(0, 600);
    const anchorPct = pct(anchors, (a) => {
      const h = (a.getAttribute('href') || '').trim().toLowerCase();
      return h === '' || h === '#' || h === '#content' || h === '#skip' || h.startsWith('javascript:') || external(h);
    });
    const objs = Array.from(document.querySelectorAll('img[src], audio[src], video[src], source[src], embed[src], iframe[src]')).slice(0, 400);
    const requestPct = pct(objs, (n) => external(n.getAttribute('src')));
    const tagsEl = Array.from(document.querySelectorAll('script[src], link[href], meta[content^="http"]')).slice(0, 400);
    const tagsPct = pct(tagsEl, (n) => external(n.getAttribute('src') || n.getAttribute('href') || n.getAttribute('content')));

    const pwForms = Array.from(document.querySelectorAll('form')).filter((f) => f.querySelector('input[type="password"]'));
    let sfh = 1;
    for (const f of pwForms) {
      const a = (f.getAttribute('action') || '').trim().toLowerCase();
      if (a === '' || a === 'about:blank') { sfh = -1; break; }
      if (external(a)) sfh = Math.min(sfh, 0);
    }
    const levels = {
      anchor: anchorPct < 31 ? 1 : anchorPct <= 67 ? 0 : -1,
      request: requestPct < 22 ? 1 : -1,
      tags: tagsPct < 17 ? 1 : tagsPct <= 81 ? 0 : -1,
      sfh
    };
    const collects = !!document.querySelector('input[type="password"], input[autocomplete^="cc-"], input[name*="cvv" i], input[name*="cardnumber" i]');
    return { levels, pct: { anchor: Math.round(anchorPct), request: Math.round(requestPct), tags: Math.round(tagsPct) }, collects };
  }

  // ---- QR codes (decoded locally with jsQR) --------------------------------------------------
  async function decodeEl(el) {
    const max = 600;
    let w, h, src = null, drawable = el;
    if (el instanceof HTMLImageElement) {
      if (!el.complete || !el.naturalWidth) return null;
      w = el.naturalWidth; h = el.naturalHeight; src = el.currentSrc || el.src;
    } else if (el instanceof HTMLCanvasElement) { w = el.width; h = el.height; }
    else {   // inline <svg>
      const url = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(el));
      drawable = await new Promise((res) => { const i = new Image(); i.onload = () => res(i); i.onerror = () => res(null); i.src = url; });
      if (!drawable) return null;
      const r = el.getBoundingClientRect(); w = Math.round(r.width); h = Math.round(r.height);
    }
    if (!w || !h) return null;
    const k = Math.min(1, max / Math.max(w, h)), up = Math.max(w, h) < 160 ? 2 : 1;
    const c = document.createElement('canvas'); c.width = Math.round(w * k * up); c.height = Math.round(h * k * up);
    const ctx = c.getContext('2d', { willReadFrequently: true });
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, c.width, c.height);
    ctx.imageSmoothingEnabled = false;
    try {
      ctx.drawImage(drawable, 0, 0, c.width, c.height);
      const d = ctx.getImageData(0, 0, c.width, c.height);
      const q = self.jsQR && self.jsQR(d.data, d.width, d.height);
      return { text: q ? q.data : null };
    } catch { return { text: null, remote: /^https?:/i.test(src || '') ? src : null }; }   // cross-origin pixels are unreadable here
  }

  async function scanQr(enabled) {
    if (!enabled || !self.jsQR) return { codes: [], remote: [] };
    const els = Array.from(document.querySelectorAll('img, canvas, svg')).filter((e) => {
      const r = e.getBoundingClientRect();
      return r.width >= 60 && r.height >= 60 && r.width <= 900 && r.height <= 900 && Math.abs(r.width / r.height - 1) < 0.35;
    }).slice(0, 12);
    const codes = new Set(), remote = new Set();
    for (const e of els) {
      try { const r = await decodeEl(e); if (r && r.text) codes.add(r.text.slice(0, 500)); else if (r && r.remote) remote.add(r.remote); } catch {}
      if (codes.size >= 5) break;
    }
    return { codes: [...codes], remote: [...remote].slice(0, 3) };
  }

  // ---- visual: logo recognition + brand-asset hotlinking --------------------------------------
  let logoRefs = null;
  function refs() {
    if (!logoRefs && PG.LOGO_REFS) logoRefs = Object.entries(PG.LOGO_REFS).flatMap(([brand, list]) => list.map((r) => ({ brand, ...PG.logo.prepare(PG.logo.unpack(r.c), r.a, false) })));
    return logoRefs || [];
  }
  async function rasterize(el) {
    let src = el, w, h;
    if (el instanceof HTMLImageElement) { if (!el.complete || !el.naturalWidth) return null; w = el.naturalWidth; h = el.naturalHeight; }
    else if (el instanceof HTMLCanvasElement) { w = el.width; h = el.height; }
    else {
      src = await new Promise((res) => { const i = new Image(); i.onload = () => res(i); i.onerror = () => res(null); i.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(el)); });
      const r = el.getBoundingClientRect(); w = r.width; h = r.height;
    }
    if (!src || !w || !h) return null;
    const k = 64 / Math.max(w, h), c = document.createElement('canvas');
    c.width = Math.max(8, Math.round(w * k)); c.height = Math.max(8, Math.round(h * k));
    const x = c.getContext('2d', { willReadFrequently: true });
    try { x.drawImage(src, 0, 0, c.width, c.height); const d = x.getImageData(0, 0, c.width, c.height); return PG.logo.descriptor(d.data, d.width, d.height); } catch { return null; }   // cross-origin pixels unreadable
  }

  async function scanVisual(enabled) {
    const out = [];
    if (!enabled || !PG.logo) return out;
    const host = location.hostname.toLowerCase();
    if (PG.isLocalHost(host)) return out;
    const hereReg = PG.registrable(host);
    const hasPw = !!document.querySelector('input[type="password"]');
    if (!hasPw) return out;                       // logos only matter on pages that ask for a password
    const add = (id, points, title, detail) => out.push({ id, points, category: 'phishing', title, detail });

    // 1) the page borrows a brand's own images / stylesheets straight from the brand's servers
    const hot = {};
    document.querySelectorAll('img[src], link[rel="stylesheet"][href]').forEach((n) => {
      try { const b = PG.assetBrand(new URL(n.getAttribute('src') || n.getAttribute('href'), location.href)); if (b && !PG.isLegitFor(b, hereReg)) hot[b] = (hot[b] || 0) + 1; } catch {}
    });
    for (const [b, n] of Object.entries(hot)) if (n >= 2) add('asset-hotlink-' + b, 15, 'Borrows ' + b + ' images or styles from its servers', n + ' resources on this ' + hereReg + ' page are loaded directly from ' + b + '. Cloned sign-in pages do this to look authentic.');

    // 2) a recognisable brand logo near the top of a page that is not that brand
    const R = refs();
    if (!R.length) return out;
    const els = Array.from(document.querySelectorAll('img, svg, canvas')).filter((e) => {
      const r = e.getBoundingClientRect();
      return r.width >= 28 && r.height >= 28 && r.width <= 420 && r.height <= 420 && r.top + window.scrollY < 800;
    }).slice(0, 20);
    const found = new Map();
    for (const e of els) {
      const d = await rasterize(e); if (!d) continue;
      const cp = PG.logo.prepare(d.cells, d.aspect, true);
      let best = null;
      for (const r of R) { const sim = PG.logo.similarity(cp, r); const m = sim - (PG.LOGO_TAU[r.brand] || 1); if (m >= 0 && (!best || m > best.m)) best = { m, brand: r.brand }; }
      if (best) { const bb = e.getBoundingClientRect(); found.set(best.brand, Math.max(found.get(best.brand) || 0, Math.max(bb.width, bb.height))); }
    }
    // several brands side by side = a "sign in with ..." row, not an impersonation
    if (found.size === 1) {
      const [brand, size] = [...found.entries()][0];
      if (size >= 40 && !PG.isLegitFor(brand, hereReg)) {
        // a logo match is only strong evidence when the page text also names the brand
        const text = ((document.title || '') + ' ' + Array.from(document.querySelectorAll('h1, h2, h3, img[alt], meta[property="og:site_name"]')).map((n) => n.alt || n.content || n.textContent).join(' ') + ' ' + (document.body ? document.body.innerText.slice(0, 2000) : '')).toLowerCase();
        const named = PG.brandWords(brand).some((w) => new RegExp('\\b' + w + '\\b').test(text));
        if (named) add('logo-' + brand, 30, 'Shows the ' + brand + ' logo but is not ' + brand, 'A ' + brand + ' logo and the name ' + brand + ' appear on ' + hereReg + ', which is not a ' + brand + ' domain.');
        // no brand name in the page text => too weak to report (a single social-login button would trigger it)
      }
    }
    return out;
  }

  // ---- warning banner --------------------------------------------------------------
  async function showBanner(report) {
    if (!report || report.verdict !== 'dangerous' || document.getElementById('__phishguard_banner')) return;
    try { const { banner } = await chrome.storage.sync.get('banner'); if (banner === false) return; } catch {}
    const host = document.createElement('div');
    host.id = '__phishguard_banner';
    host.style.cssText = 'all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;pointer-events:none;';
    const root = host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = `
      :host { all: initial; }
      .wrap { display: flex; justify-content: center; padding: 14px 14px 0; font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
      .card { pointer-events: auto; display: grid; grid-template-columns: auto 1fr; gap: 12px 14px; align-items: start; width: min(600px, 100%); padding: 14px 16px; border-radius: 16px; border: 1px solid #f0c4c4;
        background: #fff; color: #13213b; box-shadow: 0 1px 2px rgba(19,33,59,.08), 0 18px 48px rgba(19,33,59,.22); animation: in .45s cubic-bezier(.2,.8,.2,1) both; }
      .ic { width: 40px; height: 40px; border-radius: 12px; background: #d9363a; color: #fff; display: grid; place-items: center; }
      .ic svg { width: 22px; height: 22px; fill: none; stroke: currentColor; stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round; }
      h1 { margin: 1px 0 2px; font-size: 15px; font-weight: 650; letter-spacing: -.01em; } h1 span { color: #d9363a; }
      p { margin: 0; color: #4a5873; font-size: 13.5px; }
      .acts { grid-column: 2; display: flex; gap: 8px; margin-top: 2px; }
      button { font: inherit; font-weight: 600; font-size: 13px; height: 32px; padding: 0 14px; border-radius: 9px; cursor: pointer; border: 1px solid #c6cfdd; background: transparent; color: #13213b; }
      button.p { background: #13213b; border-color: #13213b; color: #fff; } button:hover { filter: brightness(1.08); } button:focus-visible { outline: 3px solid rgba(45,91,255,.45); outline-offset: 1px; }
      @keyframes in { from { opacity: 0; transform: translateY(-14px) scale(.98); } }
      @media (prefers-color-scheme: dark) { .card { background: #131c30; color: #e8edf7; border-color: #5a2a30; box-shadow: 0 18px 48px rgba(0,0,0,.55); } p { color: #aab6cc; } h1 span { color: #ff6b6f; } .ic { background: #e5484d; }
        button { border-color: #31425f; color: #e8edf7; } button.p { background: #e8edf7; border-color: #e8edf7; color: #13213b; } }
      @media (prefers-reduced-motion: reduce) { .card { animation: none; } }`;
    const wrap = document.createElement('div'); wrap.className = 'wrap';
    const card = document.createElement('div'); card.className = 'card'; card.setAttribute('role', 'alert');
    const ic = document.createElement('div'); ic.className = 'ic';
    const SVG = 'http://www.w3.org/2000/svg', svg = document.createElementNS(SVG, 'svg'); svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('aria-hidden', 'true');
    for (const d of ['M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z', 'm14.5 9.5-5 5', 'm9.5 9.5 5 5']) { const p = document.createElementNS(SVG, 'path'); p.setAttribute('d', d); svg.append(p); }
    ic.append(svg);
    const body = document.createElement('div');
    const h = document.createElement('h1'); h.append('Dangerous site ', Object.assign(document.createElement('span'), { textContent: '· ' + report.score + '% risk' }));
    const why = report.findings.slice(0, 2).map((f) => f.title);
    if (!why.length && report.ml) why.push('AI models rate this address ' + Math.round(report.ml.p * 100) + '% likely phishing');
    const msg = document.createElement('p'); msg.textContent = (why.length ? why.join('. ') + '. ' : '') + 'Do not enter passwords or payment details.';
    body.append(h, msg);
    const acts = document.createElement('div'); acts.className = 'acts';
    const leave = document.createElement('button'); leave.className = 'p'; leave.textContent = 'Leave this site'; leave.onclick = () => { location.href = 'about:blank'; };
    const dismiss = document.createElement('button'); dismiss.textContent = 'Dismiss'; dismiss.onclick = () => host.remove();
    acts.append(leave, dismiss);
    card.append(ic, body, acts); wrap.append(card); root.append(style, wrap);
    (document.documentElement || document).appendChild(host);
  }

  async function report() {
    try {
      const st = await chrome.storage.sync.get(['qr', 'visual']);
      const res = await chrome.runtime.sendMessage({ type: 'PAGE_REPORT', findings: [...scan(), ...(await scanVisual(st.visual !== false))], pf: pageFeatures(), qr: await scanQr(st.qr !== false) });
      if (res && res.report) showBanner(res.report);
    } catch {}
  }

  const run = () => { report(); setTimeout(report, 4000); };
  if (document.readyState === 'complete') run();
  else window.addEventListener('load', () => setTimeout(run, 300), { once: true });

  chrome.runtime.onMessage.addListener((msg, _s, send) => {
    if (msg && msg.type === 'RESCAN') {
      (async () => {
        const st = await chrome.storage.sync.get(['qr', 'visual']).catch(() => ({}));
        send({ findings: [...scan(), ...(await scanVisual(st.visual !== false))], pf: pageFeatures(), qr: await scanQr(st.qr !== false) });
      })();
      return true;
    }
  });
})();
