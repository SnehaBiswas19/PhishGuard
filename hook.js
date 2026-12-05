// Runs in the PAGE's own JavaScript world at document_start so it can observe
// privacy-invasive API calls. It only reports signals; it never changes behaviour.
(() => {
  const seen = new Set();
  const signal = (t) => {
    if (seen.has(t)) return;
    seen.add(t);
    try { window.dispatchEvent(new CustomEvent('__pg_signal', { detail: t })); } catch (e) {}
  };
  const wrap = (proto, name, fn) => {
    try {
      const orig = proto && proto[name];
      if (typeof orig !== 'function') return;
      proto[name] = function (...args) { try { fn.call(this, args); } catch (e) {} return orig.apply(this, args); };
    } catch (e) {}
  };
  const wrapCtor = (name, type) => {
    try {
      const Orig = window[name];
      if (!Orig) return;
      window[name] = new Proxy(Orig, { construct(t, a, n) { signal(type); return Reflect.construct(t, a, n); } });
    } catch (e) {}
  };

  // Canvas fingerprinting: reading pixels from a canvas that is never shown.
  wrap(HTMLCanvasElement.prototype, 'toDataURL', function () { if (!this.isConnected) signal('canvas_fp'); });
  wrap(HTMLCanvasElement.prototype, 'toBlob', function () { if (!this.isConnected) signal('canvas_fp'); });
  wrap(CanvasRenderingContext2D.prototype, 'getImageData', function () { if (this.canvas && !this.canvas.isConnected) signal('canvas_fp'); });
  wrapCtor('OfflineAudioContext', 'audio_fp');
  wrapCtor('RTCPeerConnection', 'webrtc');

  if (window.Geolocation) {
    wrap(Geolocation.prototype, 'getCurrentPosition', () => signal('geo'));
    wrap(Geolocation.prototype, 'watchPosition', () => signal('geo'));
  }
  if (window.Clipboard) {
    wrap(Clipboard.prototype, 'readText', () => signal('clip_read'));
    wrap(Clipboard.prototype, 'read', () => signal('clip_read'));
    // Copying without a click is how "paste this command" scams plant payloads.
    wrap(Clipboard.prototype, 'writeText', () => { if (!(navigator.userActivation && navigator.userActivation.isActive)) signal('clip_write'); });
  }
  // Silent file downloads
  wrap(HTMLAnchorElement.prototype, 'click', function () { if (this.hasAttribute('download') && !this.isConnected) signal('auto_download'); });

  // Global keystroke listeners
  let keyListeners = 0;
  wrap(EventTarget.prototype, 'addEventListener', function (args) {
    const type = args[0];
    if ((type === 'keydown' || type === 'keypress' || type === 'keyup') && (this === document || this === window || this === document.body)) {
      if (++keyListeners >= 3) signal('keylisten');
    }
  });
})();
