# PhishGuard security model

## What the extension protects, and from whom
| Asset | Threat | Mitigation |
|---|---|---|
| The user's credentials / payment data | Phishing, cloned login pages, QR phishing, risky downloads | Detection + warning + pre-load blocking (this project's purpose) |
| The browser's privileged context (service worker, `host_permissions` on all sites) | A **malicious web page** trying to use the extension as a proxy or to poison it | See "Hardening" |
| The user's browsing privacy | Leaking visited URLs | All analysis on-device; history stores **host names only**; Google Safe Browsing lookup is **off** unless the user adds their own API key |
| Detection integrity | Page spoofing signals or flooding the extension | Signals can only *add* risk; all inputs clamped |

## Hardening implemented (and tested in `tests/sw_test.cjs`, `tests/e2e_extension.mjs`)
* **Sender authentication.** `PAGE_REPORT` is accepted only from this extension's own content scripts (`sender.id`, tab and http(s) origin checked). Popup / dashboard / warning-page messages
  (`GET_REPORT`, `FEEDBACK`, `RESCAN`, `GET_BLOCK`, `BYPASS`, `TRUST`) are accepted only from extension pages. A web page or another extension cannot poison the learning layer or read block details.
* **Input clamping.** Content-script payloads are sanitised in the service worker: <= 40 findings, ids `[a-z0-9_-]`, points <= 50, text lengths capped, enumerated categories, QR payloads <= 5 x 500 chars.
* **No privileged proxy.** Cross-origin QR images are fetched by the service worker (it has host permissions). `decodeRemote` refuses non-http(s), credentials in URLs, loopback, RFC1918, link-local and
  cloud-metadata (169.254.x), carrier-grade NAT, `.local/.internal/.lan` and dot-less names, follows **no redirects**, requires `image/*`, caps size at 3 MB and time at 6 s, sends no cookies or referrer.
* **No injection sinks.** Every page-derived string is rendered with `textContent`; no `innerHTML`, `eval` or inline scripts. Extension-page CSP: `script-src 'self'; object-src 'self'; base-uri 'none'; frame-ancestors 'none'`.
* **Safe navigation.** The warning page takes **no content from its URL**; reasons and the destination come from service-worker session storage, and "Continue anyway" only navigates to `http(s)` URLs.
* **Closed shadow DOM** for the in-page warning bar so page scripts cannot read or restyle it.
* **Minimal data retention.** Local-only storage; export and delete buttons in the dashboard.
* **Supply chain.** Vendored, no remote code: jsQR 1.4.0 (Apache-2.0), Geist fonts (OFL) and Lucide icons (ISC) as local files; the in-page warning uses system fonts and an inline icon so it needs no web-accessible resources; logo shapes from simple-icons (CC0) are baked into `lib/logos.data.js`. No remote code, no CDN, no network calls except the optional Safe Browsing API.

## Known residual risks (not solved)
* **Evasion.** A determined phishing kit can avoid every page-level signal here: render the login in a canvas or cross-origin iframe, delay or cloak content for scanners, use a clean-looking
  domain, or serve the clone only to certain visitors. Address-based AI and rules are the backstop; expect misses.
* **Detection racing.** Page analysis runs after load (about 0.3 s and 4 s). Only high-confidence address-level cases are blocked before load; the request itself may still reach the server.
* **Page-world hook is observable.** `hook.js` wraps browser APIs in the page's world; a hostile page can detect or bypass it. It can only *under-report* in that case.
* **Spoofed signals** (`__pg_signal` events) can only make a page look *worse*, never better.
* **Broad permissions** (`http(s)://*/*`, `tabs`, `webNavigation`, `downloads`, `notifications`) are needed for content scripts, remote QR decoding, navigation checks and download protection.
* Model and rule weights are statistical: false positives and false negatives will occur. "Mark as safe" and "Continue anyway" exist for that reason.
