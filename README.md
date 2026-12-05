# PhishGuard 3.2 (Chrome, Manifest V3)

On-device phishing and threat protection: AI address models, page-structure analysis, logo and brand-asset detection, QR-code scanning,
download protection, explainable verdicts, threat history, an email checker and a security dashboard. No data leaves the browser
(the only exception is the optional Google Safe Browsing lookup, which needs your own API key).

## What is new in 3.2: a new interface
A single design system (`ui.css`, `lib/ui.js`) now drives the popup, dashboard, warning page and in-page warning. Ideas, not decoration:
* **A precision dial** is the hero of every screen. Its segments are cut exactly at the verdict thresholds (35% and 70%), so the instrument itself shows where "suspicious" and "dangerous" begin; the needle sweeps to the score.
* **Hostnames are shown in a monospace face with look-alike characters highlighted** (the `1` in `paypa1`, the `00` in `g00gle`, punycode labels), because that is how people actually spot spoofed domains.
* **Hairlines and level meters instead of stacks of cards:** the popup is a short "Why" list plus a Checks table with a 3-notch meter per detection component; everything else sits under Details.
* **Dashboard:** sidebar navigation, a statistics strip, and a 14-day activity ribbon (stacked squares, exact scale shown in the legend), history with filters, switches that save instantly, responsive down to phone widths.
* **Warning page and in-page warning:** a calm split layout with explicit choices; the in-page warning is a floating card (dark-mode aware, reduced-motion aware) that no longer covers the whole top of the page.
* **Offline by design:** Geist and Geist Mono fonts (SIL OFL), Lucide icons (ISC) and a new toolbar icon are bundled; no CDN, no remote fonts. Light and dark themes follow the system.
* Fixed along the way: a `[hidden]` override bug, a narrow-window overflow, and a misleading ribbon scale.
Screens can be regenerated with `tests/ui_shots.mjs`; `tests/e2e_extension.mjs` now also checks, in the real extension, that fonts load, icons resolve and no page logs errors.

## What was new in 3.1
* **Verified in a real browser.** The actual unpacked extension (real manifest, MAIN-world hook, service worker, `chrome.*` storage/tabs/action) runs end to end in a full Chromium 145 build:
  `tests/e2e_extension.mjs` (21 checks). This replaced "stubbed API" testing as the main proof the extension works.
* **Pre-load blocking** with a warning page ("Back to safety" / "Continue anyway" / "This site is safe"). Measured honestly in `docs/BLOCKING.md`: 21.4% of newer phishing blocked 3 months after training
  (1 false block in 20,000 legitimate hosts), 5.8% after 18 months (0 in 4,808). It is a safety net, not a shield, and it decays as models age.
* **Better address model:** typosquat / combosquat features against the top-20,000 popular domains (not just 28 brands). Temporal ROC-AUC 0.859 -> **0.868**, PR-AUC 0.723 -> **0.738**,
  recall at ~1% false alarms 39.6% -> **42.4%**; all six model families improved (0.006 to 0.015 AUC), which is more convincing than any single comparison.
* **Security hardening + threat model** (`SECURITY.md`): sender authentication on every message, payload clamping, SSRF-safe remote QR fetch, strict extension-page CSP, content-free warning URL.
* Passwords or card fields on plain HTTP can no longer read as "safe"; the cross-origin QR fetch can no longer be pointed at internal addresses; dashboard tabs now respond to URL hash changes.

**Install:** `chrome://extensions` -> Developer mode -> Load unpacked -> select this folder. Click the toolbar icon for a verdict; open the **Dashboard** from the popup.

## Architecture

```
 page opened ─┬─ URL rules ──────────────┐
              ├─ Address AI (LightGBM + NN, exact TreeSHAP) ─┤
              ├─ Page structure model (logistic regression) ─┤
              ├─ Browser-behaviour hooks (fingerprinting, clipboard, ...)  ─┤──► Fusion layer ──► Safe / Suspicious / Dangerous
              ├─ Visual: logo matcher + brand-asset hotlinks ┤   (learns from your feedback)        │
              ├─ QR codes (jsQR) -> destination through the same address models ┤                      ▼
              └─ Safe Browsing (optional) ──────────────────┘                          badge, warning bar, threat history, dashboard
 downloads ──► file-type + source assessment ──► pause + notify
 email text ─► sender / auth headers / wording / links / attachments  (dashboard > Email check)
```

Verdicts show the **components separately** (URL, domain AI, page structure, browser behaviour, visual, QR, Safe Browsing) because their signals overlap; they are not added up.

## Evaluation (see docs/)

Temporal test: trained on phishing domains from a March 2025 Phishing.Database snapshot, tuned on a December 2025 snapshot, tested on 1,202 domains that first appeared
after that (families never seen in training); ~20% phishing; operating point ~1% false-positive rate chosen on the validation snapshot.

| Model (host name only, temporal test) | ROC-AUC | PR-AUC | Recall @ ~1% FPR | F1 |
|---|---|---|---|---|
| PhishGuard 2.0 ensemble (GBM + NN 50/50) | 0.841 | 0.667 | 30.5% | 0.453 |
| Neural network alone (2.0) | 0.752 | 0.537 | 21.7% | 0.342 |
| 3.0 ensemble (LightGBM + regularised NN) | 0.859 | 0.723 | 39.6% | 0.552 |
| **3.1 ensemble (+ popular-site typosquat features)** | **0.868** | **0.738** | **42.4%** | **0.579** |

Key finding: the 2.0 neural network looked best on a random split (ROC-AUC 0.914) but fell to 0.752 on newer phishing, i.e. it partly memorised its training period.
Seven algorithms (logistic regression, linear SVM, random forest, sklearn GBM, HistGB, LightGBM, XGBoost) and all requested metrics are in `docs/EVALUATION.md` (that file re-runs every model with the 3.1 features; the table above compares against the earlier round, stored in `docs/evaluation_v3_baseline.json`).

* **Explainability:** exact path-dependent TreeSHAP computed in the browser; verified against LightGBM's own SHAP values (max difference 7.6e-8, additivity error 1.6e-13).
* **Page structure model:** logistic regression on 4 link/resource/form features, 5-fold CV AUC 0.93 on 5,849 labelled pages (2015), then era-adapted with modern PhiUSIIL login pages.
  PhiUSIIL itself was audited and NOT used for training: only 14.8% of its phishing login pages have real content (vs 99.7% of legitimate ones), so models reach 0.99 AUC by learning
  "popular vs scraped site" (`train/audit_phiusiil.py`).
* **Logo matcher:** recognises 75% of 720 re-rendered brand logos (size, colour, JPEG, blur, tile) with 0% wrong-brand matches; 0.8% of 3,444 unrelated logos falsely matched in a 2-fold
  estimate (`docs/VISUAL_EVALUATION.md`). Evidence is only reported when the page has a password field, shows a single brand logo >= 40 px, is not that brand's domain AND names the brand in its text.
* **QR codes:** decoded in real Chromium from PNG QR codes (exact payloads incl. UPI); cross-origin images are handed to the service worker.
* **Email checker:** rule-based (headers, wording, links through the address models, attachments); six hand-written sample emails pass, which is a sanity check, not an accuracy figure.

## Roadmap status

| Item | Status |
|---|---|
| Visual phishing detection | **Partial.** Logo recognition + brand-asset hotlink detection. No CNN: no labelled phishing-screenshot dataset was reachable and no deep-learning framework was available. |
| Website screenshot analysis | Not done (same reason). |
| QR-code detection | Done (jsQR, in browser). |
| Email phishing detection | **Partial.** Rule-based analyser in the dashboard; no TF-IDF/logistic-regression model because the email corpora were not reachable (and common ones have source artefacts like PhiUSIIL). |
| Advanced URL detection | Done: LightGBM + regularised NN chosen by temporal validation. |
| Security dashboard / threat history | Done (vanilla JS, no React: nothing needed a framework). |
| Explainable AI | Done: TreeSHAP + non-additive component breakdown. |
| Download protection | Done (pause + notification; risky types, double extensions, bad sources). |
| ML evaluation | Done: 7 algorithms, all metrics, temporal split, inference time. |

## Tests

* `node train/parity_test.js` - JavaScript reproduces the Python models, exact SHAP values and the page model.
* `node tests/email_test.cjs`, `node tests/sw_test.cjs` (30 checks) - email analyser; service-worker logic incl. sender validation, sanitising, blocking, bypass, history/stats, QR, feedback.
* `node tests/block_eval.cjs` - honest evaluation of the pre-load blocking rule (writes `docs/block_eval.json`).
* **`tests/e2e_extension.mjs` - the real extension in a real Chromium.** Needs a full Chromium build (the headless-shell build cannot load extensions), e.g. ungoogled-chromium:
  `CHROMIUM_PATH=/path/to/chrome node tests/e2e_extension.mjs`. Covers: cloned login rated dangerous + badge + warning bar, MAIN-world hook signals reaching the extension, shop and fingerprinting sites not dangerous,
  QR decoding, statistics/history in `chrome.storage`, pre-load block, warning page, "Continue anyway", bypass.
* `tests/e2e.mjs`, `tests/e2e_v3.mjs` - injected-script tests in headless Chromium (QR, logos, brand-asset hotlinks). `tests/ui_shots.mjs [popup|dashboard|warning|banner]` renders the interface to /tmp/shots; `tests/make_icons.mjs` regenerates the toolbar icons.

## Retrain

`cd train && ./fetch_data.sh`, then `python evaluate.py <old> <mid> <new> <top1m>` (comparison), `python train.py data` (models), `python train.py data --phish <old snapshot> --out models_eval` (older-data copy for the blocking evaluation), `python train_page.py data`, `node parity_test.js`. **Retrain regularly:** recall on new phishing decays with model age (docs/BLOCKING.md).
Logos: `node dump_logo_descriptors.mjs` then `node fit_logo_thresholds.cjs`.

## Limits

Statistical and heuristic; not a guarantee. Host-name models catch roughly 40% of newer phishing at ~1% false alarms (and only ~6% at the near-zero-false-positive level used for blocking, 18 months after training); the rest depends on page evidence. The temporal test set is small and benign
domains are undated. Logo recognition is validated on re-renderings of the reference glyphs, not on real phishing kits. Rule weights for behaviour checks are hand-set. Real-world false-alarm rates on
small legitimate sites are unmeasured (the legitimate test hosts are a sample of a top-1M list): use "Mark as safe" and tell me which sites misfire.
Third-party: jsQR (Apache-2.0, `lib/LICENSE-jsQR.txt`); Geist fonts (SIL OFL, `fonts/LICENSE-Geist-OFL.txt`); Lucide icons (ISC, `icons/LICENSE-Lucide-ISC.txt`); logo shapes from simple-icons (CC0); logos are trademarks of their owners and are used only for recognition.
