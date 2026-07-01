import { webcrypto } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { escHtml, safeUrl, renderIcon } from './lib/utils.mjs';

// ── Parse .env ────────────────────────────────────────────────────
let envRaw;
try { envRaw = readFileSync('.env', 'utf8'); }
catch { console.error('Error: .env not found — run setup.html first.'); process.exit(1); }

const env = Object.fromEntries(
  envRaw.split('\n')
    .filter(l => l.trim() && !l.startsWith('#'))
    .map(l => {
      const eq = l.indexOf('=');
      return eq === -1 ? [] : [l.slice(0, eq).trim(), l.slice(eq + 1).trim()];
    })
    .filter(e => e.length === 2)
);

if (!env.QR_BYTES) {
  console.error('Error: QR_BYTES not set in .env — run setup.html first.');
  process.exit(1);
}

// ── Load inputs ───────────────────────────────────────────────────
let qrBytes;
try { qrBytes = Uint8Array.from(atob(env.QR_BYTES), c => c.charCodeAt(0)); }
catch { console.error('Error: QR_BYTES in .env is not valid base64 — re-run setup.html and copy the QR_BYTES= line exactly.'); process.exit(1); }
let bookmarksRaw;
try { bookmarksRaw = readFileSync('bookmarks.json', 'utf8'); }
catch { console.error('Error: bookmarks.json not found — copy bookmarks.example.json first.'); process.exit(1); }
let bookmarks;
try { bookmarks = JSON.parse(bookmarksRaw); }
catch (e) { console.error(`Error: bookmarks.json is not valid JSON — ${e.message}`); process.exit(1); }
if (!Array.isArray(bookmarks) || bookmarks.length === 0) {
  console.error('Error: bookmarks.json must be a non-empty array.');
  process.exit(1);
}
// A null/non-object element would crash the renderer at bm.url; missing *fields*
// on a real object still degrade gracefully via safeUrl/renderIcon/escHtml.
if (!bookmarks.every(bm => bm && typeof bm === 'object' && !Array.isArray(bm))) {
  console.error('Error: each bookmark must be an object.');
  process.exit(1);
}

// ── Encrypt ───────────────────────────────────────────────────────
const { subtle } = webcrypto;
const getRandomValues = webcrypto.getRandomValues.bind(webcrypto);
const ITER = 250_000;
const salt = getRandomValues(new Uint8Array(16));
const iv   = getRandomValues(new Uint8Array(12));

const mat = await subtle.importKey('raw', qrBytes, 'PBKDF2', false, ['deriveKey']);
const key = await subtle.deriveKey(
  { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER },
  mat,
  { name: 'AES-GCM', length: 256 },
  false,
  ['encrypt']
);
const ct = await subtle.encrypt(
  { name: 'AES-GCM', iv },
  key,
  new TextEncoder().encode(JSON.stringify(bookmarks))
);

const b64 = buf => Buffer.from(
  buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf
).toString('base64');

const payload = {
  v:    1,
  iter: ITER,
  salt: b64(salt),
  iv:   b64(iv),
  ct:   b64(ct),
};

// ── ZXing bundle ──────────────────────────────────────────────────
let zxingSrc;
for (const p of [
  'node_modules/@zxing/browser/umd/zxing-browser.min.js',
]) {
  try { zxingSrc = readFileSync(p, 'utf8'); break; } catch { /* try next */ }
}
if (!zxingSrc) {
  console.error('Error: @zxing/browser UMD bundle not found. Run: npm install');
  process.exit(1);
}

// ── index.html ────────────────────────────────────────────────────
let template;
try { template = readFileSync('index.template.html', 'utf8'); }
catch { console.error('Error: index.template.html not found.'); process.exit(1); }

// lib/utils.mjs is the single source of truth for shared utilities.
// Strip ES module export keywords so the functions load as plain globals
// in the browser script context.
const utilsSrc = readFileSync('./lib/utils.mjs', 'utf8').replace(/^export /gm, '');

const indexHtml = template
  .replace('/* __UTILS_SOURCE__ */', utilsSrc)
  .replace('/* __ZXING_SOURCE__ */', zxingSrc)
  .replace('/* __ENCRYPTED_PAYLOAD__ */ null', JSON.stringify(payload));

writeFileSync('index.html', indexHtml);
console.log(`✓ index.html (${(indexHtml.length / 1024).toFixed(0)} KB)`);

// ── debug.html ────────────────────────────────────────────────────
const cards = bookmarks.map(bm => `
    <div class="col">
      <a href="${escHtml(safeUrl(bm.url))}" target="_blank" rel="noopener noreferrer"
         class="card h-100 text-decoration-none bm-card">
        <div class="card-body d-flex flex-column align-items-center justify-content-center text-center gap-2 py-4">
          <div class="fs-1">${renderIcon(bm.icon)}</div>
          <div class="fw-bold">${escHtml(bm.name)}</div>
          ${bm.description ? `<div class="text-muted small">${escHtml(bm.description)}</div>` : ''}
        </div>
      </a>
    </div>`).join('');

const debugHtml = `<!doctype html>
<html lang="en" data-bs-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DEBUG — My Bookmarks</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css">
  <style>
    .bm-card { transition: transform .12s, box-shadow .12s; }
    .bm-card:hover { transform: translateY(-3px); box-shadow: 0 8px 28px rgba(0,0,0,.45); }
  </style>
</head>
<body>
<div class="container py-4">
  <div class="d-flex justify-content-between align-items-center mb-4">
    <h1 class="fw-bold mb-0">My Bookmarks <span class="badge bg-warning text-dark ms-2" style="font-size:.45em;vertical-align:middle">DEBUG</span></h1>
  </div>
  <div class="row row-cols-2 row-cols-sm-3 row-cols-md-4 g-3">
${cards}
  </div>
</div>
</body>
</html>`;

writeFileSync('debug.html', debugHtml);
console.log('✓ debug.html');
