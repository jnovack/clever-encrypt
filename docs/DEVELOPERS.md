# Developer Reference

This document covers the internal architecture, build pipeline, QR decoding stack, and cryptographic implementation for contributors and the deeply curious.

---

## Repository layout

```text
clever-encrypt/
├── .env                     gitignored — QR_BYTES=<base64>
├── .env.example
├── .gitignore
├── bookmarks.json           gitignored — plaintext bookmark array
├── bookmarks.example.json
├── setup.html               local tool: scan existing badge OR generate new one → .env value
├── diagnostic.html          developer tool: full bit-stream analysis of any QR code
├── debug.html               gitignored — plaintext preview (build output)
├── encrypt.mjs              ES module build script (Node 18+)
├── index.html               generated, committed — the public encrypted page
├── index.template.html      source template with placeholder tokens
├── lib/
│   └── utils.mjs            shared pure functions (single source of truth)
├── test/
│   └── utils.test.mjs       Node built-in test runner suite (npm test)
├── package.json
├── package-lock.json
└── docs/
    ├── DEVELOPERS.md        this file
    └── SECURITY.md          deep technical write-up on security
```

---

## Build pipeline

Running `npm run build` (alias: `node encrypt.mjs`) executes a single Node.js ES module that performs every step in sequence.

### 1. Load the badge key

```js
const qrBytes = Uint8Array.from(atob(env.QR_BYTES), c => c.charCodeAt(0));
```

`QR_BYTES` in `.env` is a Base64-encoded copy of the byte-mode payload extracted from the badge QR code. These bytes serve as the password material for PBKDF2. See [SECURITY.md § The entropy problem](SECURITY.md#the-entropy-problem) for the decoded badge structure and why its entropy matters.

### 2. Load bookmarks

`bookmarks.json` is parsed as a non-empty JSON array whose entries must each be objects (a `null`, primitive, or nested-array entry exits the build with a friendly error). Individual fields are not schema-validated — garbage in, garbage out.

### 3. Encrypt

```text
qrBytes ──PBKDF2-SHA-256──► AES-GCM-256 key ──encrypt──► ciphertext
         (250 000 iter,
          random 16-byte salt)
```

A fresh 16-byte salt and 12-byte IV are generated for every build using `webcrypto.getRandomValues`. This means each build produces a different ciphertext from the same plaintext, which is correct and expected — AES-GCM requires a unique IV per encryption.

The resulting payload object:

```json
{
  "v": 1,
  "iter": 250000,
  "salt": "<base64>",
  "iv": "<base64>",
  "ct": "<base64>"
}
```

### 4. Inline the ZXing library

The build script reads `@zxing/browser/umd/zxing-browser.min.js` from `node_modules` and injects its source directly into the generated HTML. This avoids CDN dependencies and CORS issues for QR decoding on the deployed page.

The ZXing UMD bundle is approximately 386 KB minified with the current dependency set.

### 5. Inject into the template

`index.template.html` contains two placeholder tokens:

| Token | Replaced with |
| --- | --- |
| `/* __ZXING_SOURCE__ */` | Full ZXing UMD source |
| `/* __ENCRYPTED_PAYLOAD__ */ null` | The JSON payload object |

The `null` fallback makes the template syntactically valid JavaScript so editors and linters do not complain about a bare comment in an expression position.

### 6. Write outputs

- `index.html` — the encrypted public page (~398 KB with ZXing inline; exact size varies with bookmark content)
- `debug.html` — identical card layout, server-side rendered by `encrypt.mjs` with no client-side JavaScript or badge-scan step

---

## QR decoding pipeline

The page runs the same detection logic in both `setup.html` (local key capture) and `index.html` (the deployed page). It tries four image variants in order:

```text
original image
  → threshold at luma < 96
  → threshold at luma < 128
  → threshold at luma < 160
```

For each variant, the current canvas content is copied to a temporary off-screen canvas and passed to `ZXingBrowser.BrowserQRCodeReader.decodeFromCanvas()`. ZXing throws on failure and returns a `Result` on success.

The byte-mode payload is recovered in priority order:

```js
const seg = resultByteSegments(result);   // ZXing's version-aware byte segments, preferred
if (seg) return seg;

const raw = result.getRawBytes?.();       // raw QR codewords, fallback
if (raw?.length) return normalizeKeyBytes(new Uint8Array(raw));

const text = result.getText?.() || '';    // text fallback
if (text) return new TextEncoder().encode(text);
```

**`resultByteSegments` is the standards-compliant source of truth.** ZXing decodes each byte-mode segment using the character-count width derived from the symbol version (ISO/IEC 18004 §8.4 — 8 bits for versions 1–9, 16 bits for 10+) and exposes the result as `Result` metadata under `ResultMetadataType.BYTE_SEGMENTS` (numeric key `2`; the UMD bundle minifies the enum name away). Because the decoder already knew the version, there is no count-width ambiguity to guess at. See [The byte-mode count-width ambiguity](#the-byte-mode-count-width-ambiguity) below for why this matters.

`getRawBytes()` is the fallback, parsed by `extractByteSegment` (see below). It is still relevant for Clever badges, which use QR binary mode with payloads that are not valid UTF-8 — but the raw-codeword parser only sees codewords, not the version, so it assumes an 8-bit count. For badge-sized QRs (versions 1–2) the two paths agree exactly; the byteSegments path simply removes the assumption. The deployed page passes both the version-aware segment and the raw bytes to `keyCandidates`, which tries the segment first and keeps the raw bytes as a fallback so pages built with older `QR_BYTES` values still unlock. See [Why not BarcodeDetector?](#why-not-barcodedetector) and [Why not jsQR?](#why-not-jsqr) below for the full investigation.

### Why not BarcodeDetector?

Chrome's native `BarcodeDetector` API successfully located the tested QR code (it returned correct corner points) but returned an empty string for `rawValue` on this particular badge. The API coerces the binary payload to a JavaScript string via UTF-8, silently discarding bytes that form invalid sequences. The result was a zero-length string. The tested Web API did not expose `rawBytes`.

### Why not jsQR?

jsQR is a pure JavaScript QR decoder that works well for clean, computer-generated QR codes. It consistently failed to decode the Clever badge from both camera frames and the static badge photograph, even after extensive preprocessing. The likely cause is insufficient robustness to real-world photo distortion compared to ZXing's compiled C++ internals. jsQR was removed from the final stack.

---

## Cryptographic implementation

### Key derivation

```text
Input:     qrBytes (Uint8Array, 20–30 bytes typically)
Algorithm: PBKDF2
Hash:      SHA-256
Salt:      16 random bytes, generated fresh each build
Iterations: 250,000
Output:    AES-GCM-256 key (non-extractable)
```

```js
const mat = await crypto.subtle.importKey('raw', qrBytes, 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey(
  { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 250_000 },
  mat,
  { name: 'AES-GCM', length: 256 },
  false,
  ['encrypt'] // or ['decrypt'] on the display page
);
```

The key is marked non-extractable (`extractable: false`), which prevents it from being read back out of the WebCrypto key store even by JavaScript running on the same page.

### Encryption

```text
Input:     JSON.stringify(bookmarks) encoded as UTF-8
Algorithm: AES-GCM
Key:       256-bit derived key
IV:        12 random bytes, generated fresh each build
Output:    ciphertext + 16-byte GCM authentication tag (appended)
```

AES-GCM provides both confidentiality and integrity. A wrong key does not produce garbled plaintext — it causes `crypto.subtle.decrypt` to throw, which is why the `catch` block in `tryUnlock` can cleanly distinguish "wrong badge" from "right badge".

### Decryption (display page)

The display page re-derives the key from whatever bytes the badge scanner returns, using the stored salt. It then attempts decryption. If the authentication tag does not verify, the Web Crypto API throws and the scan loop resumes. If it verifies, the plaintext is parsed as JSON and the bookmark grid is rendered.

---

## Scan loop design

The scanner uses a `requestAnimationFrame` loop with a guarded state machine:

```text
scanning=true, unlocking=false → decode each frame
  badge found → unlocking=true, tryUnlock() (async)
    success → unlocked=true, stop loop
    failure → after 2s: unlocking=false (loop resumes)
```

`unlocking=true` prevents re-entry while PBKDF2 is running (~1 second at 250k iterations on a Chromebook). Without this guard, the loop would fire `tryUnlock` on every frame during the PBKDF2 computation, queuing dozens of concurrent decrypt attempts.

---

## Template and debug HTML

`debug.html` is regenerated on every build. It is intentionally not a separate template file — the HTML is assembled inline in `encrypt.mjs` as a template literal. Cards are server-side rendered by Node.js so the output file has no client-side JavaScript and no badge-scan or decryption step.

The `renderIcon` and `escHtml` helper functions are defined in `encrypt.mjs` and called at build time to produce static HTML. The `renderIcon` function handles three cases:

| `icon` value | Result |
| --- | --- |
| `"fa-gamepad"` | `<i class="fa-solid fa-gamepad"></i>` |
| `"fa-brands fa-youtube"` | `<i class="fa-brands fa-youtube"></i>` |
| `"🎮"` or any text without `fa-` | raw escaped text |

Bare `fa-*` names default to `fa-solid`. Explicit style prefixes (`fa-solid`, `fa-regular`, `fa-brands`, `fa-light`) are preserved as-is.

---

## QR code generation

`setup.html` handles both setup paths: scanning an existing Clever badge and generating a new one from scratch. The generate path creates a brand-new binary-mode QR code from cryptographically random bytes. The generated QR is functionally identical in format to the Clever badge and is opaque to standard QR scanner apps for the same reason.

When scanning an existing badge, the page also attempts to reconstruct a printable backup QR. The backup path walks the bit stream, extracts the byte-mode payload segment, re-encodes that payload with `qrcode-generator`, and round-trips the result through ZXing to verify. Because the original badge's error correction level and type number are not known, the search tries all four EC levels (H, Q, M, L) × all 40 type numbers (up to 160 attempts) and yields to the UI every 10 iterations. The backup is shown only if the re-encoded QR decodes back to the same key bytes; a failure message is shown if no combination works.

### Library: qrcode-generator

`qrcode-generator` (npm: `qrcode-generator`, `devDependencies`) ships a self-contained `dist/qrcode.js` that runs as a plain `<script>` tag with no bundler. Its API takes a type number (1–40) and error correction level, then accepts data segments via `addData(data, mode)`.

Forcing byte mode:

```js
qr.addData(str, 'Byte');
```

### Byte-accurate encoding

The library's `stringToBytes` default implementation does:

```js
bytes.push(c & 0xff);
```

for each character. This means passing `String.fromCharCode(...uint8Array)` — where every value is already 0–255 — round-trips without loss. There is no UTF-8 re-encoding, no dropped bytes. The 28-byte `Uint8Array` from `crypto.getRandomValues` goes in; 28 bytes come out in the QR payload.

### Type auto-detection

The type number controls the QR code's physical size (modules per side). Rather than hard-coding a type, `setup.html`'s `buildQR(str, ec, fixedType)` walks type 1–40 until the library accepts the data without throwing:

```js
function buildQR(str, ec = 'H', fixedType = null) {
  const start = fixedType ?? 1, end = fixedType ?? 40;
  for (let t = start; t <= end; t++) {
    try {
      const qr = qrcode(t, ec);
      qr.addData(str, 'Byte');
      qr.make();
      return qr;
    } catch (_) {
      if (t === (fixedType ?? 40)) throw new Error('QR encode failed');
    }
  }
}
```

`fixedType` is used by the backup badge search to pin a specific type and EC level per iteration.

For 28 bytes at error correction level H (30%), type 6 (41×41 modules) is the smallest that fits. The loop always lands there.

### Error correction level H

Physical badges get handled. H level allows up to 30% of the module surface to be damaged or obscured while still decoding correctly — appropriate for a laminated card that lives in a backpack.

### Canvas rendering

Rather than using the library's `createSvgTag()` or `createImgTag()` helpers, `setup.html` renders directly to a `<canvas>` element via `qr.isDark(row, col)`:

```js
ctx.fillStyle = '#ffffff';
ctx.fillRect(0, 0, total, total);
ctx.fillStyle = '#000000';
for (let row = 0; row < count; row++) {
  for (let col = 0; col < count; col++) {
    if (qr.isDark(row, col)) ctx.fillRect(...);
  }
}
```

The canvas always has a white background regardless of the page's dark theme — important so the downloaded PNG prints correctly without inverting the QR modules.

---

## QR diagnostic tool

`diagnostic.html` is a developer-oriented page for inspecting any QR code at the bit level. It is committed to the repository (unlike `debug.html`) because it contains no secrets and is useful for debugging badge issues, verifying `extractByteSegment` output, and cross-checking `QR_BYTES` values.

Open it directly in Chrome from the project root:

```bash
open diagnostic.html    # or: google-chrome diagnostic.html
```

It must be opened from the project root — not from inside `docs/` — so that `./lib/utils.mjs` and `./node_modules/` resolve correctly.

### Input

Two input methods are available:

- **Camera** — live scan via `getUserMedia`. The scanner runs a `requestAnimationFrame` loop; the first successful decode stops the camera and renders results immediately.
- **File upload** — drop zone or file picker. The image is scaled to a maximum of 1800px on the long edge before decoding.

### Threshold pipeline

Unlike the main app (which tries 3 luma thresholds), the diagnostic tool tries 8 variants in order:

```text
original → luma < 64 → luma < 96 → luma < 112 → luma < 128 → luma < 144 → luma < 160 → luma < 192
```

Each variant converts the image to greyscale and thresholds to pure black and white before passing it to ZXing. The wider range makes it easier to find the threshold that actually works for a specific badge or photo.

### Output sections

**Decode attempts** — a thumbnail strip showing every variant attempted. Each thumbnail is stamped ✓ (success), ✗ (ZXing threw), or — (not tried, because a previous variant already succeeded). Hovering shows which threshold value was used.

**ZXing result** — a table of every field on the ZXing `Result` object: `getText()` with character count, `getNumBits()`, `getRawBytes()` byte count, `getBarcodeFormat()`, `getTimestamp()`, `getResultPoints()` corner coordinates, and any entries from `getResultMetadata()` (error correction level, etc.).

**Raw codewords hex dump** — the bytes returned by `getRawBytes()` formatted as a classic 16-byte-per-line hex dump with address column and ASCII sidebar. A copy button captures the dump as plain text.

**Bit-stream parse** — a two-panel view of the ISO/IEC 18004 bit stream:

- *Visual row* — color-coded chips, one per field. Yellow = mode indicator, purple = ECI header, blue = character count, green = payload, grey = terminator/padding. Hovering a chip shows the field label and interpreted value.
- *Parse table* — one row per field with bit offset, raw bits, hex value, and a plain-English interpretation (e.g. `MODE = BYTE (4)`, `ECI designator = 26 (UTF-8)`, `character count = 26 (8-bit field)`).

The bit-stream layout for a typical Clever badge looks like this:

```text
offset  bits      hex   interpretation
0       0100      4     MODE = BYTE (4)
4       00011010  1a    character count = 26 (8-bit field)
12      [208 bits]      payload: 26 bytes
220     0000      0     TERMINATOR
224+    …               padding
```

Note that the 12-bit header does not end on a byte boundary. The mode nibble occupies the upper half of the first codeword byte and the count spans the lower half of that byte plus the upper half of the second. `extractByteSegment` reads bit-by-bit to reassemble the payload correctly regardless of alignment.

**Byte-mode payload** — the version-aware payload from `resultByteSegments` (ZXing's `byteSegments`), shown as a source badge, byte count, space-separated hex, base64, and a UTF-8 decode attempt (falls back to Latin-1 with a warning badge if the bytes are not valid UTF-8), plus a full hex dump. When ZXing's `byteSegments` is unavailable the section falls back to `extractByteSegment` on the raw codewords and labels the source accordingly. If the authoritative value disagrees with the raw bit-stream parse (e.g. a 16-bit count the parser would misread), a warning is shown and the version-aware value is treated as authoritative.

**Badge key** — the single value that would go into `.env`, derived the same way the real app derives it:

- SHA-256 fingerprint of the key bytes (useful for verifying the same badge produces the same key after a re-scan)
- Space-separated hex
- `QR_BYTES=<base64>` line with a one-click copy button

The key is the version-aware byte segment when present, then the `extractByteSegment` result, then the raw codewords (with a warning) as a last resort.

### Generate a badge

The diagnostic tool can also run the pipeline in reverse: given a raw payload, it shows the byte-mode encoding and renders a scannable binary-mode QR. This fills the gap where neither `setup.html` (which only scans a badge or generates fresh random bytes) nor the build script can produce a badge from a known `QR_BYTES`/payload value — useful for reproducing a specific badge, regenerating a lost backup from the `.env` value, or verifying the encoder against hand-computed bytes.

It accepts the payload two ways:

- **Hex** — space- and `0x`-tolerant (e.g. `01 01 66 c3 …`).
- **QR_BYTES (base64)** — the value after `QR_BYTES=` in `.env`.

Hex takes precedence if both fields are filled. The output shows the payload hex, the encoded codewords, and a downloadable QR PNG built with `qrcode-generator` (error correction level H, smallest type that fits — identical to `setup.html`'s generate/backup paths).

### Byte-mode encoding (`encodeByteSegment`)

`encodeByteSegment` in `lib/utils.mjs` is the inverse of `extractByteSegment` and the single source of truth for the encode direction. It wraps a payload in the ISO/IEC 18004 byte-mode bit stream and packs it MSB-first into codeword bytes:

```text
[4-bit mode = 0100][N-bit character count][payload bytes][4-bit terminator]
```

The count field is 8 bits for payloads under 256 bytes (QR versions 1–9, which covers every badge) and 16 bits otherwise. For an 8-bit count the 12-bit header sits exactly 4 bits short of a byte boundary, so the 4-bit terminator lands the stream on a byte boundary with no extra zero padding — the encoded length is always `payload.length + 2` bytes.

Worked example — a 26-byte Clever-style payload:

```text
payload:  01 01 66 c3 2e c2 64 9b f8 4c 8d 65 3a 40 02 8e e6 af 9c d8 fc bb b9 93 48 ec   (26 bytes)
encoded:  41 a0 10 16 6c 32 ec 26 49 bf 84 c8 d6 53 a4 00 28 ee 6a f9 cd 8f cb bb 99 34 8e c0   (28 bytes)
```

The leading `41` is `0100` (mode) + `0001` (high nibble of the count); the next `a0` is `1010` (low nibble of the count ⇒ `0x1a` = 26) + `0000` (start of the first payload byte). Every subsequent byte is the payload shifted 12 bits, and the trailing `c0` carries the last 4 bits of `0xec` plus the `0000` terminator.

This is the **logical** byte-mode encoding only. A physical QR additionally appends `0xEC`/`0x11` capacity pad codewords and Reed–Solomon error-correction codewords; ZXing returns those from `getRawBytes()`, but `extractByteSegment` reads exactly `count` payload bytes and ignores them, so the round trip `extractByteSegment(encodeByteSegment(payload)) === payload` holds for any 8-bit-count payload.

### The byte-mode count-width ambiguity

The character-count field after the byte-mode indicator is either 8 or 16 bits wide, and **the width is fixed by the QR version, not encoded in the bit stream** (ISO/IEC 18004 §8.4: 8 bits for versions 1–9, 16 bits for 10+). A standards-compliant decoder never has to guess — by the time it reads the data it has already recovered the version from the symbol, so the width is a table lookup.

`extractByteSegment` does not have that luxury: it is handed only `getRawBytes()` — the *post-version* data codewords — so it reconstructs the count by trying an 8-bit field first and falling back to 16-bit. That heuristic is correct for every QR whose true count is 8-bit (versions 1–9), which covers every badge. It misreads only a 16-bit count whose high byte is non-zero, i.e. payloads of **256+ bytes** (version 10+): the 8-bit attempt grabs the high byte as a small count and returns truncated data. No badge is remotely that large, but the function alone is not a true inverse of `encodeByteSegment` across the full domain.

**The fix is to stop guessing, not to guess better.** The scan paths (`setup.html`, `index.html`) and the diagnostic tool prefer `resultByteSegments`, which reads the segment ZXing already decoded with the correct version-derived width (see [QR decoding pipeline](#qr-decoding-pipeline)). `extractByteSegment` remains as the fallback for callers that have only raw codewords and no `Result`, and — because the byteSegments path is preferred whenever a `Result` is present — its 8-bit assumption can no longer affect a real scan. The two agree exactly for badge-sized symbols, so this change is fully backward compatible: existing `QR_BYTES` values and deployed pages are unaffected.

### When to use it

- **Badge doesn't unlock `index.html`** — scan the badge in `diagnostic.html` to verify which threshold variant decoded it and whether the resulting `QR_BYTES` matches what is in `.env` (compare SHA-256 fingerprints).
- **Verifying `extractByteSegment`** — the bit-stream parse table shows every field and offset, making it easy to confirm that the function is stripping exactly the right bits.
- **Badge replacement** — after a school reissues a badge, compare the new badge's SHA-256 fingerprint against the old `.env` value before rebuilding.
- **General QR debugging** — the tool works on any QR code, not just Clever badges.

---

## Local development workflow

```bash
# First time — install dependencies, then open setup.html in Chrome
npm install
# Choose "scan" (existing badge) or "generate" (new badge), copy QR_BYTES= line
cp .env.example .env          # then paste in the QR_BYTES value

cp bookmarks.example.json bookmarks.json

# Edit bookmarks, rebuild, preview
vim bookmarks.json
npm run build
open debug.html               # or: google-chrome debug.html
```

For the full badge-scan flow, open `index.html` in Chrome with a local server or directly via `file://`. The cryptographic and QR-decoding stack is inlined; Bootstrap and Font Awesome still load from CDN for presentation.

---

## Deployment

GitHub Pages serves `index.html` at `https://<user>.github.io/<repo>/`. No build step runs on GitHub Pages — `index.html` is the pre-built artifact.

For this repository to be reusable from a fresh clone, commit the source files, docs, examples, package manifest, lockfile, and generated `index.html`. For a private-source deployment, `index.html` is the only required deploy artifact, and the source can live elsewhere.

A minimal `.gitignore` for a private-source deployment:

```text
.env
bookmarks.json
debug.html
node_modules/
reference/
```
