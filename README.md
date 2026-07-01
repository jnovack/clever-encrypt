# A Cleverly Designed QR Badge Secured Library

A private bookmark page for kids, unlocked by a generated QR badge (such as your school's Clever badge). No password to remember.

Your child visits a GitHub Pages site on their Chromebook, holds up their generated badge to the camera (or Clever badge), and their personal homepage you curated appears.

**Why?**

I wanted to give my kid a place they can have bookmarks, that uses a secret unlock with their badge.  Nothing fancy, just fun.

---

## How it works

The bookmark list is AES-256 encrypted before it ever touches the internet. The decryption key is derived from the unique binary payload hidden inside your child's generated binary QR badge created by `setup.html` (or school-issued Clever badge). Without the physical badge, the page shows nothing but a camera viewfinder.

This is not military-grade security. The badge lives in a backpack. But it is more than enough to keep personal bookmarks private from casual snooping, and it is completely frictionless for an elementary schooler who cannot be expected to remember a password or know how to tie their shoes.

---

## What you need

- A child with a generated badge from `setup.html` (or school-issued Clever badge)
- A GitHub account with GitHub Pages enabled
- Node.js 22 or newer installed on your computer
- Google Chrome (for `setup.html` and local testing)

---

## Setup

### Step 1 — Get the code

```bash
git clone https://github.com/jnovack/clever-encrypt.git
cd clever-encrypt
npm install
```

### Step 2 — Capture the badge key (one time only)

Open `setup.html` in Chrome from the project root after `npm install`. Choose whether you have a badge to scan or want to generate a new one. Either path ends with the same result: a `QR_BYTES=...` line to copy. When scanning an existing badge, the tool also tries to reconstruct a printable backup badge.

Create a `.env` file and paste the result:

```text
QR_BYTES=<paste here>
```

This file is gitignored and never leaves your computer.

### Step 3 — Create your bookmark list

```bash
cp bookmarks.example.json bookmarks.json
```

Edit `bookmarks.json`. Each bookmark is a small object:

```json
[
  {
    "name": "Cool Math Games",
    "url": "https://www.coolmathgames.com",
    "icon": "fa-gamepad",
    "description": "Math that doesn't feel like math"
  }
]
```

The `icon` field accepts any [Font Awesome](https://fontawesome.com/icons) icon name (`"fa-gamepad"`, `"fa-cat"`, `"fa-paw"`) or a plain emoji (`"🎮"`). This file is also gitignored.

### Step 4 — Build

```bash
npm run build
```

This generates two files:

- `index.html` — the encrypted public page, safe to commit
- `debug.html` — a plaintext preview for local testing without authentication, gitignored

### Step 5 — Publish to GitHub Pages

Fork this repository into your own GitHub account first. `index.html` is gitignored in the template but belongs in your fork — it contains only encrypted data, no secrets.

Enable GitHub Pages on your fork (Settings → Pages → Deploy from branch → `main`). Then push from your local clone of your fork:

```bash
git add index.html
git commit -m "update bookmarks"
git push
```

Your child can now visit `https://yourusername.github.io/clever-encrypt/` on their Chromebook, hold up the badge, and see their links.

---

## Updating bookmarks

1. Edit `bookmarks.json`
2. Run `npm run build`
3. Commit and push the regenerated `index.html`

---

## Previewing locally

After a build, open `debug.html` in any browser. It shows the full bookmark grid without requiring a badge scan. Use this while you are designing and adding links.

---

## What is in the repo

| File | Purpose |
| --- | --- |
| `setup.html` | One-time setup tool: scan an existing badge, generate a new one, and optionally reconstruct a backup QR |
| `diagnostic.html` | Developer tool: scan or upload any QR image and get a full bit-stream analysis — threshold thumbnails, ZXing fields, hex dump, ISO/IEC 18004 field parse, and the ready-to-copy `QR_BYTES=` line |
| `encrypt.mjs` | Build script — reads `.env` + `bookmarks.json`, writes `index.html` |
| `index.template.html` | Source template for the public page |
| `bookmarks.example.json` | Starter bookmark format |
| `.env.example` | Shows what `.env` should look like |
| `package.json` / `package-lock.json` | Node dependency manifest and lockfile |
| `docs/` | Technical reference and security write-up |

The following files are generated and gitignored. They stay on your machine and are never committed to the template repo:

- `index.html` — your encrypted public page; commit this in **your own fork** (not here) to deploy to GitHub Pages
- `debug.html` — plaintext preview for local testing
- `.env` — the badge key
- `bookmarks.json` — your plaintext bookmark list
- `node_modules/` — installed dependencies

---

## Don't have a school-issued QR code badge?

Open `setup.html` in Chrome and choose **"No, make one for me"**. It generates cryptographically random bytes, encodes them as a binary-mode QR code, and gives you the `QR_BYTES=` line for your `.env`. Download the PNG, print it, and laminate it — you now have your own badge. Standard QR scanner apps will fail to read it, which is the point.

---

## If the badge is lost or replaced

Schools sometimes reissue Clever badges. If that happens, run `setup.html` again with the new badge, update `.env`, and run `npm run build` again. The new `index.html` will be encrypted with the new badge.

---

## Security notes

- The encrypted blob in `index.html` is public, but it reveals nothing without the badge.
- The attack surface is **offline brute-force**: anyone can download `index.html` and run a
  local cracker with no rate limiting. PBKDF2 at 250,000 iterations raises the cost of each
  guess, but it cannot add entropy that is not in the badge payload.
- A genuine **Clever badge** carries a 96-bit cryptographically random token (the last 12 of
  its 26 payload bytes), which is computationally infeasible to brute-force. Its real exposure
  is physical — the token is a bearer secret, so anyone who photographs the QR has the key.
- A **generated badge** is stronger still (224 bits) and removes the dependency on Clever's
  token generation. Prefer it for anything beyond casual privacy, or if the badge is handled
  where a classmate could photograph it.
- The badge key never appears in the repository, in git history, or in the generated HTML.
- See [docs/SECURITY.md](docs/SECURITY.md) for threat model, crack time estimates by keyspace
  size, and a full entropy analysis of school-issued vs. generated badges.

---

> **Disclaimer:** This project is not affiliated with, endorsed by, or connected to Clever Inc. in any way. "Clever" and the Clever badge are trademarks of Clever Inc. This tool can read the QR code on a badge your child's school already issued, but it can also generate an unrelated QR badge of its own.