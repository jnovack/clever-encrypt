import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Integration tests for the build script's input-validation surface. The failure
// paths under test all exit before encrypt.mjs reads index.template.html / the
// ZXing bundle, so an isolated temp cwd with just .env and bookmarks.json is
// enough — no need to stage the rest of the project tree.
const ENCRYPT = fileURLToPath(new URL('../encrypt.mjs', import.meta.url));

// A valid 26-byte payload encoded as base64, so QR_BYTES decoding succeeds and
// the build proceeds past atob() to bookmarks parsing.
const VALID_QR = Buffer.from(new Uint8Array(26).fill(1)).toString('base64');

function runBuild({ env, bookmarks }) {
  const dir = mkdtempSync(join(tmpdir(), 'enc-'));
  try {
    if (env !== undefined)       writeFileSync(join(dir, '.env'), env);
    if (bookmarks !== undefined) writeFileSync(join(dir, 'bookmarks.json'), bookmarks);
    const r = spawnSync(process.execPath, [ENCRYPT], { cwd: dir, encoding: 'utf8' });
    return { status: r.status, stderr: r.stderr ?? '' };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ── #ENC-ERR-01: malformed bookmarks.json must exit cleanly ─────────────────────

describe('build: bookmarks.json parsing', () => {
  it('exits 1 with a friendly message on invalid JSON (trailing comma)', () => {
    const { status, stderr } = runBuild({
      env: `QR_BYTES=${VALID_QR}`,
      bookmarks: '[ { "name": "x", "url": "https://x.test" }, ]', // trailing comma
    });
    assert.equal(status, 1);
    assert.match(stderr, /bookmarks\.json is not valid JSON/);
    assert.doesNotMatch(stderr, /SyntaxError/, 'should not surface a raw stack trace');
  });
});

// ── #ENC-ERR-02: malformed QR_BYTES base64 must exit cleanly ────────────────────

describe('build: QR_BYTES decoding', () => {
  it('exits 1 with a friendly message on non-base64 QR_BYTES (whole line pasted)', () => {
    // Simulates pasting the whole "QR_BYTES=..." line as the value; the inner
    // "QR_BYTES=" makes the value invalid base64.
    const { status, stderr } = runBuild({ env: `QR_BYTES=QR_BYTES=${VALID_QR}` });
    assert.equal(status, 1);
    assert.match(stderr, /QR_BYTES in \.env is not valid base64/);
    assert.doesNotMatch(stderr, /InvalidCharacterError/, 'should not surface a raw stack trace');
  });
});

// ── #ENC-NULL-01: non-object bookmark elements must exit cleanly ────────────────

describe('build: bookmark element shape', () => {
  for (const [label, json] of [
    ['null element',        '[null]'],
    ['primitive element',   '[123]'],
    ['nested-array element', '[[1,2,3]]'],
  ]) {
    it(`exits 1 with a friendly message on a ${label}`, () => {
      const { status, stderr } = runBuild({
        env: `QR_BYTES=${VALID_QR}`,
        bookmarks: json,
      });
      assert.equal(status, 1);
      assert.match(stderr, /each bookmark must be an object/);
      assert.doesNotMatch(stderr, /Cannot read properties/, 'should not surface a raw TypeError');
    });
  }
});
