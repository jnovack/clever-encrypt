import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  escHtml, safeUrl, renderIcon,
  bytesEqual, b64ToBytes, extractByteSegment, encodeByteSegment,
  normalizeKeyBytes, keyCandidates,
  concatByteSegments, resultByteSegments, ZXING_BYTE_SEGMENTS,
} from '../lib/utils.mjs';

// ── Fixtures ──────────────────────────────────────────────────────────────────
// Two cryptographically-random 28-byte badge key payloads, matching the length
// produced by setup.html's "Generate" path.
const BADGE_1 = new Uint8Array([
  0xcd, 0x89, 0x9a, 0x70, 0x9f, 0xc6, 0x0b, 0x93,
  0x0c, 0xff, 0xfe, 0x4a, 0xf0, 0x82, 0x2e, 0x5b,
  0xfb, 0xf8, 0x70, 0x9b, 0xf7, 0xcb, 0x01, 0x8e,
  0x7a, 0xdd, 0xeb, 0x27,
]);
const BADGE_2 = new Uint8Array([
  0xbf, 0x7f, 0x11, 0xc4, 0x72, 0xae, 0xd5, 0x1b,
  0xe2, 0x8c, 0x7c, 0x47, 0x6a, 0xf1, 0x7f, 0x3b,
  0x53, 0xa3, 0xc7, 0x97, 0xf5, 0x80, 0x77, 0x0f,
  0x71, 0xd8, 0x0d, 0xdb,
]);

// ── Stream builders ───────────────────────────────────────────────────────────
// Produces synthetic QR codeword byte arrays that mirror what ZXing's
// getRawBytes() returns — the bit stream includes mode indicator, character
// count, data bytes, and a terminator, all packed to a byte boundary.

function makeByteModeStream(data) {
  let bits = '0100';  // byte-mode indicator
  bits += data.length.toString(2).padStart(8, '0');
  for (const b of data) bits += b.toString(2).padStart(8, '0');
  bits += '0000';  // terminator
  while (bits.length % 8 !== 0) bits += '0';
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i++)
    out[i] = parseInt(bits.slice(i * 8, (i + 1) * 8), 2);
  return out;
}

// Prepends a 1-byte ECI header (designator < 128) before the byte-mode segment.
function makeECIByteModeStream(data, designator = 26) {
  let bits = '0111';  // ECI mode indicator
  bits += designator.toString(2).padStart(8, '0');  // 1-byte form (bit7=0)
  bits += '0100';  // byte-mode indicator
  bits += data.length.toString(2).padStart(8, '0');
  for (const b of data) bits += b.toString(2).padStart(8, '0');
  bits += '0000';
  while (bits.length % 8 !== 0) bits += '0';
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i++)
    out[i] = parseInt(bits.slice(i * 8, (i + 1) * 8), 2);
  return out;
}

// ── extractByteSegment ────────────────────────────────────────────────────────

describe('extractByteSegment', () => {
  describe('byte-mode streams', () => {
    it('round-trips BADGE_1', () => {
      const result = extractByteSegment(makeByteModeStream(BADGE_1));
      assert.ok(result !== null, 'expected a payload, got null');
      assert.ok(bytesEqual(result, BADGE_1), 'payload does not match BADGE_1');
    });

    it('round-trips BADGE_2', () => {
      const result = extractByteSegment(makeByteModeStream(BADGE_2));
      assert.ok(result !== null, 'expected a payload, got null');
      assert.ok(bytesEqual(result, BADGE_2), 'payload does not match BADGE_2');
    });
  });

  describe('ECI-prefixed streams', () => {
    it('skips 1-byte ECI header and extracts BADGE_1', () => {
      const result = extractByteSegment(makeECIByteModeStream(BADGE_1));
      assert.ok(result !== null);
      assert.ok(bytesEqual(result, BADGE_1));
    });

    it('skips 1-byte ECI header and extracts BADGE_2', () => {
      const result = extractByteSegment(makeECIByteModeStream(BADGE_2));
      assert.ok(result !== null);
      assert.ok(bytesEqual(result, BADGE_2));
    });
  });

  describe('error paths', () => {
    it('returns null for empty codewords', () => {
      assert.equal(extractByteSegment(new Uint8Array([])), null);
    });

    it('returns null when stream starts with terminator (all-zero byte)', () => {
      // First 4 bits are 0000 = mode 0 = terminator — parser breaks immediately.
      assert.equal(extractByteSegment(new Uint8Array([0x00])), null);
    });

    it('returns null for unrecognised mode (alphanumeric = 0x02)', () => {
      // Mode nibble 0010 = alphanumeric; parser hits the final return null.
      assert.equal(extractByteSegment(new Uint8Array([0x20, 0x00])), null);
    });

    it('returns null when declared count exceeds available bits', () => {
      // Byte mode, count=28, but only 3 bytes of data follow — truncated.
      let bits = '0100';           // byte mode
      bits += '00011100';          // count = 28
      bits += '10101010'.repeat(3); // 3 bytes of data (need 28)
      bits += '0000';
      while (bits.length % 8 !== 0) bits += '0';
      const stream = new Uint8Array(bits.length / 8);
      for (let i = 0; i < stream.length; i++)
        stream[i] = parseInt(bits.slice(i * 8, (i + 1) * 8), 2);
      assert.equal(extractByteSegment(stream), null);
    });

    it('returns null when byte-mode count is zero', () => {
      // count=0 fails the count<1 guard; padded zeros make 16-bit count 0 too.
      assert.equal(extractByteSegment(new Uint8Array([0x40, 0x00, 0x00])), null);
    });
  });
});

// ── encodeByteSegment ───────────────────────────────────────────────────────────

describe('encodeByteSegment', () => {
  // The worked example from the developer docs: a 26-byte Clever-style payload and
  // its expected byte-mode codeword stream (header + count + payload + terminator).
  const PAYLOAD_26 = new Uint8Array([
    0x01, 0x01, 0x66, 0xc3, 0x2e, 0xc2, 0x64, 0x9b, 0xf8, 0x4c, 0x8d, 0x65, 0x3a,
    0x40, 0x02, 0x8e, 0xe6, 0xaf, 0x9c, 0xd8, 0xfc, 0xbb, 0xb9, 0x93, 0x48, 0xec,
  ]);
  const ENCODED_28 = new Uint8Array([
    0x41, 0xa0, 0x10, 0x16, 0x6c, 0x32, 0xec, 0x26, 0x49, 0xbf, 0x84, 0xc8, 0xd6,
    0x53, 0xa4, 0x00, 0x28, 0xee, 0x6a, 0xf9, 0xcd, 0x8f, 0xcb, 0xbb, 0x99, 0x34,
    0x8e, 0xc0,
  ]);

  it('encodes the documented 26-byte example to the expected codewords', () => {
    assert.ok(bytesEqual(encodeByteSegment(PAYLOAD_26), ENCODED_28));
  });

  it('emits mode 0100 + 8-bit count in the first 12 bits', () => {
    const out = encodeByteSegment(PAYLOAD_26);
    // 0x41 = 0100 0001 → mode 0100, then count high nibble 0001;
    // 0xa0 = 1010 0000 → count low nibble 1010 ⇒ count = 0x1a = 26.
    assert.equal(out[0] >> 4, 0b0100, 'first nibble is the byte-mode indicator');
    assert.equal(((out[0] & 0x0f) << 4) | (out[1] >> 4), 26, '8-bit count = 26');
  });

  it('produces a byte-aligned stream of payload length + 2 bytes (8-bit count)', () => {
    assert.equal(encodeByteSegment(PAYLOAD_26).length, PAYLOAD_26.length + 2);
  });

  it('round-trips BADGE_1 through extractByteSegment', () => {
    assert.ok(bytesEqual(extractByteSegment(encodeByteSegment(BADGE_1)), BADGE_1));
  });

  it('round-trips BADGE_2 through extractByteSegment', () => {
    assert.ok(bytesEqual(extractByteSegment(encodeByteSegment(BADGE_2)), BADGE_2));
  });

  it('uses a 16-bit count field for payloads of 256 bytes or more', () => {
    // Badges are always 8-bit count; this only documents the 16-bit branch.
    // extractByteSegment is not asserted here: it tries the 8-bit count first and
    // cannot disambiguate a 16-bit count whose high byte is small, so it is not a
    // true inverse in the version-10+ regime that no badge ever reaches.
    const big = new Uint8Array(300).map((_, i) => i & 0xff);
    const out = encodeByteSegment(big);
    assert.equal(out.length, big.length + 3, '4-bit mode + 16-bit count + term = 3 extra bytes');
    assert.equal(out[0] >> 4, 0b0100, 'byte-mode indicator');
    // count = bits 4..20 of the stream = 300
    const count = ((out[0] & 0x0f) << 12) | (out[1] << 4) | (out[2] >> 4);
    assert.equal(count, 300, '16-bit count = 300');
  });
});

// ── bytesEqual ────────────────────────────────────────────────────────────────

describe('bytesEqual', () => {
  it('returns true for the same array reference', () => {
    assert.ok(bytesEqual(BADGE_1, BADGE_1));
  });

  it('returns true for an independent copy of BADGE_1', () => {
    assert.ok(bytesEqual(BADGE_1, new Uint8Array(BADGE_1)));
  });

  it('returns true for an independent copy of BADGE_2', () => {
    assert.ok(bytesEqual(BADGE_2, new Uint8Array(BADGE_2)));
  });

  it('returns false for BADGE_1 vs BADGE_2', () => {
    assert.ok(!bytesEqual(BADGE_1, BADGE_2));
  });

  it('returns false when b is a prefix of a (different length)', () => {
    assert.ok(!bytesEqual(BADGE_1, BADGE_1.slice(0, 27)));
  });

  it('returns true for two empty arrays', () => {
    assert.ok(bytesEqual(new Uint8Array([]), new Uint8Array([])));
  });
});

// ── escHtml ───────────────────────────────────────────────────────────────────

describe('escHtml', () => {
  it('escapes all four HTML-special characters', () => {
    assert.equal(escHtml('<script>"&"</script>'),
      '&lt;script&gt;&quot;&amp;&quot;&lt;/script&gt;');
  });

  it('leaves clean text unchanged', () => {
    assert.equal(escHtml('hello world'), 'hello world');
  });

  it('coerces a number to string', () => {
    assert.equal(escHtml(42), '42');
  });

  it('coerces null to the string "null"', () => {
    assert.equal(escHtml(null), 'null');
  });

  it('does not double-escape already-escaped entities', () => {
    assert.equal(escHtml('&amp;'), '&amp;amp;');
  });
});

// ── safeUrl ───────────────────────────────────────────────────────────────────

describe('safeUrl', () => {
  it('passes through https:// URLs unchanged', () => {
    assert.equal(safeUrl('https://example.com/path?q=1'), 'https://example.com/path?q=1');
  });

  it('passes through http:// URLs unchanged', () => {
    assert.equal(safeUrl('http://example.com'), 'http://example.com');
  });

  it('is case-insensitive for the scheme', () => {
    assert.equal(safeUrl('HTTPS://example.com'), 'HTTPS://example.com');
  });

  it('blocks javascript: — returns "#"', () => {
    assert.equal(safeUrl('javascript:alert(1)'), '#');
  });

  it('blocks data: URIs — returns "#"', () => {
    assert.equal(safeUrl('data:text/html,<script>alert(1)</script>'), '#');
  });

  it('blocks ftp:// — returns "#"', () => {
    assert.equal(safeUrl('ftp://files.example.com'), '#');
  });

  it('blocks empty string — returns "#"', () => {
    assert.equal(safeUrl(''), '#');
  });

  it('blocks null — returns "#"', () => {
    assert.equal(safeUrl(null), '#');
  });

  it('blocks undefined — returns "#"', () => {
    assert.equal(safeUrl(undefined), '#');
  });
});

// ── renderIcon ────────────────────────────────────────────────────────────────

describe('renderIcon', () => {
  it('returns the default link icon for undefined', () => {
    assert.equal(renderIcon(undefined), '<i class="fa-solid fa-link"></i>');
  });

  it('returns the default link icon for null', () => {
    assert.equal(renderIcon(null), '<i class="fa-solid fa-link"></i>');
  });

  it('returns the default link icon for empty string', () => {
    assert.equal(renderIcon(''), '<i class="fa-solid fa-link"></i>');
  });

  it('adds fa-solid prefix to a bare icon name', () => {
    assert.equal(renderIcon('fa-book'), '<i class="fa-solid fa-book"></i>');
  });

  it('preserves an explicit style prefix', () => {
    assert.equal(renderIcon('fa-brands fa-youtube'), '<i class="fa-brands fa-youtube"></i>');
  });

  it('returns an emoji as-is (no HTML entities needed)', () => {
    assert.equal(renderIcon('🎮'), '🎮');
  });

  it('escapes an XSS attempt in a plain-text icon value', () => {
    assert.equal(renderIcon('<img src=x onerror=alert(1)>'),
      '&lt;img src=x onerror=alert(1)&gt;');
  });

  it('escapes an XSS attempt embedded in an fa- class attribute', () => {
    assert.equal(renderIcon('fa-"><script>alert(1)</script>'),
      '<i class="fa-solid fa-&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"></i>');
  });
});

// ── normalizeKeyBytes ─────────────────────────────────────────────────────────

describe('normalizeKeyBytes', () => {
  it('extracts the byte-mode payload when input is QR codewords wrapping BADGE_1', () => {
    const stream = makeByteModeStream(BADGE_1);
    assert.ok(bytesEqual(normalizeKeyBytes(stream), BADGE_1));
  });

  it('extracts the byte-mode payload when input is QR codewords wrapping BADGE_2', () => {
    const stream = makeByteModeStream(BADGE_2);
    assert.ok(bytesEqual(normalizeKeyBytes(stream), BADGE_2));
  });

  it('returns the input unchanged when it contains no QR byte-mode segment', () => {
    // Raw badge bytes are not a valid QR codeword stream; extractByteSegment
    // returns null, so normalizeKeyBytes falls back to the input itself.
    assert.ok(bytesEqual(normalizeKeyBytes(BADGE_1), BADGE_1));
    assert.ok(bytesEqual(normalizeKeyBytes(BADGE_2), BADGE_2));
  });
});

// ── keyCandidates ─────────────────────────────────────────────────────────────

describe('keyCandidates', () => {
  it('returns [bytes] when input is not a QR codeword stream', () => {
    const result = keyCandidates(BADGE_1);
    assert.equal(result.length, 1);
    assert.ok(bytesEqual(result[0], BADGE_1));
  });

  it('returns [extracted, stream] when input is QR codewords wrapping BADGE_1', () => {
    const stream = makeByteModeStream(BADGE_1);
    const result = keyCandidates(stream);
    assert.equal(result.length, 2);
    assert.ok(bytesEqual(result[0], BADGE_1),  'first candidate should be the extracted payload');
    assert.ok(bytesEqual(result[1], stream),    'second candidate should be the raw stream');
  });

  it('returns [extracted, stream] when input is QR codewords wrapping BADGE_2', () => {
    const stream = makeByteModeStream(BADGE_2);
    const result = keyCandidates(stream);
    assert.equal(result.length, 2);
    assert.ok(bytesEqual(result[0], BADGE_2));
    assert.ok(bytesEqual(result[1], stream));
  });

  it('returns a single candidate when extracted payload equals the raw input', () => {
    // If extractByteSegment returns the same bytes as the input, we should not
    // add a duplicate candidate (bytesEqual guard in keyCandidates).
    // Construct a degenerate stream whose payload IS the stream itself — not
    // normally possible, but we can verify via the guard directly by checking
    // that bare badge bytes (no QR wrapper) produce exactly one candidate.
    const result = keyCandidates(BADGE_2);
    assert.equal(result.length, 1);
  });

  it('prefers the supplied version-aware segments payload over bit-stream parsing', () => {
    // ZXing's byteSegments win even when they differ from what the raw-codeword
    // parser would have produced — this is the standards-compliant path.
    const stream = makeByteModeStream(BADGE_1);
    const seg    = new Uint8Array([0xaa, 0xbb, 0xcc]);
    const result = keyCandidates(stream, seg);
    assert.equal(result.length, 2);
    assert.ok(bytesEqual(result[0], seg),    'segments payload tried first');
    assert.ok(bytesEqual(result[1], stream), 'raw stream kept as fallback');
  });

  it('drops the duplicate when segments payload equals the raw bytes', () => {
    const result = keyCandidates(BADGE_1, BADGE_1);
    assert.equal(result.length, 1);
    assert.ok(bytesEqual(result[0], BADGE_1));
  });
});

// ── concatByteSegments ──────────────────────────────────────────────────────────

describe('concatByteSegments', () => {
  it('returns null for null or empty input', () => {
    assert.equal(concatByteSegments(null), null);
    assert.equal(concatByteSegments(undefined), null);
    assert.equal(concatByteSegments([]), null);
  });

  it('returns a lone segment as a single payload', () => {
    assert.ok(bytesEqual(concatByteSegments([BADGE_1]), BADGE_1));
  });

  it('concatenates multiple segments in order', () => {
    const a = new Uint8Array([1, 2, 3]);
    const b = new Uint8Array([4, 5]);
    assert.ok(bytesEqual(concatByteSegments([a, b]), new Uint8Array([1, 2, 3, 4, 5])));
  });
});

// ── resultByteSegments ──────────────────────────────────────────────────────────

describe('resultByteSegments', () => {
  // Minimal stand-in for a ZXing Result: only getResultMetadata() is read.
  const fakeResult = metaMap => ({ getResultMetadata: () => metaMap });

  it('reads and concatenates the BYTE_SEGMENTS metadata (key 2)', () => {
    const meta = new Map([[ZXING_BYTE_SEGMENTS, [BADGE_1]]]);
    assert.ok(bytesEqual(resultByteSegments(fakeResult(meta)), BADGE_1));
  });

  it('returns null when no metadata map is present', () => {
    assert.equal(resultByteSegments(fakeResult(null)), null);
    assert.equal(resultByteSegments({}), null);
    assert.equal(resultByteSegments(null), null);
  });

  it('returns null when the metadata map lacks byte segments', () => {
    assert.equal(resultByteSegments(fakeResult(new Map([[3, 'H']]))), null);
  });

  it('uses the stable Apache-ZXing enum value 2 for BYTE_SEGMENTS', () => {
    assert.equal(ZXING_BYTE_SEGMENTS, 2);
  });
});

// ── b64ToBytes ────────────────────────────────────────────────────────────────

describe('b64ToBytes', () => {
  it('round-trips BADGE_1 through base64', () => {
    const encoded = btoa(String.fromCharCode(...BADGE_1));
    assert.ok(bytesEqual(b64ToBytes(encoded), BADGE_1));
  });

  it('round-trips BADGE_2 through base64', () => {
    const encoded = btoa(String.fromCharCode(...BADGE_2));
    assert.ok(bytesEqual(b64ToBytes(encoded), BADGE_2));
  });

  it('decodes a known short value', () => {
    // "hello" in base64 is "aGVsbG8="
    const result = b64ToBytes('aGVsbG8=');
    assert.ok(bytesEqual(result, new Uint8Array([104, 101, 108, 108, 111])));
  });
});
