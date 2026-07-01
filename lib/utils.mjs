// ── HTML escaping ─────────────────────────────────────────────────────────────

export function escHtml(s) {
  return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}

// ── URL scheme guard ───────────────────────────────────────────────────────────
// Rejects any scheme that is not http or https to prevent javascript: and
// data: URIs from landing in href attributes.

export function safeUrl(s) {
  const str = String(s ?? '');
  return /^https?:\/\//i.test(str) ? str : '#';
}

// ── Bookmark icon renderer ─────────────────────────────────────────────────────

export function renderIcon(icon) {
  if (!icon) return '<i class="fa-solid fa-link"></i>';
  if (icon.startsWith('fa-')) {
    const cls = icon.includes(' ') ? icon : `fa-solid ${icon}`;
    return `<i class="${escHtml(cls)}"></i>`;
  }
  return escHtml(icon);
}

// ── Byte utilities ─────────────────────────────────────────────────────────────

export function bytesEqual(a, b) {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

export function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ── Key candidate helpers ──────────────────────────────────────────────────────
// Both functions are used by the unlock flow: setup.html to normalise a scanned
// badge before writing QR_BYTES, and index.html to generate the list of keys to
// try during decryption.

// Extracts the byte-mode payload from raw QR codewords; falls back to the
// codewords themselves when no byte-mode segment is found (e.g. the caller
// already has bare key bytes, not a QR stream).
export function normalizeKeyBytes(bytes) {
  return extractByteSegment(bytes) || bytes;
}

// Returns the candidates to attempt for decryption, most-specific first.
// `segmentsPayload`, when provided, is ZXing's version-aware byte-mode payload
// (see resultByteSegments) and is preferred as the key payload; otherwise we fall
// back to bit-stream parsing the raw codewords with extractByteSegment. The raw
// bytes are always included as a final fallback for QR_BYTES values written by
// older builds. The chosen payload is tried first only when it differs from the
// raw bytes, avoiding a duplicate PBKDF2 attempt.
export function keyCandidates(rawBytes, segmentsPayload = null) {
  const out = [rawBytes];
  const payload = segmentsPayload ?? extractByteSegment(rawBytes);
  if (payload && !bytesEqual(payload, rawBytes)) out.unshift(payload);
  return out;
}

// ── ZXing byte segments (version-aware, standards-compliant) ─────────────────────
// ZXing decodes each QR byte-mode segment using the correct character-count width
// derived from the symbol version (ISO/IEC 18004 §8.4: 8 bits for versions 1–9,
// 16 bits for 10+), then exposes those segments as Result metadata under
// ResultMetadataType.BYTE_SEGMENTS. Reading them is the right way to recover the
// payload: the decoder already knew the version, so there is no count-width
// ambiguity to guess at — unlike extractByteSegment, which only sees raw codewords
// and assumes an 8-bit count. extractByteSegment remains the fallback for callers
// that have only raw bytes (no Result), and for badge-sized QRs the two agree
// exactly.
//
// The UMD bundle minifies the enum name away, but the numeric value is a stable
// Apache-ZXing constant.
export const ZXING_BYTE_SEGMENTS = 2;

// Concatenates ZXing's byte-mode segments (a List<Uint8Array>) into the single
// logical payload, in order. Returns null when there are no byte segments.
export function concatByteSegments(segments) {
  if (!segments || segments.length === 0) return null;
  const total = segments.reduce((sum, s) => sum + s.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const s of segments) { out.set(s, off); off += s.length; }
  return out;
}

// Pulls the authoritative byte-mode payload from a ZXing Result via the
// version-aware byteSegments metadata. Returns null when the metadata is absent,
// signalling the caller to fall back to extractByteSegment on the raw codewords.
// Reads only getResultMetadata(), so it stays decoupled from the rest of the
// ZXing Result API and is safe to call defensively.
export function resultByteSegments(result) {
  const meta = result?.getResultMetadata?.();
  return concatByteSegments(meta?.get?.(ZXING_BYTE_SEGMENTS));
}

// ── QR bit-stream parser ───────────────────────────────────────────────────────
// Walk the QR data codeword bit stream to find the byte-mode segment payload,
// skipping ECI headers. Returns the extracted bytes or null if no byte-mode
// segment is found.
//
// ZXing's getRawBytes() returns the raw data codewords, which include the QR
// mode indicator and character count as part of the bit stream. This parser
// handles three cases:
//   mode 4  — byte-mode segment (the target)
//   mode 7  — ECI header (skipped; 1, 2, or 3 bytes depending on lead bits)
//   mode 5/9 — FNC1 markers (no data, skipped)
//   mode 0  — terminator (stop)
//   any other mode — unrecognised; returns null

export function extractByteSegment(codewords) {
  let bits = '';
  for (const b of codewords) bits += b.toString(2).padStart(8, '0');

  let pos = 0;
  const read = n => {
    if (pos + n > bits.length) return null;
    const v = parseInt(bits.slice(pos, pos + n), 2);
    pos += n;
    return v;
  };

  for (let iter = 0; iter < 20; iter++) {
    const mode = read(4);
    if (mode === null || mode === 0) break;

    if (mode === 7) {
      // ECI designator: 1 byte if bit7=0, 2 bytes if bits7-6=10, 3 if bits7-5=110
      const b1 = read(8);
      if (b1 === null) break;
      if (b1 & 0x80) { read(8); if (b1 & 0x40) read(8); }
      continue;
    }

    if (mode === 5 || mode === 9) continue;

    if (mode === 4) {
      // Try 8-bit count (QR versions 1–9) then 16-bit (versions 10+)
      for (const countBits of [8, 16]) {
        const savedPos = pos;
        const count = read(countBits);
        if (count === null || count < 1 || pos + count * 8 > bits.length) {
          pos = savedPos; continue;
        }
        const payload = new Uint8Array(count);
        for (let i = 0; i < count; i++)
          payload[i] = parseInt(bits.slice(pos + i*8, pos + (i+1)*8), 2);
        return payload;
      }
      return null;
    }

    return null;
  }
  return null;
}

// ── QR byte-mode encoder ────────────────────────────────────────────────────────
// Inverse of extractByteSegment: wraps a raw payload in a QR byte-mode bit stream
// and packs it MSB-first into codeword bytes. The stream is:
//
//   [4-bit mode = 0100][N-bit character count][payload bytes][4-bit terminator]
//
// The count field is 8 bits for payloads under 256 bytes (QR versions 1–9, which
// covers every realistic badge) and 16 bits otherwise (versions 10+). Because the
// header is always 4 bits short of a byte boundary (12 bits for an 8-bit count),
// the 4-bit terminator lands the stream exactly on a byte boundary, so the only
// padding ever needed is the zero-fill loop below for the 16-bit-count edge case.
//
// This is the logical byte-mode encoding only — a physical QR also appends
// error-correction and 0xEC/0x11 capacity pad codewords, which ZXing returns from
// getRawBytes() but extractByteSegment() ignores. Round-trips: for any payload,
// extractByteSegment(encodeByteSegment(payload)) deep-equals payload.
export function encodeByteSegment(payload, countBits = payload.length < 256 ? 8 : 16) {
  let bits = '0100';                                            // byte-mode indicator
  bits += payload.length.toString(2).padStart(countBits, '0'); // character count
  for (const b of payload) bits += b.toString(2).padStart(8, '0');
  bits += '0000';                                              // terminator
  while (bits.length % 8 !== 0) bits += '0';                   // pad to byte boundary

  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i++)
    out[i] = parseInt(bits.slice(i * 8, (i + 1) * 8), 2);
  return out;
}
