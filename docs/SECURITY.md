# Security Model

This document covers the threat model, cryptographic implementation, key entropy analysis,
and offline attack estimates for this project. The short version is in the README. Read this
if you are deciding whether to use a school-issued Clever badge or a generated badge, or if
you want to understand what "secure enough" actually means here.

---

## What this protects against

- **Casual snooping.** Someone who picks up the Chromebook, visits the page, and does not have
  the physical badge sees only a camera viewfinder.
- **Passive observers.** The ciphertext in `index.html` is public and reveals nothing about
  the bookmark list without the badge.
- **Credential reuse.** There is no password to phish, reuse, or forget.

## What this does not protect against

- **Determined offline attack.** The ciphertext is public. Anyone can download `index.html`
  and run a brute-force search locally with no rate limiting. The only cost barrier is the
  PBKDF2 iteration count (see crack time estimates below).
- **Physical theft of the badge.** Possession of the badge is possession of the key.
- **Attacker with machine access.** If someone can modify `bookmarks.json` and rerun the
  build, the bookmarks are theirs. `.env` must be protected like any other secret.
- **Metadata.** An observer can see that `index.html` *exists* at your GitHub Pages URL and
  that it uses this layout; they cannot read its contents.

This is not the right tool for protecting medical records, financial data, or anything a
motivated adversary would spend more than a few hours attacking.

---

## Cryptographic implementation

```
badge bytes ──PBKDF2-SHA-256──► AES-GCM-256 key ──encrypt──► ciphertext
             (250 000 iter,
              random 16-byte salt,
              random 12-byte IV)
```

- **PBKDF2-SHA-256 at 250,000 iterations** — each password guess costs 250,000 HMAC-SHA-256
  operations. This is the primary brake on brute-force attacks.
- **AES-GCM-256** — provides confidentiality and authentication. An incorrect key does not
  produce garbled output; the authentication tag fails and `crypto.subtle.decrypt` throws.
  The scan loop uses this as a clean wrong-key signal.
- **Non-extractable keys** — `importKey` and `deriveKey` both set `extractable: false`. The
  key cannot be read back out of the WebCrypto key store by JavaScript on the same page.
- **Fresh salt and IV per build** — every `npm run build` produces a different ciphertext
  from the same plaintext. AES-GCM requires a unique IV per encryption; the random 12-byte IV
  satisfies this with negligible collision probability over any realistic build count
  (2^96 IV space).

The cryptographic primitives are sound. The only meaningful attack surface is the entropy of
the badge payload itself.

---

## The entropy problem

PBKDF2 is a key *stretching* function, not a key *generating* function. It multiplies the
cost of each guess, but it cannot add entropy that is not in the input. If the badge payload
has 20 bits of entropy, an attacker has a 20-bit keyspace to search — just at 250,000×
the cost per guess compared to a raw hash.

### School-issued Clever badges

Clever documented the badge format in a [2016 engineering post][clever-badges], and decoding
a badge confirms it. A badge QR carries **26 bytes** in binary mode, structured as four
fields:

| Bytes | Field | Entropy to an attacker | Notes |
| --- | --- | --- | --- |
| `0` | Version | ~0 bits | Version number for the badge |
| `1` | Sequence | ~0 bits | Sequence number that increments each time a new badge is created |
| `2–13` | Student identifier | low / partially guessable | 12-byte MongoDB ObjectId (see below) |
| `14–25` | Token | **96 bits** | 12 bytes from a CSPRNG; stored server-side only as a SHA-256 hash |

Clever describes the token as "12 bytes of entropy … approximately equivalent to a random
15-character alphanumeric password with symbols." Comparing two badges for one account before
and after a reissue shows how the fields behave. The bytes below are a **fabricated example**,
not a real badge:

```text
before:  01 01 | 64 f7 3b 68 07 d0 9a 05 08 12 9d 3c | 2f c8 e1 82 43 f9 e1 38 33 09 d5 24
after:   01 02 | 64 f7 3b 68 07 d0 9a 05 08 12 9d 3c | 93 fb 13 6c 50 b3 a0 8f 44 48 19 d4
         vv sq |                   student id (same) |  token (12 B, rotated)
```

Clever's post identifies four fields: a unique identifier, a "version number for the badge,"
a "sequence number that increments each time a new badge is created," and the token. The
first two bytes (0–1) account for the version number and sequence number, but Clever's post
does not clarify whether "version number for the badge" tracks format revisions.
In this fabricated example, sequence is shown incrementing to reflect that a new badge was
generated; what it means is uncertain. The student identifier (bytes 2–13) is the account's
stable "username." Every token byte rotates, making the old QR code worthless even if a
physical copy was retained.

**The student identifier is a MongoDB ObjectId.** Clever runs on MongoDB, and the 12-byte
student identifier (bytes 2–13) matches the ObjectId format exactly. A MongoDB ObjectId
packs four sub-fields into those 12 bytes: a 4-byte big-endian Unix timestamp (seconds),
5 bytes of process-unique randomness, and a 3-byte incrementing counter. The creation
timestamp is therefore directly readable from the first four bytes of this field.

In the fabricated example above, the first four bytes of the student identifier are
`64 f7 3b 68`. Decoded as a big-endian 32-bit integer that is `1693924200`, which
converts to **2023-09-05 14:30:00 UTC** — consistent with the first day of a school year.
The student identifier is identical in both the `before` and `after` rows of that example
because it is a property of the student record, not the badge; rotating the token does
not change who the student is.

Because the creation timestamp is embedded in the identifier and ObjectId randomness is
process-seeded rather than CSPRNG-derived, an attacker who knows approximately when a
school district provisioned accounts could narrow the candidate space for this field. That
is why the table rates it "low / partially guessable" rather than zero bits. The 96-bit
token, however, makes this irrelevant to the attack difficulty.

**Effective entropy: ~96 bits.** PBKDF2 consumes the whole 26-byte payload, so even though
the 14-byte identity prefix is low-entropy and partially public, the 96-bit random token
dominates. That places a school-issued Clever badge in the *computationally infeasible* tier
of the crack-time table below — far stronger than a sequential-ID card.

**Expiration is not in the badge.** A scan of both payloads found no plaintext expiration
date in any byte window. Clever enforces expiry and revocation server-side: reissuing
regenerates the database record with a new token and increments the sequence number, which is why the
token bytes change between years while the student identifier bytes do not.

> **Note on non-Clever cards.** Some access-control systems encode student cards as Wiegand 26
> (16–24 effective bits) or similar low-entropy identifiers. A QR badge built around such an
> identifier would be brute-forceable in minutes — see the 16–24 bit rows below. This does
> **not** apply to genuine Clever badges, whose 96-bit token is the security boundary.

[clever-badges]: https://engineering.clever.com/2016/05/12/clever-badges-our-commitment-to-security/

### Generated badges (`setup.html` → "Generate")

The generate path calls `crypto.getRandomValues(new Uint8Array(28))`, producing 28 bytes of
cryptographically random data from the browser's CSPRNG.

**Entropy: 224 bits.** This is the full security level of AES-256 key derivation. Exhaustive
search is computationally infeasible with any foreseeable technology.

---

## Offline attack analysis

The encrypted payload is embedded in `index.html`, which is served publicly from GitHub Pages.
An attacker:

1. Downloads `index.html` (one HTTP request, ~400 KB).
2. Extracts the JSON payload: `v`, `iter`, `salt`, `iv`, `ct`.
3. Runs a local PBKDF2-SHA-256 cracker (e.g., hashcat mode 12000) with no rate limit, no
   lockout, and no detection.

The PBKDF2 iteration count is the *only* barrier between the attacker and the bookmark list.

---

## Crack time estimates

Modern GPUs parallelize across password candidates even when each candidate requires
sequential PBKDF2 iterations. A single RTX 4090 achieves approximately **20,000–40,000
PBKDF2-SHA-256 guesses per second** at 250,000 iterations (derived from ~22 GH/s raw
SHA-256 throughput, 500,000 SHA-256 block operations per guess, with GPU kernel overhead).

Estimates use **30,000 guesses/second** (single RTX 4090) and
**240,000 guesses/second** (8-GPU workstation) as reference points. "Expected" is the time
to reach a 50% probability of success assuming uniform random keyspace sampling.

| Effective entropy | Keyspace | Single GPU (expected) | 8-GPU rig (expected) |
| --- | --- | --- | --- |
| 16 bits (facility code known) | 65,536 | **< 2 seconds** | < 1 second |
| 24 bits (Wiegand, facility unknown) | 16.7 million | **~4 minutes** | ~35 seconds |
| 26 bits | 67 million | ~18 minutes | ~2 minutes |
| 32 bits | 4.3 billion | ~20 hours | ~2.5 hours |
| 64 bits | 1.8 × 10¹⁹ | ~19 million years | ~2.4 million years |
| 128 bits | 3.4 × 10³⁸ | computationally infeasible | computationally infeasible |
| 224 bits (generated badge) | 2.7 × 10⁶⁷ | computationally infeasible | computationally infeasible |

**Takeaway:** a genuine Clever badge carries a 96-bit random token, which lands in the
bottom two rows — computationally infeasible. The low-entropy rows apply only to badges built
around a sequential identifier (a non-Clever access card, or a hypothetical poorly generated
token), not to standard Clever badges. A generated badge (224 bits) is immune by an even
wider margin.

---

## Recommendations

**A genuine Clever badge is cryptographically strong.** Its 96-bit random token puts offline
brute-force out of reach, so a school-issued badge is suitable even for moderately sensitive
bookmark lists. The real exposure is physical: the token is a bearer secret, so anyone who
photographs the QR code has the key. Treat the badge like a house key.

**A generated badge is stronger still and removes the trust dependency.** Open `setup.html`,
choose "Generate", and laminate the printed QR. The 224-bit keyspace is infeasible regardless
of hardware, and it does not depend on Clever's token generation or on the badge never being
photographed by a classmate.

**Sampling your own badge confirms the structure.** Extracting and comparing the raw bytes of
two badges (via `setup.html`) shows it directly: the version + sequence + student-ID prefix
stays constant while the 12-byte token changes on reissue. If a badge's bytes instead look
sequential or low-entropy throughout, it is not a standard Clever badge and may be weak.

**PBKDF2 iterations are a tuning knob.** The `ITER` constant in `encrypt.mjs` defaults to
250,000. Doubling it to 500,000 halves attacker throughput but also doubles the ~1-second
unlock delay on a Chromebook. Tripling it is likely the practical limit before the badge-scan
UX degrades noticeably.
