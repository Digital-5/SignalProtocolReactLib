# Plan: Spec-compliant Signal Protocol library for React Native + Spring Boot

## 1. Context

`signal-protocol-react-lib` is a TypeScript library used by a **React Native** app. A **Spring Boot**
backend distributes public prekeys and relays encrypted messages. Private keys and session state are
persisted by the app in **native secure storage** (iOS Keychain / Android Keystore-backed storage,
e.g. via `react-native-keychain`), which stores strings.

Specs used as reference (fetched from signal.org/docs):
- Double Ratchet, Revision 4 (2025-11-04)
- PQXDH, Revision 3 (2023-05-24, updated 2024-01-23)
- XEdDSA, Revision 1 (2016-10-20)

## 2. Current state (audit results)

Build and tests: `npm ci`, `npx jest` (7 suites, 71 tests, all pass), `npx tsc --noEmit` (0 errors).

### 2.1 XEdDSA — compliant
- `calculate_key_pair`, `hash_1` prefix, sign and verify follow the spec.
- Independently cross-checked: 50/50 signatures verify with noble's standard RFC 8032 Ed25519 verify
  under `convert_mont(u)`; `toMontgomery(convert_mont(u)) == u`; invalid `u = p-1` and wrong-length
  signatures are rejected.
- Minor: no explicit 64-byte signature length check; `console.error` on decode failure; existing test
  vectors are self-generated (regression only).

### 2.2 Double Ratchet — only the header-encryption variant (spec section 4), small deviations
Compliant: KDF_RK_HE (HKDF-SHA512, rk as salt), KDF_CK (HMAC-SHA256, 0x01/0x02), DHRatchetHE,
header key rotation, skipped-key trial decryption, state unchanged on failure (immutable state).

Deviations to fix:
| # | Issue | Spec |
|---|-------|------|
| D1 | Header encryption uses AES-GCM with a random **96-bit** nonce; spec requires a stateful nonce or **>= 128 bits** of random entropy because header keys are reused | 4.2 (must) |
| D2 | `CONCAT(AD, enc_header)` has no length prefix | 3.1 (should) |
| D3 | `skipMessageKeysHE` checks `MAX_SKIP` only when `CKr` exists | 3.5 / 4.6 |
| D4 | Alice's initial ratchet key pair is supplied by the caller (comment suggests reusing the PQXDH key) instead of `GENERATE_DH()` | 4.4, 7.1 |
| D5 | No cap on the total number of stored skipped message keys | 8.4 |
| D6 | Sections 5/6 (SPQR, Triple Ratchet) not implemented | out of scope (see 9) |

### 2.3 PQXDH — only primitives, no protocol
Present: X25519 keys, ML-KEM-1024 encap/decap, XEdDSA sign/verify, KDF (`0xFF*32 || KM`, the 32-byte
zero salt is equivalent to the spec's 64-byte zero salt because of HMAC key padding).

Missing / wrong:
- No prekey bundle, no bundle verification, no `SK` derivation, no `AD`, no initial message, no
  key identifiers, no last-resort KEM prekey.
- Kyber keys are signed raw; no `EncodeEC` / `EncodeKEM` type prefix.
- KDF info string says `CRYSTALS-KYBER-1024` but the KEM is ML-KEM-1024 (FIPS 203).
- `OneTimeKeyPair` bundles a one-time EC key and a one-time KEM key under one identifier; spec uses
  separate `IdEC` / `IdKEM`.
- `PQXDH.test.ts` uses `DH1 = DH(IKA, IKB)`; the spec is `DH1 = DH(IKA, SPKB)`.

### 2.4 Other findings
- No exported, working state serialization: `DR_Helper.toJson` uses `JSON.stringify`, which turns
  `skippedMessageKeys` (a `Map`) into `{}` and `Uint8Array` into index objects. `DR_Helper` is not exported.
- `DR_Helper.stringToUint8Array` guesses hex vs UTF-8; malformed input silently becomes a wrong key.
- `src/index.ts` imports `react-native-get-random-values`, which is not a declared dependency.
- Dependencies use `^` ranges; RN UI packages (`@react-native/new-app-screen`,
  `react-native-safe-area-context`, ...) are runtime dependencies; `npm audit`: 63 findings
  (3 critical, 9 high), not yet triaged as runtime vs dev-only.
- README / USAGE / SIGNAL_SPEC_COMPLIANCE.md are stale (document removed `DR_Init`, `ratchetEncrypt`,
  P-256, PKCS#8, HKDF default SHA-256, "100% compliant", 7-day cleanup vs actual 4 weeks).
- Committed artifacts: `signal-protocol-react-lib-0.0.1.tgz`, stray file `0.60`.

## 3. Design decisions

1. **The library owns the whole protocol** (PQXDH handshake + Double Ratchet). Apps never assemble
   DH outputs, `SK`, `AD` or header keys themselves. Reason: wrong handshake code still "works"
   (both sides derive the same wrong key), so it must be implemented and reviewed once.
2. **State in, state out.** Every protocol function is pure: it takes state objects and returns new
   state objects. The library never persists anything.
3. **Strings only at the boundary.** Internally everything is `Uint8Array`. The library exports
   explicit, versioned, strictly validated `serialize*` / `deserialize*` functions producing strings
   that the app stores in native secure storage.
4. **The app stores items separately**, not as one blob: identity, each signed prekey, each one-time
   prekey, each session. Functions return exactly which items to delete.
5. **The backend only ever sees public keys and ciphertexts.**
6. **Interop with libsignal is not a goal.** Encodings and constants below are our own choices, as the
   spec allows (implementer-defined).
7. Known limitation (documented, accepted): crypto runs in JS (`@noble/*`), so private keys are in JS
   memory while in use; native storage protects them at rest only. If keys must never enter JS, the
   alternative is native libsignal behind an RN bridge (note: AGPL-3.0).

## 4. Protocol parameters

| Parameter | Value |
|-----------|-------|
| curve | curve25519 (X25519 / XEdDSA) |
| hash | SHA-512 |
| pqkem | ML-KEM-1024 (`crystals-kyber-js` `MlKem1024`) |
| PQXDH info | `DIGITAL5_CURVE25519_SHA-512_ML-KEM-1024` (**breaking change** vs current string, see 10) |
| EncodeEC | `0x05 \|\| u` (33 bytes) |
| EncodeKEM | `0x0A \|\| pk` (1569 bytes) |
| PQXDH KDF | HKDF-SHA512, IKM = `0xFF*32 \|\| KM`, salt = 64 zero bytes, info as above, 32 bytes out |
| Ratchet init keys | HKDF-SHA512(IKM = SK, salt = 64 zero bytes, info = `DIGITAL5_DR_INIT`, 96 bytes) -> `RK \|\| HKA \|\| NHKB` |
| KDF_RK_HE | unchanged: HKDF-SHA512, salt = RK, IKM = DH out, info `DR-Root-Key`, 96 bytes |
| KDF_CK | unchanged: HMAC-SHA256(ck, 0x01) = mk, HMAC-SHA256(ck, 0x02) = next ck |
| Header AEAD | **XChaCha20-Poly1305** (`@noble/ciphers`, 192-bit random nonce) — fixes D1 |
| Message AEAD | AES-256-GCM, random 96-bit nonce (mk is single-use; allowed by spec) |
| AD | `EncodeEC(IKA) \|\| EncodeEC(IKB)`, stored in the session |
| CONCAT(AD, h) | `u32be(len(AD)) \|\| AD \|\| enc_header` — fixes D2 |
| MAX_SKIP | 1000 per chain |
| MAX_SKIPPED_TOTAL | 2000 per session, oldest evicted first — fixes D5 |

Key sizes: X25519 32/32 bytes; ML-KEM-1024 public key 1568, private key 3168, ciphertext 1568;
XEdDSA signature 64.

## 5. Library API (to implement)

All byte fields in serialized/wire objects are **base64** (standard, padded). Hex helpers in
`CryptoInterface.ts` stay for backward compatibility but are not used by the new API.

### 5.1 Key generation (Bob / every device)
```ts
generateIdentity(): Identity                          // X25519 key pair used for DH + XEdDSA
generateSignedPreKey(identity, id: number): SignedPreKey            // Sig(IK, EncodeEC(SPK), Z)
generateLastResortKemPreKey(identity, id: number): KemPreKey        // Sig(IK, EncodeKEM(PQSPK), Z), lastResort = true
generateOneTimePreKeys(startId: number, count: number): OneTimePreKey[]
generateOneTimeKemPreKeys(identity, startId: number, count: number): KemPreKey[]  // signed, lastResort = false

toPublicUpload(identity, signedPreKey, lastResortKem, oneTimes, oneTimeKems): PublicKeyUpload  // what goes to the backend
```
IDs: `IdEC` and `IdKEM` are separate unsigned 32-bit counters per device, chosen by the app.

### 5.2 Handshake
```ts
pqxdhInitiate(identity: Identity, bundle: PreKeyBundle, firstPlaintext: Uint8Array)
  → { session: Session, initialMessage: InitialMessage }
  // verifies both bundle signatures (throws on failure), generates EK, encapsulates to PQPK,
  // DH1 = DH(IKA, SPKB), DH2 = DH(EKA, IKB), DH3 = DH(EKA, SPKB), [DH4 = DH(EKA, OPKB)],
  // SK = KDF(DH1||DH2||DH3||[DH4]||SS), derives RK/HKA/NHKB, initialises Alice's ratchet with a
  // freshly generated ratchet key pair and DHr = SPKB (fixes D4), encrypts firstPlaintext with AD,
  // wipes EK private key, DH outputs and SS.

pqxdhRespond(identity: Identity, keys: ResponderKeys, initialMessage: InitialMessage)
  → { session: Session, plaintext: Uint8Array, usedOneTimePreKeyId?: number, usedOneTimeKemPreKeyId?: number }
  // ResponderKeys = the signed prekey, KEM prekey and optional one-time prekey referenced by the IDs
  // in initialMessage (the app looks them up). Decrypts the initial ciphertext; on failure throws and
  // returns nothing. Bob's ratchet key pair = SPKB.
  // The app MUST delete the returned one-time key IDs (never the last-resort KEM key).
```
`InitialMessage` = `{ version, identityKey (IKA), ephemeralKey (EKA), kemCiphertext, signedPreKeyId,
kemPreKeyId, oneTimePreKeyId?, message: RatchetMessage }`.

Alice keeps attaching the PQXDH fields to every message until she has received the first reply
(spec 7.1); `Session` tracks this (`pendingPreKey`), and `encrypt` returns an `InitialMessage`
until then.

### 5.3 Messaging
```ts
encrypt(session, plaintext) → { message: RatchetMessage | InitialMessage, session }
decrypt(session, message)   → { plaintext, session }
// Bob cannot send before he has received (CKs = None) → throws a typed error.
```

### 5.4 Serialization
```ts
serializeIdentity / deserializeIdentity
serializeSignedPreKey / deserializeSignedPreKey
serializeKemPreKey / deserializeKemPreKey
serializeOneTimePreKey / deserializeOneTimePreKey
serializeSession / deserializeSession
```
- Format: JSON `{ "v": 1, "type": "...", ...fields }`, bytes as base64, `Map` as array of entries
  (skipped keys: `{ hk, n, mk, ts }`).
- `deserialize*` validates `v`, `type`, every field's presence, base64 validity and exact byte length;
  throws `InvalidSerializedStateError` otherwise. No guessing.
- Remove / stop using `DR_Helper.toJson` and `stringToUint8Array`.

### 5.5 Errors
Typed errors exported: `InvalidSignatureError`, `InvalidSerializedStateError`,
`DecryptionFailedError`, `TooManySkippedMessagesError`, `SessionNotReadyError`.
Error messages must not contain key material.

## 6. Rules for the React Native app (document in README)

1. **Persist before acting**: after `encrypt`, store the new session, then send. After `decrypt`,
   store the new session, then display / acknowledge.
2. **One message at a time per session**: serialize encrypt/decrypt per peer (simple async queue).
3. **Separate storage items**: `identity`, `spk:<id>`, `kem:<id>`, `opk:<id>`, `session:<peerUserId>:<deviceId>`.
4. **Delete used one-time keys** returned by `pqxdhRespond` immediately after storing the session.
5. **Rotate** the signed prekey and last-resort KEM key periodically (e.g. weekly); keep the previous
   private keys for a grace period (e.g. 7 days) for delayed messages, then delete.
6. **Replenish** one-time prekeys when the backend reports a low count.
7. Polyfill: `import 'react-native-get-random-values'` first in the app entry.
8. Verify storage size limits of the chosen secure storage library (ML-KEM private key ≈ 4.2 KB in
   base64; sessions grow with skipped keys up to `MAX_SKIPPED_TOTAL`).
9. Show safety numbers / identity key fingerprints for out-of-band verification and warn on identity
   key change (spec 4.1).

## 7. Spring Boot backend

The backend stores public keys and ciphertexts only. All endpoints require authentication; a user may
only modify their own keys.

### 7.1 Endpoints
| Method | Path | Purpose |
|--------|------|---------|
| PUT | `/api/keys` | Upload / replace identity key (first time), signed prekey + sig, last-resort KEM prekey + sig |
| POST | `/api/keys/one-time` | Add one-time EC prekeys and signed one-time KEM prekeys |
| GET | `/api/keys/count` | Remaining one-time EC / KEM prekey counts for the caller |
| GET | `/api/keys/{userId}/{deviceId}/bundle` | Fetch a prekey bundle (see 7.2) |
| POST | `/api/messages` | Send an `InitialMessage` or `RatchetMessage` envelope to a recipient |
| GET | `/api/messages` | Fetch pending envelopes |
| DELETE | `/api/messages/{id}` | Acknowledge (delete) after the client persisted its session |

### 7.2 Bundle fetch semantics (critical)
- In **one transaction**: take one one-time EC prekey (if any) and one one-time KEM prekey; delete
  both. Use `SELECT ... FOR UPDATE SKIP LOCKED` (or equivalent) so two concurrent fetches never get
  the same key.
- If no one-time KEM prekey is left, return the last-resort KEM prekey (not deleted) and mark it as
  `lastResort: true`.
- Rate-limit bundle fetches per requester and per target to prevent prekey exhaustion.

### 7.3 Validation (Bean Validation on DTOs)
- Base64 fields decode to exact lengths: `EncodeEC` 33 bytes with prefix `0x05`, `EncodeKEM` 1569
  bytes with prefix `0x0A`, signatures 64 bytes, KEM ciphertext 1568 bytes.
- Key IDs are unsigned 32-bit integers; upload batch size capped (e.g. 100).
- Optionally verify prekey signatures server-side as a sanity check (clients still must verify).
- Envelope size cap; no plaintext or key material in logs.
- Notify contacts when a user's identity key changes.

### 7.4 Wire DTOs (JSON, base64 bytes)
```json
// PreKeyBundle
{ "identityKey": "...", "signedPreKey": { "id": 1, "publicKey": "...", "signature": "..." },
  "kemPreKey": { "id": 7, "publicKey": "...", "signature": "...", "lastResort": false },
  "oneTimePreKey": { "id": 42, "publicKey": "..." } }

// Envelope
{ "recipientUserId": "...", "recipientDeviceId": 1, "type": "INITIAL" | "RATCHET", "content": "<base64 serialized message>" }
```
The library provides `serializeMessage` / `deserializeMessage` for `content` (same strict rules as 5.4).

## 8. Implementation phases

### Phase 1 — Cleanup and foundations
- Declare `react-native-get-random-values`; move RN UI packages out of runtime deps; pin exact
  versions; triage `npm audit` (runtime vs dev) and fix Critical/High in runtime deps.
- Remove `signal-protocol-react-lib-0.0.1.tgz` and `0.60` from the repo (confirm with owner first).
- Add base64 + strict byte-length helpers.

### Phase 2 — Double Ratchet fixes
- D1: header AEAD -> XChaCha20-Poly1305.
- D2: length-prefixed `CONCAT`.
- D3: check `MAX_SKIP` before the `CKr` check.
- D4: `DR_Init_HE` generates Alice's ratchet key pair internally.
- D5: `MAX_SKIPPED_TOTAL` with oldest-first eviction.
- Session type stores `AD` and `pendingPreKey`.

### Phase 3 — PQXDH
- `EncodeEC` / `EncodeKEM`, new info string, key generation functions (5.1).
- `pqxdhInitiate` / `pqxdhRespond` (5.2), wiping of ephemeral secrets.
- Replace `OneTimeKeyPair` / `SignedKyberPublic` with the new types.

### Phase 4 — Serialization and public API
- `serialize*` / `deserialize*` (5.4), message serialization (7.4), typed errors (5.5).
- `src/index.ts` exports only the public API; internals not exported.

### Phase 5 — Tests
- Handshake: Alice and Bob derive the same `SK`; with and without one-time EC prekey; with one-time
  and with last-resort KEM prekey.
- **Independent formula test**: recompute `SK` in the test directly from noble X25519 / ML-KEM / HKDF
  with the spec formulas (`DH1 = DH(IKA, SPKB)`, ...) and compare with the library output.
- Tampered SPK signature / KEM signature -> `InvalidSignatureError`.
- Wrong `AD` (swapped identity) -> decryption fails.
- Serialization round trip for every type, including sessions with skipped keys; decrypt an
  out-of-order message **after** serialize/deserialize.
- Strict deserialization rejects wrong version, wrong type, bad base64, wrong lengths.
- Bob encrypts before receiving -> `SessionNotReadyError`.
- `MAX_SKIP` / `MAX_SKIPPED_TOTAL` limits.
- Header nonce length is 24 bytes (XChaCha).
- Fix the wrong `DH1 = DH(IKA, IKB)` in `PQXDH.test.ts`.
- Keep existing XEdDSA tests; add the RFC 8032 cross-check (noble `ed25519.verify` on
  `convert_mont(u)`) as a permanent test.

### Phase 6 — Documentation
- Rewrite README, USAGE and SIGNAL_SPEC_COMPLIANCE.md to match the code (honest status, no "100%").
- Document app rules (section 6) and backend contract (section 7).

### Phase 7 — Backend (Spring Boot, separate repo)
- Entities: `IdentityKey`, `SignedPreKey`, `KemPreKey` (with `lastResort`), `OneTimePreKey`, `Envelope`.
- Endpoints, transactional bundle fetch, validation, rate limiting (section 7).
- Integration test: two RN-library clients (Node test harness) complete a handshake through the API.

## 9. Out of scope
- Sparse Post-Quantum Ratchet and Triple Ratchet (Double Ratchet spec sections 5/6).
- Groups, multi-device fan-out, sealed sender.
- Interoperability with libsignal.

## 10. Open questions
1. Is the current protocol deployed anywhere? Changing the PQXDH info string, header AEAD and
   encodings breaks compatibility with existing sessions/keys. Assumed: not deployed.
2. Multi-device: is `deviceId` always `1` for now?
3. Which secure storage library (`react-native-keychain`, `expo-secure-store`, ...) and its size limits.
4. Signed prekey / last-resort rotation interval and grace period (proposed: 7 days / 7 days).
5. Is the AGPL-licensed native libsignal an acceptable alternative if keys must never be in JS memory?
