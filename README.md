# signal-protocol-react-lib

TypeScript implementation of the Signal Protocol for React Native apps, paired
with a Spring Boot backend that distributes public prekeys and relays
encrypted envelopes.

- **Double Ratchet** (spec rev. 4, section 4 header-encryption variant)
- **PQXDH** (spec rev. 3) with X25519 + ML-KEM-1024
- **XEdDSA** (spec rev. 1) for signatures and JWT authentication

Built on `@noble/curves`, `@noble/ciphers`, `@noble/hashes` and
`@noble/post-quantum` — no BouncyCastle, no native code.

## Status and honest limitations

- D6 (SPQR / Triple Ratchet, Double Ratchet spec sections 5/6) is **not**
  implemented. Groups, multi-device fan-out and sealed sender are out of scope.
- **Interop with libsignal is not a goal.** Encodings and constants are our own
  choices, as the spec allows.
- Crypto runs in JS: private keys live in JS memory while in use. Native
  secure storage protects them only at rest. If keys must never enter JS,
  the alternative is native libsignal behind an RN bridge (AGPL-3.0).
- Protocol constants changed vs earlier releases (`DIGITAL5_CURVE25519_SHA-512_ML-KEM-1024`,
  XChaCha20-Poly1305 header AEAD, EncodeEC/EncodeKEM prefixes) — **breaking**;
  existing sessions must be re-established.

## Setup

```bash
npm install signal-protocol-react-lib react-native-get-random-values
```

In the app's entry file, **before anything else**:

```ts
import 'react-native-get-random-values';
```

The library also uses the standard `TextEncoder` and `TextDecoder` globals.
If your React Native runtime does not provide them, install a UTF-8 polyfill
before importing the library. Node 20.19+ does not need these polyfills.

## Quick start

```ts
import {
  generateIdentity, generateSignedPreKey, generateLastResortKemPreKey,
  generateOneTimePreKeys, generateOneTimeKemPreKeys, toPublicUpload,
  pqxdhInitiate, pqxdhRespond, encrypt,
  serializeIdentity, serializeSignedPreKey, serializeKemPreKey,
  serializeOneTimePreKey, serializeSession, serializeMessage, deserializeMessage,
  isInitialMessage, messageType,
} from 'signal-protocol-react-lib';

// --- once per device ---
const identity = generateIdentity();
const spk = generateSignedPreKey(identity, 1);
const kem = await generateLastResortKemPreKey(identity, 7);
const otks = generateOneTimePreKeys(100, 20);
const kemOtks = await generateOneTimeKemPreKeys(identity, 20, 20);
await secureStore.set('identity', serializeIdentity(identity));
await secureStore.set(`spk:${spk.id}`, serializeSignedPreKey(spk));
for (const key of [kem, ...kemOtks]) await secureStore.set(`kem:${key.id}`, serializeKemPreKey(key));
for (const key of otks) await secureStore.set(`opk:${key.id}`, serializeOneTimePreKey(key));
const userId = await api.register({username, ...toPublicUpload(identity, spk, kem, otks, kemOtks)});

// --- Alice starts a session ---
const bundle = await api.getBundle(bobUserId, bobDeviceId);   // PreKeyBundle
let {session, initialMessage} =
    await pqxdhInitiate(identity, bundle, utf8('hello'));
await secureStore.set(`session:${bobUserId}:${bobDeviceId}`, serializeSession(session));
await api.sendMessage({
  recipientUserId: bobUserId, recipientDeviceId: bobDeviceId,
  type: 'INITIAL', content: serializeMessage(initialMessage),
});

// --- Bob responds ---
const incoming = deserializeMessage(envelope.content);
if (!isInitialMessage(incoming)) throw new Error('Expected an initial message');
const keys = await loadKeysFromStore(incoming);  // ResponderKeys matching the message ids
const {session: bobSession, plaintext, usedOneTimePreKeyId, usedOneTimeKemPreKeyId} =
    await pqxdhRespond(bobIdentity, keys, incoming);
await secureStore.set(`session:${aliceUserId}:${aliceDeviceId}`, serializeSession(bobSession));
// then delete the used one-time keys and acknowledge the envelope

// --- messaging ---
const out = await encrypt(session, utf8('hi'));
session = out.session;
await secureStore.set(`session:${bobUserId}:${bobDeviceId}`, serializeSession(session));
await api.sendMessage({
  recipientUserId: bobUserId, recipientDeviceId: bobDeviceId,
  type: messageType(out.message), content: serializeMessage(out.message),
});
```

## Rules for the app

1. **Persist before acting**: after `encrypt`, store the new session, then
   send. After `decrypt`, store the new session, then display/acknowledge.
2. **One message at a time per session**: serialize encrypt/decrypt per peer
   with a simple async queue.
3. **Separate storage items**: `identity`, `spk:<id>`, `kem:<id>`, `opk:<id>`,
   `session:<peerUserId>:<deviceId>`.
4. **Delete used one-time keys** returned by `pqxdhRespond` immediately after
   storing the session (never the last-resort KEM key).
5. **Rotate** the signed prekey and last-resort KEM key periodically
   (e.g. weekly); keep the previous private keys for a grace period (~7 days)
   for delayed messages, then delete.
6. **Replenish** one-time prekeys when the backend reports a low count
   (`GET /api/v1/keys/count`).
7. **Polyfill first**: `import 'react-native-get-random-values'` as the first
   import of the app.
8. **Storage limits**: an ML-KEM private key is ~4.2 KB in base64; sessions
   grow with skipped keys up to `MAX_SKIPPED_TOTAL` (2000). Verify the limits
   of the chosen secure-storage library.
9. **Identity verification**: pin peer identity keys, display
   `fingerprint(identityPublicKey)` for out-of-band comparison, and warn
   before establishing a session with a changed peer identity. This fingerprint
   is not a libsignal safety number.
10. **Key ids**: unsigned 32-bit integers, app-chosen. One `IdKEM` counter
    covers both the last-resort and one-time KEM prekeys; `IdEC` covers
    signed + one-time EC prekeys.

## API overview

See `USAGE.md` for the full API and wire contracts,
`SIGNAL_SPEC_COMPLIANCE.md` for spec-conformance details.

| Function | Purpose |
|---|---|
| `generateIdentity` | X25519 identity key pair (clamped, XEdDSA-capable) |
| `generateSignedPreKey` / `generateLastResortKemPreKey` / `generateOneTimePreKeys` / `generateOneTimeKemPreKeys` | prekey generation |
| `toPublicUpload` | `PublicKeyUpload` DTO for `PUT /api/v1/keys` |
| `pqxdhInitiate` | initiator handshake → `{session, initialMessage}` |
| `pqxdhRespond` | responder handshake → `{session, plaintext, usedOneTimePreKeyId?, usedOneTimeKemPreKeyId?}` |
| `encrypt` / `decrypt` | message encryption (`encrypt` returns `InitialMessage` while `pendingPreKey` is set) |
| `serialize*` / `deserialize*` | strict versioned storage format |
| `serializeMessage` / `deserializeMessage` | envelope `content` encoding |
| `createAuthToken` | XEdDSA-signed JWT for `Authorization: Bearer` |
| `safetyNumber` | Signal Numeric Fingerprint v0 symmetric 12x5 decimal safety number |
| `safetyNumberQr` / `verifySafetyNumberQr` | versioned `D5:sn:1` QR URI (sorted 32-byte party digests, zero PII) and constant-time verifier |
| `fingerprint` | legacy single-key hex fingerprint (kept for backward compatibility) |
| `isInitialMessage` / `messageType` | message discrimination |

Errors: `InvalidSignatureError`, `InvalidSerializedStateError`,
`DecryptionFailedError`, `TooManySkippedMessagesError`,
`SessionNotReadyError`. Error messages never contain key material.

When Bob receives an `InitialMessage` and already has a session for that peer,
call `decrypt` (not `pqxdhRespond`) — it validates the embedded identity key
against the session.

## TypeScript and Java KEM upload test fixture

[`kem-uploads-v1.json`](__tests__/fixtures/kem-uploads-v1.json) contains only
synthetic public keys and signatures in lowercase hex. Use `identityKey` (a
32-byte X25519 public key) to verify both distinct 1568-byte ML-KEM-1024 keys:

| Public key | XEdDSA signature (64 bytes) |
|---|---|
| `registration.kemKey` | `registration.keyKemSignature` |
| `oneTime.oneTimeKemKey` | `oneTime.oneTimeKemSignature` |

KEM signatures cover the decoded key bytes, not the UTF-8 text of the hex
encoding. JWT signatures cover the ASCII bytes of
`base64url(header).base64url(payload)`. Java 17+ consumers should read the
fixture from a pinned Git checkout, check `version == 1`, and decode the hex
fields with `HexFormat.of().parseHex(hex)`.
