# Usage & API Reference

All byte fields in memory are `Uint8Array`. Strings appear only at the
boundary: serialized objects (standard padded base64 inside JSON) and wire
DTOs.

## Key generation

```ts
generateIdentity(): Identity                                  // sync
generateSignedPreKey(identity, id): SignedPreKey              // sync
generateOneTimePreKeys(startId, count): OneTimePreKey[]       // sync
generateLastResortKemPreKey(identity, id): Promise<KemPreKey> // async (ML-KEM)
generateOneTimeKemPreKeys(identity, startId, count): Promise<KemPreKey[]> // async
toPublicUpload(identity, spk, lastResortKem, otks, kemOtks): PublicKeyUpload // sync
```

`id`/`startId` are unsigned 32-bit integers (`0 .. 0xFFFFFFFF`), app-chosen.
A single `IdKEM` counter covers the last-resort **and** one-time KEM prekeys —
the app allocates the ids.

## Handshake

```ts
pqxdhInitiate(identity, bundle: PreKeyBundle, firstPlaintext)
    : Promise<{session: Session, initialMessage: InitialMessage}>
// verifies both bundle signatures (InvalidSignatureError),
// strict-decodes all fields (InvalidSerializedStateError),
// DH1 = DH(IKA,SPKB), DH2 = DH(EKA,IKB), DH3 = DH(EKA,SPKB), [DH4 = DH(EKA,OPKB)],
// (CT,SS) = ML-KEM-1024.encap(PQPKB),
// SK = HKDF-SHA512(0xFF*32 || DH1||DH2||DH3||[DH4]||SS, salt=64*0, info="DIGITAL5_CURVE25519_SHA-512_ML-KEM-1024", 32)
// RK||HKA||NHKB = HKDF-SHA512(SK, salt=64*0, info="DIGITAL5_DR_INIT", 96)
// ephemeral secrets are wiped before returning.

pqxdhRespond(identity, keys: ResponderKeys, initialMessage)
    : Promise<{session, plaintext, usedOneTimePreKeyId?, usedOneTimeKemPreKeyId?}>
// keys = the app's stored keys matching the message ids; id mismatch,
// decap or decrypt failure -> DecryptionFailedError (nothing returned).
// usedOneTimeKemPreKeyId is set only when kemPreKey.lastResort === false;
// the app MUST delete all returned ids.
```

`Session.pendingPreKey` keeps the PQXDH fields; Alice's `encrypt` produces
`InitialMessage`s until she successfully decrypts a reply, then
`RatchetMessage`s (spec 7.1). `pqxdhRespond` is only for peers without an
existing session — otherwise call `decrypt`.

## Messaging

```ts
encrypt(session, plaintext) : Promise<{message: RatchetMessage|InitialMessage, session}>
decrypt(session, message)   : Promise<{plaintext, session}>
isInitialMessage(msg), messageType(msg): 'INITIAL'|'RATCHET'
```

Bob calling `encrypt` before receiving anything throws `SessionNotReadyError`.
All decrypt failures throw `DecryptionFailedError`; the input session object
is never mutated.

## Serialization

```ts
serializeIdentity / deserializeIdentity
serializeSignedPreKey / deserializeSignedPreKey
serializeKemPreKey / deserializeKemPreKey
serializeOneTimePreKey / deserializeOneTimePreKey
serializeSession / deserializeSession          // full DRState incl. skipped keys
serializeMessage / deserializeMessage          // for envelope content
```

JSON `{v:1, type:"identity"|"signed-prekey"|"kem-prekey"|"one-time-prekey"|"session"}`;
messages use `"initial-message"|"ratchet-message"` wrapped in base64(UTF-8(json)).
Deserialization is strict: wrong `v`/`type`, bad base64, wrong lengths,
missing/extra-required fields → `InvalidSerializedStateError`.

## Wire contracts (shared with the backend)

```jsonc
// PublicKeyUpload -> PUT /api/v1/keys (and fields of POST /api/v1/account/register)
{
  "identityKey": "<b64 EncodeEC, 33B>",
  "signedPreKey": {"id": 1, "publicKey": "<b64 EncodeEC>", "signature": "<b64 64B>"},
  "kemPreKey": {"id": 7, "publicKey": "<b64 EncodeKEM, 1569B>", "signature": "<b64>", "lastResort": true},
  "oneTimePreKeys": [{"id": 100, "publicKey": "<b64 EncodeEC>"}],
  "oneTimeKemPreKeys": [{"id": 20, "publicKey": "<b64 EncodeKEM>", "signature": "<b64>"}]
}

// PreKeyBundle <- GET /api/v1/keys/{userId}/{deviceId}/bundle
{
  "identityKey": "...",
  "signedPreKey": {"id": 1, "publicKey": "...", "signature": "..."},
  "kemPreKey": {"id": 7, "publicKey": "...", "signature": "...", "lastResort": false},
  "oneTimePreKey": {"id": 42, "publicKey": "..."}   // absent or null if none left
}

// Envelope -> POST /api/v1/messages
{"recipientUserId": "...", "recipientDeviceId": 1,
 "type": "INITIAL"|"RATCHET", "content": "<serializeMessage output>"}
```

## Authentication

```ts
createAuthToken(identity, userId, nowSeconds?, ttlSeconds = 3600): string
// b64url({"alg":"XEdDSA","typ":"JWT"}) + "." + b64url({sub,iat,exp})
// + "." + hex(XEdDSA(IK.priv, ASCII("h.p"))),  ttl <= 86400
```
Send as `Authorization: Bearer <token>`. Registration:
`POST /api/v1/account/register` with body `{username, ...PublicKeyUpload}`.
Read the returned user ID (a JSON string by default) and pass it to
`createAuthToken`. Only device ID `1` is supported. All other routes below
require a bearer token.

## Endpoints (backend contract)

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/account/register` | register username + initial `PublicKeyUpload` |
| PUT | `/api/v1/keys` | initialize prekeys or rotate the signed and last-resort prekeys; account identity is immutable |
| POST | `/api/v1/keys/one-time` | add one-time EC prekeys + signed one-time KEM prekeys |
| GET | `/api/v1/keys/count` | remaining one-time EC/KEM counts for the caller |
| GET | `/api/v1/keys/{userId}/{deviceId}/bundle` | fetch a `PreKeyBundle` (consumes one-time keys atomically) |
| POST | `/api/v1/messages` | send an envelope |
| GET | `/api/v1/messages` | fetch pending envelopes |
| DELETE | `/api/v1/messages/{id}` | acknowledge after the session is persisted |

Key uploads return `204`. One-time uploads take the `oneTimePreKeys` and
`oneTimeKemPreKeys` arrays of `PublicKeyUpload` (up to 100 of each);
`GET /api/v1/keys/count` returns those same field names with numeric counts.
Allocate increasing key IDs; never reuse an ID for different key material or
re-upload consumed one-time keys. Bundle fetch consumes one-time keys even if
the handshake is abandoned; do not prefetch or automatically retry. The server
returns `429` after 30 successful fetches per requester or 60 per target in a
one-minute window. Last-resort keys are not consumed.

Message send returns `201` with an `Envelope` (including its `id` and sender).
The queue returns up to 50 envelopes in ID order; acknowledge each processed
envelope with `DELETE` (`204`). Only the recipient can read or acknowledge its
envelopes. The base64 `content` field is capped at 256 KiB.

### Cross-repository test

Build this repository with `npm ci` and `npm run build`. Set `SIGNAL_LIB_DIR`
to its absolute path, then run `.\mvnw.cmd -B package` from the Backend
repository (`./mvnw -B package` on Unix). The opt-in test starts a local
Spring Boot server on a random port, and two built-library clients register,
authenticate, exchange ciphertexts, and acknowledge delivery over HTTP.
To test a disposable server directly, run
`node scripts/test-backend.mjs http://localhost:8080/api/v1` from this repository.

## Safety numbers & QR verification

```ts
safetyNumber(localId, localIdentityPublicKey, remoteId, remoteIdentityPublicKey): string
// Signal Numeric Fingerprint v0: 5200x SHA-512 over u16be(0) || EncodeEC(pk) || UTF8(id),
// six 5-byte big-endian unsigned chunks mod 100000 zero-padded to 5 digits per party,
// lexicographically sorted into 12 space-separated 5-digit decimal blocks.

safetyNumberQr(localId, localIdentityPublicKey, remoteId, remoteIdentityPublicKey): string
// "D5:sn:1:<b64url(hashA32)>:<b64url(hashB32)>" with sorted 32-byte party digests (no plaintext IDs).

verifySafetyNumberQr(scanned, localId, localIdentityPublicKey, remoteId, remoteIdentityPublicKey)
    : 'match' | 'mismatch' | 'invalid'
// Constant-time byte comparison of the decoded 32-byte party digests.
```

`fingerprint(identityPublicKey)` remains exported for backward compatibility.

## Constants

`MAX_SKIP = 1000` (per chain), `MAX_SKIPPED_TOTAL = 2000` (per session,
oldest evicted), `ENCRYPTED_HEADER_LENGTH = 82` (24-byte nonce),
`EncodeEC = 0x05 || u`, `EncodeKEM = 0x0A || pk`, `AD = EncodeEC(IKA) || EncodeEC(IKB)`.

## Legacy helpers

`CryptoInterface` hex helpers (`generateX25519Keys`, `signKey`, `signBytes`,
`verifySignature`, `verifyBytes`, `stringDiffieHellman`, `stringHKDF`,
`generateKyberKeyPair`, `encapsulateKyber`, `decapsulateKyber`,
`HexStringToUInt8Array`, `UInt8ArrayToHexString`) remain exported for backward
compatibility only.
