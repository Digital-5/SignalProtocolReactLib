# Signal Spec Compliance

Reference specs (signal.org/docs):

- Double Ratchet, Revision 4 (2025-11-04) — section 4 header-encryption variant
- PQXDH, Revision 3 (2023-05-24, updated 2024-01-23)
- XEdDSA, Revision 1 (2016-10-20)

Interop with libsignal is not a goal; where the spec leaves choices to the
implementer they are documented below.

## XEdDSA (rev. 1)

`calculate_key_pair`, the `hash_1` prefix, sign and verify follow the spec.
Cross-checked permanently in tests: 50 random signatures verify with noble's
RFC 8032 Ed25519 verify under `convert_mont(u)`; `u = p-1` and wrong-length
inputs are rejected; decode failures return `false` (no logging of values).

## Double Ratchet (section 4, HE variant)

| Item | Implementation |
|---|---|
| KDF_RK_HE | HKDF-SHA512, salt = RK, IKM = DH output, info `DR-Root-Key`, 96 B → RK‖CK‖NHK |
| KDF_CK | HMAC-SHA256(ck, 0x01) → mk, HMAC-SHA256(ck, 0x02) → next ck |
| Header AEAD (4.2) | XChaCha20-Poly1305, 192-bit random nonce (D1 fixed; was AES-GCM/96-bit) |
| Enc header layout | `nonce(24) ‖ ct+tag` = 82 bytes; plaintext `u16 dhLen ‖ dh(32) ‖ u32 pn ‖ u32 n` |
| CONCAT(AD, h) (3.1) | `u32be(len(AD)) ‖ AD ‖ enc_header` (D2 fixed; AD required, 66 B) |
| MAX_SKIP (D3) | checked before the CKr-none check → `TooManySkippedMessagesError` |
| DR_Init (D4) | Alice's ratchet key pair is generated internally (GENERATE_DH) |
| MAX_SKIPPED_TOTAL (8.4, D5) | 2000 per session, oldest evicted by insertion order |
| Failure behaviour | authentication errors → `DecryptionFailedError`; skip limit → `TooManySkippedMessagesError`; input state never mutated |
| Not implemented | D6: SPQR / Triple Ratchet (spec sections 5/6) — out of scope |

## PQXDH (rev. 3)

| Item | Value |
|---|---|
| curve | Curve25519 (X25519, all-zero DH output rejected) |
| pqkem | ML-KEM-1024 (`@noble/post-quantum` `ml_kem1024`) |
| EncodeEC / EncodeKEM | `0x05 ‖ u` (33 B) / `0x0A ‖ pk` (1569 B) |
| Signatures | SPK: XEdDSA(IK, EncodeEC(SPK)); KEM: XEdDSA(IK, EncodeKEM(pk)) — both verified in `pqxdhInitiate` |
| KDF | HKDF-SHA512, IKM `0xFF*32 ‖ KM`, salt 64 zero bytes, info `DIGITAL5_CURVE25519_SHA-512_ML-KEM-1024`, 32 B |
| DR init | HKDF-SHA512(SK, salt 64 zeros, info `DIGITAL5_DR_INIT`, 96 B) → RK‖HKA‖NHKB |
| AD | `EncodeEC(IKA) ‖ EncodeEC(IKB)` (66 B), stored in the session |
| DHs | DH1 = DH(IKA, SPKB), DH2 = DH(EKA, IKB), DH3 = DH(EKA, SPKB), DH4 = DH(EKA, OPKB) when an OPK is present |
| pendingPreKey | Alice attaches PQXDH fields until the first reply (spec 7.1) |
| Key ids | unsigned 32-bit; one `IdKEM` counter for last-resort + one-time KEM keys |
| Wiping | EK private key, DH outputs, SS, SK and KDF intermediates are zeroed |

## Backend contract

The backend stores public keys and ciphertexts only; the wire DTOs
(`PublicKeyUpload`, `PreKeyBundle`, `Envelope`, auth JWT) are defined in
`USAGE.md` and shared with the Java implementation. Auth tokens are
XEdDSA-signed JWTs verified by the backend's `JWTService`.

## Known limitations

- JS-memory limitation (§3.7 of the plan): private keys are in JS memory
  while in use; native storage protects them at rest only.
- Error messages intentionally contain no key material or decoded values.
