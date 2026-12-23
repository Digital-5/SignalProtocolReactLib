/**
 * Wire-level protocol tests: independent SK formula check, auth token,
 * fingerprint, encoding and message serialization.
 */

import {x25519, ed25519} from '@noble/curves/ed25519.js';
import {hkdf} from '@noble/hashes/hkdf.js';
import {sha512} from '@noble/hashes/sha2.js';
import {MlKem1024} from 'crystals-kyber-js';

import {
    generateIdentity, generateSignedPreKey, generateLastResortKemPreKey,
    generateOneTimePreKeys, pqxdhInitiate, pqxdhRespond,
    createAuthToken, fingerprint, safetyNumber, safetyNumberQr, verifySafetyNumberQr,
    encodeEC, encodeKEM,
} from '../src/protocol';
import * as publicApi from '../src/index';
import {
    serializeMessage, deserializeMessage,
    serializeIdentity, deserializeIdentity,
    serializeSignedPreKey, deserializeSignedPreKey,
    serializeKemPreKey, deserializeKemPreKey,
    serializeOneTimePreKey, deserializeOneTimePreKey,
} from '../src/serialization';
import {toBase64, toBase64Url, fromBase64Strict, fromBase64Url} from '../src/encoding';
import {InvalidSerializedStateError} from '../src/errors';
import {xeddsa_verify, xeddsa_sign, convert_mont} from '../src/pqxdh/algorithms/XEdDSA';
import {PreKeyBundle, ResponderKeys, RatchetMessage} from '../src/types';
import {stringToUint8Array} from '../src/pqxdh/algorithms/CryptoMath';

const enc = (s: string) => new TextEncoder().encode(s);

async function aliceBobBundle() {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const spk = generateSignedPreKey(bob, 1);
    const kem = await generateLastResortKemPreKey(bob, 7);
    const otk = generateOneTimePreKeys(9, 1)[0];
    const bundle: PreKeyBundle = {
        identityKey: toBase64(encodeEC(bob.publicKey)),
        signedPreKey: {id: spk.id, publicKey: toBase64(encodeEC(spk.publicKey)), signature: toBase64(spk.signature)},
        kemPreKey: {id: kem.id, publicKey: toBase64(encodeKEM(kem.publicKey)), signature: toBase64(kem.signature), lastResort: true},
        oneTimePreKey: {id: otk.id, publicKey: toBase64(encodeEC(otk.publicKey))},
    };
    const keys: ResponderKeys = {signedPreKey: spk, kemPreKey: kem, oneTimePreKey: otk};
    return {alice, bob, spk, kem, otk, bundle, keys};
}

describe('independent SK derivation check', () => {
    it('library session keys match the spec formulas recomputed independently', async () => {
        const {alice, bob, spk, kem, otk, bundle, keys} = await aliceBobBundle();
        const firstPlaintext = enc('formula check');
        const {session: aliceSession, initialMessage} = await pqxdhInitiate(alice, bundle, firstPlaintext);
        const {session: bobSession, plaintext} = await pqxdhRespond(bob, keys, initialMessage);
        expect(plaintext).toEqual(firstPlaintext);
        expect(bobSession.ad).toEqual(aliceSession.ad);
        expect(aliceSession.ad).toHaveLength(66);

        // Recompute SK independently: SS from decap, DHs via noble x25519
        const kemObj = new MlKem1024();
        const SS = await kemObj.decap(initialMessage.kemCiphertext, kem.privateKey);
        const DH1 = x25519.getSharedSecret(alice.privateKey, spk.publicKey);
        // Alice's EK private key is wiped; recompute the shared secrets from Bob's side
        // (DH(EKA, X) == DH(X, EKA) is also exercised implicitly by matching session keys)
        const DH1b = x25519.getSharedSecret(spk.privateKey, initialMessage.identityKey);
        const DH2b = x25519.getSharedSecret(bob.privateKey, initialMessage.ephemeralKey);
        const DH3b = x25519.getSharedSecret(spk.privateKey, initialMessage.ephemeralKey);
        const DH4b = x25519.getSharedSecret(otk.privateKey, initialMessage.ephemeralKey);
        expect(DH1b).toEqual(DH1); // DH1 = DH(IKA, SPKB) seen from both sides

        const ikm = new Uint8Array(32 + 32 * 4 + 32);
        ikm.fill(0xFF, 0, 32);
        let off = 32;
        for (const d of [DH1b, DH2b, DH3b, DH4b, SS]) { ikm.set(d, off); off += 32; }
        const SK = hkdf(sha512, ikm, new Uint8Array(64), enc('DIGITAL5_CURVE25519_SHA-512_ML-KEM-1024'), 32);
        const drInit = hkdf(sha512, SK, new Uint8Array(64), enc('DIGITAL5_DR_INIT'), 96);
        const ratchetDh = x25519.getSharedSecret(spk.privateKey, aliceSession.state.ourEphemeralKeyPair.publicKey);
        const firstRatchet = hkdf(sha512, ratchetDh, drInit.slice(0, 32), enc('DR-Root-Key'), 96);
        expect(aliceSession.state.rootKey).toEqual(firstRatchet.slice(0, 32));
        expect(aliceSession.state.HeaderKeys.sendingHeaderKey).toEqual(drInit.slice(32, 64));
        expect(bobSession.state.HeaderKeys.sendingHeaderKey).toEqual(drInit.slice(64, 96));
        expect(bobSession.state.HeaderKeys.receivingHeaderKey).toEqual(drInit.slice(32, 64));
    });
});

describe('createAuthToken', () => {
    it('produces a 3-part JWT with 128-char lowercase hex signature that verifies', () => {
        const identity = generateIdentity();
        const token = createAuthToken(identity, 'user-42', 1700000000, 3600);
        const parts = token.split('.');
        expect(parts).toHaveLength(3);
        expect(parts[2]).toMatch(/^[0-9a-f]{128}$/);

        const header = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[0])));
        expect(header).toEqual({alg: 'XEdDSA', typ: 'JWT'});
        const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[1])));
        expect(payload).toEqual({sub: 'user-42', iat: 1700000000, exp: 1700003600});

        const sig = Uint8Array.from(parts[2].match(/../g)!.map(h => parseInt(h, 16)));
        expect(xeddsa_verify(identity.publicKey, stringToUint8Array(`${parts[0]}.${parts[1]}`), sig)).toBe(true);
    });

    it('rejects ttl > 86400', () => {
        const identity = generateIdentity();
        expect(() => createAuthToken(identity, 'u', 0, 86401)).toThrow(InvalidSerializedStateError);
    });
});

describe('fingerprint', () => {
    it('returns a grouped 60-char hex fingerprint', () => {
        const id = generateIdentity();
        const fp = fingerprint(id.publicKey);
        expect(fp.replace(/ /g, '')).toMatch(/^[0-9a-f]{60}$/);
        expect(fingerprint(id.publicKey)).toBe(fp); // deterministic
    });
});

function independentPartyDigest(id: string, publicKey: Uint8Array): Uint8Array {
    const encodedPk = new Uint8Array(33);
    encodedPk[0] = 0x05;
    encodedPk.set(publicKey, 1);
    const idBytes = enc(id);
    const firstInput = new Uint8Array(2 + encodedPk.length + idBytes.length);
    firstInput[0] = 0x00;
    firstInput[1] = 0x00;
    firstInput.set(encodedPk, 2);
    firstInput.set(idBytes, 2 + encodedPk.length);

    let d = sha512(firstInput);
    for (let i = 1; i < 5200; i++) {
        const next = new Uint8Array(d.length + encodedPk.length);
        next.set(d, 0);
        next.set(encodedPk, d.length);
        d = sha512(next);
    }
    return d;
}

function independentHalfBlocks(digest: Uint8Array): string {
    const blocks: string[] = [];
    for (let offset = 0; offset < 30; offset += 5) {
        const val =
            (BigInt(digest[offset]) << 32n) |
            (BigInt(digest[offset + 1]) << 24n) |
            (BigInt(digest[offset + 2]) << 16n) |
            (BigInt(digest[offset + 3]) << 8n) |
            BigInt(digest[offset + 4]);
        blocks.push((val % 100000n).toString().padStart(5, '0'));
    }
    return blocks.join(' ');
}

describe('safetyNumber', () => {
    const SAFETY_NUMBER_RE = /^\d{5}( \d{5}){11}$/;

    it('is exported from src/index alongside backward-compatible fingerprint()', () => {
        expect(publicApi.safetyNumber).toBe(safetyNumber);
        expect(publicApi.fingerprint).toBe(fingerprint);
    });

    it('formats 12 space-separated 5-digit decimal blocks deterministically', () => {
        const alice = generateIdentity();
        const bob = generateIdentity();
        const sn = safetyNumber('alice-uuid-1', alice.publicKey, 'bob-uuid-2', bob.publicKey);
        expect(sn).toMatch(SAFETY_NUMBER_RE);
        expect(sn.split(' ')).toHaveLength(12);
        expect(sn).toHaveLength(71);
        expect(safetyNumber('alice-uuid-1', alice.publicKey, 'bob-uuid-2', bob.publicKey)).toBe(sn);
    });

    it('is symmetric regardless of local/remote argument order', () => {
        for (let i = 0; i < 8; i++) {
            const alice = generateIdentity();
            const bob = generateIdentity();
            const ab = safetyNumber(`alice-${i}`, alice.publicKey, `bob-${i}`, bob.publicKey);
            const ba = safetyNumber(`bob-${i}`, bob.publicKey, `alice-${i}`, alice.publicKey);
            expect(ab).toBe(ba);
            expect(ab).toMatch(SAFETY_NUMBER_RE);
        }
    });

    it('matches independent Signal Numeric Fingerprint v0 (5200x SHA-512) recomputation', () => {
        const alicePk = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xff);
        const bobPk = new Uint8Array(32).map((_, i) => (i * 13 + 91) & 0xff);
        const aliceId = 'user-alice-αβγ';
        const bobId = 'user-bob-🔒';

        const dA = independentPartyDigest(aliceId, alicePk);
        const dB = independentPartyDigest(bobId, bobPk);
        const hA = independentHalfBlocks(dA);
        const hB = independentHalfBlocks(dB);
        const expected = hA <= hB ? `${hA} ${hB}` : `${hB} ${hA}`;

        expect(safetyNumber(aliceId, alicePk, bobId, bobPk)).toBe(expected);
        expect(safetyNumber(bobId, bobPk, aliceId, alicePk)).toBe(expected);
    });

    it('changes on a 1-bit flip in either identity public key', () => {
        const alice = generateIdentity();
        const bob = generateIdentity();
        const base = safetyNumber('alice', alice.publicKey, 'bob', bob.publicKey);

        const aliceFlipped = new Uint8Array(alice.publicKey);
        aliceFlipped[0] ^= 0x01;
        expect(safetyNumber('alice', aliceFlipped, 'bob', bob.publicKey)).not.toBe(base);

        const bobFlipped = new Uint8Array(bob.publicKey);
        bobFlipped[31] ^= 0x80;
        expect(safetyNumber('alice', alice.publicKey, 'bob', bobFlipped)).not.toBe(base);
    });

    it('changes on a 1-bit difference in either party identifier', () => {
        const alice = generateIdentity();
        const bob = generateIdentity();
        const base = safetyNumber('alice0', alice.publicKey, 'bob0', bob.publicKey);

        // '0' (0x30) vs '1' (0x31) differs by exactly 1 bit
        expect(safetyNumber('alice1', alice.publicKey, 'bob0', bob.publicKey)).not.toBe(base);
        expect(safetyNumber('alice0', alice.publicKey, 'bob1', bob.publicKey)).not.toBe(base);
    });

    it('rejects malformed EC public key lengths and non-string IDs with InvalidSerializedStateError', () => {
        const valid = generateIdentity().publicKey;
        expect(() => safetyNumber('a', new Uint8Array(31), 'b', valid)).toThrow(InvalidSerializedStateError);
        expect(() => safetyNumber('a', valid, 'b', new Uint8Array(33))).toThrow(InvalidSerializedStateError);
        expect(() => safetyNumber(null as unknown as string, valid, 'b', valid)).toThrow(InvalidSerializedStateError);
    });

    it('handles identical parties and empty string identifiers cleanly', () => {
        const id = generateIdentity();
        const selfSn = safetyNumber('self', id.publicKey, 'self', id.publicKey);
        expect(selfSn).toMatch(SAFETY_NUMBER_RE);
        const blocks = selfSn.split(' ');
        expect(blocks.slice(0, 6)).toEqual(blocks.slice(6, 12));

        expect(safetyNumber('', id.publicKey, 'b', id.publicKey)).toMatch(SAFETY_NUMBER_RE);
    });
});

function independentCompareBytes(a: Uint8Array, b: Uint8Array): number {
    for (let i = 0; i < Math.min(a.length, b.length); i++) {
        if (a[i] !== b[i]) return a[i] - b[i];
    }
    return a.length - b.length;
}

describe('safetyNumberQr', () => {
    const QR_URI_RE = /^D5:sn:1:[A-Za-z0-9_-]{43}:[A-Za-z0-9_-]{43}$/;

    it('is exported from src/index', () => {
        expect(publicApi.safetyNumberQr).toBe(safetyNumberQr);
    });

    it('emits versioned URI with sorted 32-byte base64url party digests matching independent recomputation', () => {
        const alicePk = new Uint8Array(32).map((_, i) => (i * 11 + 5) & 0xff);
        const bobPk = new Uint8Array(32).map((_, i) => (i * 17 + 29) & 0xff);
        const qr = safetyNumberQr('alice-id', alicePk, 'bob-id', bobPk);

        expect(qr).toMatch(QR_URI_RE);
        expect(qr).toHaveLength(95);

        const dA = independentPartyDigest('alice-id', alicePk).slice(0, 32);
        const dB = independentPartyDigest('bob-id', bobPk).slice(0, 32);
        const [minHash, maxHash] = independentCompareBytes(dA, dB) <= 0 ? [dA, dB] : [dB, dA];

        expect(qr).toBe(`D5:sn:1:${toBase64Url(minHash)}:${toBase64Url(maxHash)}`);
        const parts = qr.split(':');
        expect(fromBase64Url(parts[3])).toEqual(minHash);
        expect(fromBase64Url(parts[4])).toEqual(maxHash);
    });

    it('is symmetric and deterministic across argument order', () => {
        for (let i = 0; i < 6; i++) {
            const alice = generateIdentity();
            const bob = generateIdentity();
            const qrAB = safetyNumberQr(`alice-${i}`, alice.publicKey, `bob-${i}`, bob.publicKey);
            const qrBA = safetyNumberQr(`bob-${i}`, bob.publicKey, `alice-${i}`, alice.publicKey);
            expect(qrAB).toBe(qrBA);
            expect(qrAB).toMatch(QR_URI_RE);
        }
    });

    it('leaks zero plaintext usernames or IDs in the QR URI', () => {
        const alice = generateIdentity();
        const bob = generateIdentity();
        const aliceId = 'alice.secret.username@digital5.example';
        const bobId = '+4915198765432-bob-private-handle';
        const qr = safetyNumberQr(aliceId, alice.publicKey, bobId, bob.publicKey);

        // Fixed compact length regardless of identifier size
        expect(qr).toHaveLength(95);
        const lowered = qr.toLowerCase();
        for (const forbidden of [
            aliceId, bobId, 'alice', 'secret', 'username', 'digital5', 'example',
            '4915198765432', 'private', 'handle',
            toBase64(enc(aliceId)), toBase64(enc(bobId)),
            toBase64Url(enc(aliceId)), toBase64Url(enc(bobId)),
        ]) {
            expect(lowered).not.toContain(forbidden.toLowerCase());
            expect(qr).not.toContain(forbidden);
        }
    });

    it('changes on a 1-bit flip in key or identifier', () => {
        const alice = generateIdentity();
        const bob = generateIdentity();
        const base = safetyNumberQr('alice0', alice.publicKey, 'bob0', bob.publicKey);

        const flippedPk = new Uint8Array(alice.publicKey);
        flippedPk[15] ^= 0x04;
        expect(safetyNumberQr('alice0', flippedPk, 'bob0', bob.publicKey)).not.toBe(base);
        expect(safetyNumberQr('alice1', alice.publicKey, 'bob0', bob.publicKey)).not.toBe(base);
    });

    it('rejects invalid key lengths', () => {
        const valid = generateIdentity().publicKey;
        expect(() => safetyNumberQr('a', new Uint8Array(16), 'b', valid)).toThrow(InvalidSerializedStateError);
    });
});

describe('verifySafetyNumberQr', () => {
    it('is exported from src/index', () => {
        expect(publicApi.verifySafetyNumberQr).toBe(verifySafetyNumberQr);
    });

    it('returns match for bidirectional round-trip verification', () => {
        const alice = generateIdentity();
        const bob = generateIdentity();
        const qrAlice = safetyNumberQr('alice-id', alice.publicKey, 'bob-id', bob.publicKey);
        const qrBob = safetyNumberQr('bob-id', bob.publicKey, 'alice-id', alice.publicKey);

        expect(verifySafetyNumberQr(qrAlice, 'bob-id', bob.publicKey, 'alice-id', alice.publicKey)).toBe('match');
        expect(verifySafetyNumberQr(qrAlice, 'alice-id', alice.publicKey, 'bob-id', bob.publicKey)).toBe('match');
        expect(verifySafetyNumberQr(qrBob, 'alice-id', alice.publicKey, 'bob-id', bob.publicKey)).toBe('match');
        expect(verifySafetyNumberQr(qrBob, 'bob-id', bob.publicKey, 'alice-id', alice.publicKey)).toBe('match');
    });

    it('returns mismatch for wrong key, wrong ID, 1-bit tampered digest, or swapped digests', () => {
        const alice = generateIdentity();
        const bob = generateIdentity();
        const mallory = generateIdentity();
        const validQr = safetyNumberQr('alice-id', alice.publicKey, 'bob-id', bob.publicKey);

        // Wrong remote / local key (MITM or key rotation)
        expect(verifySafetyNumberQr(validQr, 'alice-id', alice.publicKey, 'bob-id', mallory.publicKey)).toBe('mismatch');
        expect(verifySafetyNumberQr(validQr, 'alice-id', mallory.publicKey, 'bob-id', bob.publicKey)).toBe('mismatch');

        // Wrong remote / local identifier (wrong chat opened)
        expect(verifySafetyNumberQr(validQr, 'alice-id', alice.publicKey, 'carol-id', bob.publicKey)).toBe('mismatch');
        expect(verifySafetyNumberQr(validQr, 'carol-id', alice.publicKey, 'bob-id', bob.publicKey)).toBe('mismatch');

        // 1-bit flip in hashA (including MSB flip that can invert sort order) and hashB
        const parts = validQr.split(':');
        const hA = fromBase64Url(parts[3]);
        const hB = fromBase64Url(parts[4]);

        const hAFlipped = new Uint8Array(hA);
        hAFlipped[0] ^= 0x80;
        const qrFlipA = `D5:sn:1:${toBase64Url(hAFlipped)}:${parts[4]}`;
        expect(verifySafetyNumberQr(qrFlipA, 'alice-id', alice.publicKey, 'bob-id', bob.publicKey)).toBe('mismatch');

        const hBFlipped = new Uint8Array(hB);
        hBFlipped[31] ^= 0x01;
        const qrFlipB = `D5:sn:1:${parts[3]}:${toBase64Url(hBFlipped)}`;
        expect(verifySafetyNumberQr(qrFlipB, 'alice-id', alice.publicKey, 'bob-id', bob.publicKey)).toBe('mismatch');

        // Swapped hash order in scanned QR
        const qrSwapped = `D5:sn:1:${parts[4]}:${parts[3]}`;
        expect(verifySafetyNumberQr(qrSwapped, 'alice-id', alice.publicKey, 'bob-id', bob.publicKey)).toBe('mismatch');
    });

    it('returns invalid for malformed, wrong-version, non-canonical, or non-string QR payloads', () => {
        const alice = generateIdentity();
        const bob = generateIdentity();
        const validQr = safetyNumberQr('alice-id', alice.publicKey, 'bob-id', bob.publicKey);
        const parts = validQr.split(':');
        const hA = parts[3];
        const hB = parts[4];

        const stdB64WithPlusSlash = toBase64(new Uint8Array(32).fill(0xfb)).replace(/=+$/, '');
        expect(stdB64WithPlusSlash).toMatch(/[+/]/);

        // Non-canonical trailing padding bits on 43rd char: bottom 2 bits of 43rd char must be 0
        const nonCanonicalHash = 'A'.repeat(42) + 'B'; // 'B' = 1 -> bottom 2 bits = 01 != 0

        const invalidInputs: unknown[] = [
            '',
            'https://digital5.example/u/alice',
            `D4:sn:1:${hA}:${hB}`,
            `d5:sn:1:${hA}:${hB}`,
            `D5:id:1:${hA}:${hB}`,
            `D5:sn:0:${hA}:${hB}`,
            `D5:sn:2:${hA}:${hB}`,
            `D5:sn:1:${hA}`,
            `D5:sn:1:${hA}:${hB}:extra`,
            `D5:sn:1:${hA}:${hB}:`,
            ` ${validQr}`,
            `${validQr}\n`,
            `D5:sn:1:${hA}=:${hB}`,                                  // padded base64url
            `D5:sn:1:${stdB64WithPlusSlash}:${hB}`,                  // standard base64 +/
            `D5:sn:1:${toBase64Url(new Uint8Array(31))}:${hB}`,      // 31 bytes (too short)
            `D5:sn:1:${toBase64Url(new Uint8Array(33))}:${hB}`,      // 33 bytes (too long)
            `D5:sn:1:${hA}A${hB}`,                                   // length 95 but missing ':' separator
            `D5:sn:1:${nonCanonicalHash}:${hB}`,                     // nonzero pad bits in A
            `D5:sn:1:${hA}:${nonCanonicalHash}`,                     // nonzero pad bits in B
            `D5:sn:1:${'!' + hA.slice(1)}:${hB}`,                    // illegal char in A
            `D5:sn:1:${hA}:${'!' + hB.slice(1)}`,                    // illegal char in B
            null,
            undefined,
            12345,
        ];

        for (const bad of invalidInputs) {
            expect(
                verifySafetyNumberQr(bad as string, 'alice-id', alice.publicKey, 'bob-id', bob.publicKey)
            ).toBe('invalid');
        }
    });

    it('matches identical parties (equal digests) and rejects invalid local/remote arguments', () => {
        const valid = generateIdentity().publicKey;
        const selfQr = safetyNumberQr('self', valid, 'self', valid);
        expect(verifySafetyNumberQr(selfQr, 'self', valid, 'self', valid)).toBe('match');

        expect(() => verifySafetyNumberQr(selfQr, 'a', new Uint8Array(31), 'b', valid)).toThrow(InvalidSerializedStateError);
        expect(() => verifySafetyNumberQr(selfQr, 'a', valid, 'b', new Uint8Array(33))).toThrow(InvalidSerializedStateError);
        expect(() => verifySafetyNumberQr(selfQr, null as unknown as string, valid, 'b', valid)).toThrow(InvalidSerializedStateError);
    });
});

describe('encoding', () => {
    it('base64 round-trips arbitrary lengths', () => {
        for (const len of [0, 1, 2, 3, 32, 64, 1568]) {
            const b = new Uint8Array(len).map((_, i) => i & 0xff);
            expect(fromBase64Strict(toBase64(b), len, 'f')).toEqual(b);
        }
    });
    it('rejects malformed base64 and wrong lengths', () => {
        expect(() => fromBase64Strict('!!!!', 4, 'f')).toThrow(InvalidSerializedStateError);
        expect(() => fromBase64Strict('AAA', 4, 'f')).toThrow(InvalidSerializedStateError); // not padded
        expect(() => fromBase64Strict('AB==', 1, 'f')).toThrow(InvalidSerializedStateError); // nonzero pad bits
        expect(() => fromBase64Strict('AAB=', 2, 'f')).toThrow(InvalidSerializedStateError);
        expect(() => fromBase64Strict('AA==\n', 1, 'f')).toThrow(InvalidSerializedStateError);
        expect(() => fromBase64Strict(toBase64(new Uint8Array(5)), 4, 'f')).toThrow(InvalidSerializedStateError);
        expect(() => fromBase64Strict('AAAA-_', undefined, 'f')).toThrow(InvalidSerializedStateError);
    });
});

describe('message serialization', () => {
    it('ratchet message round-trips', () => {
        const msg: RatchetMessage = {header: new Uint8Array(82).fill(7), ciphertext: new Uint8Array(40).fill(3)};
        const restored = deserializeMessage(serializeMessage(msg)) as RatchetMessage;
        expect(restored.header).toEqual(msg.header);
        expect(restored.ciphertext).toEqual(msg.ciphertext);
    });

    it('initial message round-trips with and without oneTimePreKeyId', async () => {
        const {alice, bundle, keys} = await aliceBobBundle();
        const {initialMessage} = await pqxdhInitiate(alice, bundle, enc('x'));
        const restored = deserializeMessage(serializeMessage(initialMessage));
        expect(JSON.parse(JSON.stringify(restored, replacer))).toEqual(
            JSON.parse(JSON.stringify(initialMessage, replacer)));

        const bundleNoOtk = {...bundle, oneTimePreKey: null};
        const {initialMessage: m2} = await pqxdhInitiate(alice, bundleNoOtk, enc('x'));
        const r2 = deserializeMessage(serializeMessage(m2));
        expect((r2 as typeof m2).oneTimePreKeyId).toBeUndefined();
        void keys;
    });

    it('rejects wrong v, wrong type, bad base64, wrong lengths', () => {
        const b64json = (o: unknown) => toBase64(enc(JSON.stringify(o)));
        expect(() => deserializeMessage('###')).toThrow(InvalidSerializedStateError);
        expect(() => deserializeMessage(b64json({v: 2, type: 'ratchet-message'}))).toThrow(InvalidSerializedStateError);
        expect(() => deserializeMessage(b64json({v: 1, type: 'bogus'}))).toThrow(InvalidSerializedStateError);
        expect(() => deserializeMessage(b64json({v: 1, type: 'ratchet-message', header: 'AA', ciphertext: 'AA'})))
            .toThrow(InvalidSerializedStateError);
        expect(() => deserializeMessage(b64json({v: 1, type: 'ratchet-message', header: toBase64(new Uint8Array(10)), ciphertext: toBase64(new Uint8Array(30))})))
            .toThrow(InvalidSerializedStateError);
    });
});

function replacer(_key: string, value: unknown) {
    return value instanceof Uint8Array ? Array.from(value) : value;
}

describe('key serialization round trips', () => {
    it('identity / signed prekey / kem prekey / one-time prekey', async () => {
        const id = generateIdentity();
        expect(deserializeIdentity(serializeIdentity(id))).toEqual(id);

        const spk = generateSignedPreKey(id, 5);
        expect(deserializeSignedPreKey(serializeSignedPreKey(spk))).toEqual(spk);

        const kem = await generateLastResortKemPreKey(id, 6);
        expect(deserializeKemPreKey(serializeKemPreKey(kem))).toEqual(kem);

        const otk = generateOneTimePreKeys(1, 1)[0];
        expect(deserializeOneTimePreKey(serializeOneTimePreKey(otk))).toEqual(otk);
    });

    it('strict: wrong v/type/fields rejected', async () => {
        const id = generateIdentity();
        const s = serializeIdentity(id);
        const rec = JSON.parse(s);
        expect(() => deserializeIdentity(JSON.stringify({...rec, v: 2}))).toThrow(InvalidSerializedStateError);
        expect(() => deserializeIdentity(JSON.stringify({...rec, type: 'session'}))).toThrow(InvalidSerializedStateError);
        expect(() => deserializeIdentity(JSON.stringify({...rec, publicKey: 'AA'}))).toThrow(InvalidSerializedStateError);
        expect(() => deserializeIdentity('not json')).toThrow(InvalidSerializedStateError);
        const noId = {...rec};
        delete noId.publicKey;
        expect(() => deserializeIdentity(JSON.stringify(noId))).toThrow(InvalidSerializedStateError);
    });
});

describe('XEdDSA RFC 8032 cross-check', () => {
    it('xeddsa signatures verify with noble ed25519 under convert_mont(u) (~50 random)', () => {
        for (let i = 0; i < 50; i++) {
            const priv = new Uint8Array(32);
            globalThis.crypto.getRandomValues(priv);
            priv[0] &= 248;
            priv[31] &= 127;
            priv[31] |= 64;
            const u = x25519.getPublicKey(priv);
            const msg = new Uint8Array(64);
            globalThis.crypto.getRandomValues(msg);
            const sig = xeddsa_sign(priv, msg, new Uint8Array(64).fill(i));
            const edPub = convert_mont(u);
            expect(ed25519.verify(sig, msg, edPub)).toBe(true);
        }
    });
});
