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
    createAuthToken, fingerprint, encodeEC, encodeKEM,
} from '../src/protocol';
import {
    serializeMessage, deserializeMessage,
    serializeIdentity, deserializeIdentity,
    serializeSignedPreKey, deserializeSignedPreKey,
    serializeKemPreKey, deserializeKemPreKey,
    serializeOneTimePreKey, deserializeOneTimePreKey,
} from '../src/serialization';
import {toBase64, fromBase64Strict, fromBase64Url} from '../src/encoding';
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
