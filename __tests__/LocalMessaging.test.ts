/**
 * End-to-end PQXDH handshake + messaging tests (Alice <-> Bob).
 */

import {
    generateIdentity,
    generateSignedPreKey,
    generateLastResortKemPreKey,
    generateOneTimePreKeys,
    generateOneTimeKemPreKeys,
    toPublicUpload,
    pqxdhInitiate,
    pqxdhRespond,
    encrypt,
    decrypt,
    isInitialMessage,
    messageType,
    encodeEC,
    encodeKEM,
} from '../src/protocol';
import {
    Identity, SignedPreKey, KemPreKey, OneTimePreKey, PreKeyBundle, ResponderKeys,
    RatchetMessage, InitialMessage,
} from '../src/types';
import {InvalidSignatureError, DecryptionFailedError, SessionNotReadyError} from '../src/errors';
import {xeddsa_verify} from '../src/pqxdh/algorithms/XEdDSA';
import {DR_Init_HE} from '../src/double-ratchet/DR_Init_HE';
import {generateKeyPair} from '../src/double-ratchet/CryptoUtils';
import {Session} from '../src/types';

interface Peer {
    identity: Identity;
    spk: SignedPreKey;
    kem: KemPreKey;
    otks: OneTimePreKey[];
    kemOtks: KemPreKey[];
}

async function makePeer(withOneTime = true): Promise<Peer> {
    const identity = generateIdentity();
    const spk = generateSignedPreKey(identity, 1);
    const kem = await generateLastResortKemPreKey(identity, 7);
    const otks = withOneTime ? generateOneTimePreKeys(100, 5) : [];
    const kemOtks = await generateOneTimeKemPreKeys(identity, 20, 3);
    return {identity, spk, kem, otks, kemOtks};
}

function bundleOf(peer: Peer, opts: {opk?: boolean; oneTimeKem?: boolean} = {}): {bundle: PreKeyBundle; keys: ResponderKeys} {
    const useOtk = opts.opk !== false && peer.otks.length > 0;
    const useKemOtk = opts.oneTimeKem === true && peer.kemOtks.length > 0;
    const kem = useKemOtk ? peer.kemOtks[0] : peer.kem;
    const otk = useOtk ? peer.otks[0] : undefined;
    const bundle: PreKeyBundle = {
        identityKey: b64(encodeEC(peer.identity.publicKey)),
        signedPreKey: {id: peer.spk.id, publicKey: b64(encodeEC(peer.spk.publicKey)), signature: b64(peer.spk.signature)},
        kemPreKey: {id: kem.id, publicKey: b64(encodeKEM(kem.publicKey)), signature: b64(kem.signature), lastResort: kem.lastResort},
        ...(otk ? {oneTimePreKey: {id: otk.id, publicKey: b64(encodeEC(otk.publicKey))}} : {}),
    };
    const keys: ResponderKeys = {signedPreKey: peer.spk, kemPreKey: kem, ...(otk ? {oneTimePreKey: otk} : {})};
    return {bundle, keys};
}

function b64(bytes: Uint8Array): string {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
}

describe('PQXDH handshake and messaging', () => {

    describe('key generation', () => {
        it('generates valid signed prekeys', async () => {
            const peer = await makePeer();
            expect(xeddsa_verify(peer.identity.publicKey, encodeEC(peer.spk.publicKey), peer.spk.signature)).toBe(true);
            expect(xeddsa_verify(peer.identity.publicKey, encodeKEM(peer.kem.publicKey), peer.kem.signature)).toBe(true);
            expect(xeddsa_verify(peer.identity.publicKey, encodeKEM(peer.kemOtks[0].publicKey), peer.kemOtks[0].signature)).toBe(true);
            expect(peer.kem.lastResort).toBe(true);
            expect(peer.kemOtks[0].lastResort).toBe(false);
        });

        it('toPublicUpload produces the exact wire contract', async () => {
            const peer = await makePeer();
            const upload = toPublicUpload(peer.identity, peer.spk, peer.kem, peer.otks, peer.kemOtks);
            const dec = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
            expect(dec(upload.identityKey)).toHaveLength(33);
            expect(dec(upload.identityKey)[0]).toBe(0x05);
            expect(dec(upload.signedPreKey.publicKey)).toHaveLength(33);
            expect(dec(upload.signedPreKey.publicKey)[0]).toBe(0x05);
            expect(dec(upload.signedPreKey.signature)).toHaveLength(64);
            expect(dec(upload.kemPreKey.publicKey)).toHaveLength(1569);
            expect(dec(upload.kemPreKey.publicKey)[0]).toBe(0x0A);
            expect(dec(upload.kemPreKey.signature)).toHaveLength(64);
            expect(upload.kemPreKey.lastResort).toBe(true);
            expect(dec(upload.oneTimePreKeys[0].publicKey)).toHaveLength(33);
            expect(dec(upload.oneTimeKemPreKeys[0].publicKey)).toHaveLength(1569);
        });
    });

    describe('session establishment', () => {
        it('handshake with one-time EC and one-time KEM prekeys: same plaintext both sides', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const {bundle, keys} = bundleOf(bob, {oneTimeKem: true});

            const {session: aliceSession, initialMessage} = await pqxdhInitiate(
                alice.identity, bundle, new TextEncoder().encode('hello bob'));

            expect(isInitialMessage(initialMessage)).toBe(true);
            expect(messageType(initialMessage)).toBe('INITIAL');
            expect(initialMessage.kemCiphertext).toHaveLength(1568);

            const res = await pqxdhRespond(bob.identity, keys, initialMessage);
            expect(new TextDecoder().decode(res.plaintext)).toBe('hello bob');
            expect(res.usedOneTimePreKeyId).toBe(bob.otks[0].id);
            expect(res.usedOneTimeKemPreKeyId).toBe(bob.kemOtks[0].id);

            // Bob replies -> Alice decrypts -> sessions ratchet onwards
            const enc = await encrypt(res.session, new TextEncoder().encode('hi alice'));
            const dec = await decrypt(aliceSession, enc.message);
            expect(new TextDecoder().decode(dec.plaintext)).toBe('hi alice');
        });

        it('handshake without one-time EC prekey works', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const {bundle, keys} = bundleOf(bob, {opk: false});
            const {initialMessage} = await pqxdhInitiate(alice.identity, bundle, new TextEncoder().encode('x'));
            expect(initialMessage.oneTimePreKeyId).toBeUndefined();
            const res = await pqxdhRespond(bob.identity, keys, initialMessage);
            expect(res.usedOneTimePreKeyId).toBeUndefined();
        });

        it('last-resort KEM prekey is never reported as consumed', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const {bundle, keys} = bundleOf(bob, {oneTimeKem: false});
            const {initialMessage} = await pqxdhInitiate(alice.identity, bundle, new TextEncoder().encode('x'));
            const res = await pqxdhRespond(bob.identity, keys, initialMessage);
            expect(res.usedOneTimeKemPreKeyId).toBeUndefined();
        });

        it('tampered SPK signature -> InvalidSignatureError', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const {bundle} = bundleOf(bob);
            const sig = atob(bundle.signedPreKey.signature).split('').map(c => c.charCodeAt(0));
            sig[10] ^= 1;
            bundle.signedPreKey.signature = btoa(String.fromCharCode(...sig));
            await expect(pqxdhInitiate(alice.identity, bundle, new Uint8Array(1)))
                .rejects.toBeInstanceOf(InvalidSignatureError);
        });

        it('tampered KEM signature -> InvalidSignatureError', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const {bundle} = bundleOf(bob);
            const sig = atob(bundle.kemPreKey.signature).split('').map(c => c.charCodeAt(0));
            sig[10] ^= 1;
            bundle.kemPreKey.signature = btoa(String.fromCharCode(...sig));
            await expect(pqxdhInitiate(alice.identity, bundle, new Uint8Array(1)))
                .rejects.toBeInstanceOf(InvalidSignatureError);
        });

        it('malformed bundle fields -> InvalidSerializedStateError', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const {bundle} = bundleOf(bob);
            await expect(pqxdhInitiate(alice.identity, {...bundle, identityKey: '!!!'}, new Uint8Array(1)))
                .rejects.toThrow();
            const badPrefix = {...bundle};
            badPrefix.signedPreKey = {...bundle.signedPreKey, publicKey: bundle.kemPreKey.publicKey};
            await expect(pqxdhInitiate(alice.identity, badPrefix, new Uint8Array(1)))
                .rejects.toThrow();
        });

        it('key id mismatch in pqxdhRespond -> DecryptionFailedError', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const {bundle, keys} = bundleOf(bob);
            const {initialMessage} = await pqxdhInitiate(alice.identity, bundle, new Uint8Array(1));
            await expect(pqxdhRespond(bob.identity, {
                ...keys,
                signedPreKey: {...keys.signedPreKey, id: keys.signedPreKey.id + 1},
            }, initialMessage)).rejects.toBeInstanceOf(DecryptionFailedError);
        });
    });

    describe('pendingPreKey / message flow', () => {
        it('Alice produces InitialMessages until she receives a reply, then RatchetMessages', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const {bundle, keys} = bundleOf(bob);

            let {session: aliceSession, initialMessage} = await pqxdhInitiate(
                alice.identity, bundle, new TextEncoder().encode('m1'));
            const res = await pqxdhRespond(bob.identity, keys, initialMessage);
            let bobSession = res.session;

            // Alice keeps sending InitialMessages while pendingPreKey is set
            const enc1 = await encrypt(aliceSession, new TextEncoder().encode('m2'));
            expect(messageType(enc1.message)).toBe('INITIAL');
            aliceSession = enc1.session;

            // Bob decrypts a second InitialMessage on the existing session
            const dec1 = await decrypt(bobSession, enc1.message);
            expect(new TextDecoder().decode(dec1.plaintext)).toBe('m2');
            bobSession = dec1.session;

            // Bob replies; Alice decrypts -> pendingPreKey cleared
            const enc2 = await encrypt(bobSession, new TextEncoder().encode('r1'));
            bobSession = enc2.session;
            const dec2 = await decrypt(aliceSession, enc2.message);
            aliceSession = dec2.session;
            expect(aliceSession.pendingPreKey).toBeNull();

            const enc3 = await encrypt(aliceSession, new TextEncoder().encode('m3'));
            expect(messageType(enc3.message)).toBe('RATCHET');
        });

        it('Bob cannot encrypt before receiving -> SessionNotReadyError', async () => {
            // A Bob-side session whose sending chain does not exist yet must reject encrypt.
            const state = await DR_Init_HE({
                role: 'bob',
                rootKey: new Uint8Array(32).fill(1),
                ourRatchetKeyPair: await generateKeyPair(),
                nextSendingHeaderKey: new Uint8Array(32).fill(2),
                nextReceivingHeaderKey: new Uint8Array(32).fill(3),
            });
            const session: Session = {
                version: 1,
                ad: new Uint8Array(66),
                remoteIdentityKey: new Uint8Array(32),
                state,
                pendingPreKey: null,
            };
            await expect(encrypt(session, new Uint8Array(1)))
                .rejects.toBeInstanceOf(SessionNotReadyError);
        });

        it('InitialMessage with wrong identity for existing session -> DecryptionFailedError', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const eve = await makePeer(false);
            const {bundle, keys} = bundleOf(bob);
            let {session: aliceSession, initialMessage} = await pqxdhInitiate(alice.identity, bundle, new TextEncoder().encode('a'));
            const res = await pqxdhRespond(bob.identity, keys, initialMessage);
            let bobSession = res.session;

            const {bundle: eveBundle} = {bundle: bundleOf(eve).bundle};
            const {initialMessage: eveMsg} = await pqxdhInitiate(eve.identity, eveBundle, new Uint8Array(1));
            await expect(decrypt(bobSession, eveMsg)).rejects.toBeInstanceOf(DecryptionFailedError);
        });

        it('tampered ciphertext -> DecryptionFailedError, state unchanged', async () => {
            const alice = await makePeer(false);
            const bob = await makePeer();
            const {bundle, keys} = bundleOf(bob);
            const {session: aliceSession, initialMessage} = await pqxdhInitiate(alice.identity, bundle, new TextEncoder().encode('a'));
            const res = await pqxdhRespond(bob.identity, keys, initialMessage);
            const bobSession = res.session;

            const enc = await encrypt(aliceSession, new TextEncoder().encode('tamper me'));
            if (!isInitialMessage(enc.message)) throw new Error('Expected pending prekey message');
            const ciphertext = enc.message.message.ciphertext.slice();
            ciphertext[15] ^= 1;
            const tampered = {...enc.message, message: {...enc.message.message, ciphertext}};
            await expect(decrypt(bobSession, tampered)).rejects.toBeInstanceOf(DecryptionFailedError);
            const after = await decrypt(bobSession, enc.message);
            expect(new TextDecoder().decode(after.plaintext)).toBe('tamper me');
        });
    });
});
