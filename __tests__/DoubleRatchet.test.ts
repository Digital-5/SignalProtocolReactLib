/**
 * Double Ratchet (header-encryption variant) tests at the DR level.
 */

import {DR_Init_HE} from '../src/double-ratchet/DR_Init_HE';
import {ratchetEncryptHE, ratchetDecryptHE, skipMessageKeysHE, MAX_SKIP, MAX_SKIPPED_TOTAL} from '../src/double-ratchet/DR_Ratchet_HE';
import {ENCRYPTED_HEADER_LENGTH} from '../src/double-ratchet/HeaderEncryption';
import {generateKeyPair, getRandomBytes} from '../src/double-ratchet/CryptoUtils';
import {DRState, RatchetMessageHE} from '../src/double-ratchet/DR_Interfaces';
import {DecryptionFailedError, SessionNotReadyError, TooManySkippedMessagesError} from '../src/errors';

const AD = getRandomBytes(66);

async function initPair(): Promise<{alice: DRState; bob: DRState}> {
    const rootKey = getRandomBytes(32);
    const bobKp = await generateKeyPair();
    const hka = getRandomBytes(32);
    const nhkb = getRandomBytes(32);

    const alice = await DR_Init_HE({
        role: 'alice',
        rootKey,
        theirRatchetPublicKey: bobKp.publicKey,
        headerKey: hka,
        nextReceivingHeaderKey: nhkb,
    });
    const bob = await DR_Init_HE({
        role: 'bob',
        rootKey,
        ourRatchetKeyPair: bobKp,
        nextSendingHeaderKey: nhkb,
        nextReceivingHeaderKey: hka,
    });
    return {alice, bob};
}

async function exchange(alice: DRState, bob: DRState, n = 1): Promise<{alice: DRState; bob: DRState}> {
    for (let i = 0; i < n; i++) {
        const [msgA, a2] = await ratchetEncryptHE(alice, new TextEncoder().encode(`a${i}`), AD);
        alice = a2;
        const [ptA, b2] = await ratchetDecryptHE(bob, msgA, AD);
        bob = b2;
        expect(new TextDecoder().decode(ptA)).toBe(`a${i}`);

        const [msgB, b3] = await ratchetEncryptHE(bob, new TextEncoder().encode(`b${i}`), AD);
        bob = b3;
        const [ptB, a3] = await ratchetDecryptHE(alice, msgB, AD);
        alice = a3;
        expect(new TextDecoder().decode(ptB)).toBe(`b${i}`);
    }
    return {alice, bob};
}

describe('Double Ratchet with Header Encryption', () => {

    describe('DR_Init_HE', () => {
        it('initialises Alice with a sending chain and Bob without one', async () => {
            const {alice, bob} = await initPair();
            expect(alice.sendingChainKey).not.toBeNull();
            expect(alice.receivingChainKey).toBeNull();
            expect(alice.HeaderKeys.sendingHeaderKey).not.toBeNull();
            expect(alice.HeaderKeys.receivingHeaderKey).toBeNull();
            expect(bob.sendingChainKey).toBeNull();
            expect(bob.receivingChainKey).toBeNull();
            expect(bob.HeaderKeys.sendingHeaderKey).toBeNull();
            expect(bob.HeaderKeys.sendingNextHeaderKey).not.toBeNull();
        });

        it('generates Alice\'s ratchet key pair internally (D4)', async () => {
            const {alice} = await initPair();
            // The params never contain an Alice key pair; the state must have one
            expect(alice.ourEphemeralKeyPair.privateKey).toHaveLength(32);
        });
    });

    describe('encrypt/decrypt', () => {
        it('Alice -> Bob -> Alice round trip over multiple DH ratchet steps', async () => {
            let {alice, bob} = await initPair();
            const res = await exchange(alice, bob, 5);
            alice = res.alice;
            bob = res.bob;
            expect(alice.messageNumbers.sending).toBe(0);
            expect(alice.messageNumbers.receiving).toBe(1);
            expect(bob.messageNumbers.receiving).toBe(1);
        });

        it('encrypted header is exactly 82 bytes (24-byte nonce)', async () => {
            const {alice} = await initPair();
            const [msg] = await ratchetEncryptHE(alice, new Uint8Array([1]), AD);
            expect(msg.header).toHaveLength(ENCRYPTED_HEADER_LENGTH);
            expect(msg.header).toHaveLength(82);
            expect(msg.ciphertext.length).toBeGreaterThanOrEqual(28);
        });

        it('Bob encrypting with CKs null -> SessionNotReadyError', async () => {
            const {bob} = await initPair();
            await expect(ratchetEncryptHE(bob, new Uint8Array(1), AD))
                .rejects.toBeInstanceOf(SessionNotReadyError);
        });

        it('wrong AD -> DecryptionFailedError', async () => {
            const {alice, bob} = await initPair();
            const [msg] = await ratchetEncryptHE(alice, new Uint8Array([1, 2, 3]), AD);
            const wrongAd = getRandomBytes(66);
            await expect(ratchetDecryptHE(bob, msg, wrongAd))
                .rejects.toBeInstanceOf(DecryptionFailedError);
        });

        it('tampered ciphertext -> DecryptionFailedError, input state not mutated', async () => {
            const {alice, bob} = await initPair();
            const [msg] = await ratchetEncryptHE(alice, new Uint8Array([9]), AD);
            const tampered: RatchetMessageHE = {header: msg.header, ciphertext: msg.ciphertext.slice()};
            tampered.ciphertext[20] ^= 1;
            const keysBefore = new Map(bob.skippedMessageKeys);
            await expect(ratchetDecryptHE(bob, tampered, AD))
                .rejects.toBeInstanceOf(DecryptionFailedError);
            expect(bob.receivingChainKey).toBeNull();
            expect(bob.messageNumbers.receiving).toBe(0);
            expect(bob.skippedMessageKeys).toEqual(keysBefore);
        });

        it('undecryptable header -> DecryptionFailedError', async () => {
            const {bob} = await initPair();
            const fake: RatchetMessageHE = {
                header: getRandomBytes(82),
                ciphertext: getRandomBytes(40),
            };
            await expect(ratchetDecryptHE(bob, fake, AD))
                .rejects.toBeInstanceOf(DecryptionFailedError);
        });
    });

    describe('limits', () => {
        it('MAX_SKIP is enforced before the CKr null check (D3)', async () => {
            const {bob} = await initPair();
            // Bob's CKr is null; a skip request beyond MAX_SKIP must still throw
            // TooManySkippedMessagesError (not silently return).
            await expect(skipMessageKeysHE(bob, bob.messageNumbers.receiving + MAX_SKIP + 1))
                .rejects.toBeInstanceOf(TooManySkippedMessagesError);
            // Within the limit: returns unchanged state (nothing to skip / no chain)
            const same = await skipMessageKeysHE(bob, bob.messageNumbers.receiving + 1);
            expect(same.skippedMessageKeys.size).toBe(0);
        });

        it('MAX_SKIPPED_TOTAL evicts the oldest entries first (D5)', async () => {
            let {alice, bob} = await initPair();
            // Give Bob a receiving chain via one full exchange
            ({alice, bob} = await exchange(alice, bob, 1));

            // Pre-fill the map to the cap; the pre-filled keys are the oldest
            const filled = new Map(bob.skippedMessageKeys);
            for (let i = 0; i < MAX_SKIPPED_TOTAL; i++) {
                filled.set(`seed:${i}`, {
                    headerKey: bob.HeaderKeys.receivingHeaderKey!,
                    messageKey: new Uint8Array(32).fill(i & 0xff),
                    timestamp: Date.now() - i,
                });
            }
            bob = {...bob, skippedMessageKeys: filled};

            // Skipping one more message must evict the oldest entry ("seed:0")
            const after = await skipMessageKeysHE(bob, bob.messageNumbers.receiving + 1);
            expect(after.skippedMessageKeys.size).toBe(MAX_SKIPPED_TOTAL);
            expect(after.skippedMessageKeys.has('seed:0')).toBe(false);
            expect(after.skippedMessageKeys.has(`seed:${MAX_SKIPPED_TOTAL - 1}`)).toBe(true);
        });
    });
});
