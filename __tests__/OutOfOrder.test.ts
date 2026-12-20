/**
 * Out-of-order delivery and skipped message keys.
 */

import {DR_Init_HE} from '../src/double-ratchet/DR_Init_HE';
import {ratchetEncryptHE, ratchetDecryptHE} from '../src/double-ratchet/DR_Ratchet_HE';
import {generateKeyPair, getRandomBytes} from '../src/double-ratchet/CryptoUtils';
import {DRState, RatchetMessageHE} from '../src/double-ratchet/DR_Interfaces';
import {serializeSession, deserializeSession} from '../src/serialization';
import {Session} from '../src/types';

const AD = getRandomBytes(66);
const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

async function initPair(): Promise<{alice: DRState; bob: DRState}> {
    const rootKey = getRandomBytes(32);
    const bobKp = await generateKeyPair();
    const hka = getRandomBytes(32);
    const nhkb = getRandomBytes(32);
    const alice = await DR_Init_HE({
        role: 'alice', rootKey, theirRatchetPublicKey: bobKp.publicKey,
        headerKey: hka, nextReceivingHeaderKey: nhkb,
    });
    const bob = await DR_Init_HE({
        role: 'bob', rootKey, ourRatchetKeyPair: bobKp,
        nextSendingHeaderKey: nhkb, nextReceivingHeaderKey: hka,
    });
    return {alice, bob};
}

function toSession(state: DRState): Session {
    return {version: 1, ad: AD, remoteIdentityKey: new Uint8Array(32), state, pendingPreKey: null};
}

describe('Out-of-order messages', () => {

    it('a delayed message is decrypted via its skipped message key', async () => {
        let {alice, bob} = await initPair();
        const msgs: RatchetMessageHE[] = [];
        for (let i = 0; i < 5; i++) {
            const [m, s] = await ratchetEncryptHE(alice, enc(`msg ${i}`), AD);
            msgs.push(m);
            alice = s;
        }
        // Deliver only the last message first -> 4 skipped keys stored
        const [pt5, b1] = await ratchetDecryptHE(bob, msgs[4], AD);
        bob = b1;
        expect(dec(pt5)).toBe('msg 4');
        expect(bob.skippedMessageKeys.size).toBe(4);

        // Now the delayed ones arrive out of order
        for (const i of [2, 0, 3, 1]) {
            const [pt, b2] = await ratchetDecryptHE(bob, msgs[i], AD);
            bob = b2;
            expect(dec(pt)).toBe(`msg ${i}`);
        }
        expect(bob.skippedMessageKeys.size).toBe(0);
    });

    it('out-of-order across a DH ratchet step', async () => {
        let {alice, bob} = await initPair();
        const [m1, a1] = await ratchetEncryptHE(alice, enc('first'), AD);
        alice = a1;
        const [m2, a2] = await ratchetEncryptHE(alice, enc('second'), AD);
        alice = a2;
        const [pt1, b1] = await ratchetDecryptHE(bob, m1, AD);
        bob = b1;
        expect(dec(pt1)).toBe('first');

        // Bob replies -> triggers ratchet on Alice's side
        const [r1, b2] = await ratchetEncryptHE(bob, enc('reply'), AD);
        bob = b2;
        const [ptR, a3] = await ratchetDecryptHE(alice, r1, AD);
        alice = a3;
        expect(dec(ptR)).toBe('reply');

        // Alice's new-chain message
        const [m3, a4] = await ratchetEncryptHE(alice, enc('new chain'), AD);
        alice = a4;
        const [pt3, b3] = await ratchetDecryptHE(bob, m3, AD);
        bob = b3;
        expect(dec(pt3)).toBe('new chain');

        // Old skipped message from the previous chain still decrypts
        const [pt2, b4] = await ratchetDecryptHE(bob, m2, AD);
        bob = b4;
        expect(dec(pt2)).toBe('second');
    });

    it('decrypts an out-of-order message AFTER a session serialization round trip', async () => {
        let {alice, bob} = await initPair();
        const msgs: RatchetMessageHE[] = [];
        for (let i = 0; i < 4; i++) {
            const [m, s] = await ratchetEncryptHE(alice, enc(`m${i}`), AD);
            msgs.push(m);
            alice = s;
        }
        const [, b1] = await ratchetDecryptHE(bob, msgs[3], AD);
        bob = b1; // 3 skipped keys stored

        // Persist + restore the session
        const restored = deserializeSession(serializeSession(toSession(bob)));
        expect(restored.state.skippedMessageKeys.size).toBe(3);

        const [pt0, s0] = await ratchetDecryptHE(restored.state, msgs[0], AD);
        expect(dec(pt0)).toBe('m0');
        const [pt2, s2] = await ratchetDecryptHE(s0, msgs[2], AD);
        expect(dec(pt2)).toBe('m2');
        const [pt1] = await ratchetDecryptHE(s2, msgs[1], AD);
        expect(dec(pt1)).toBe('m1');
    });
});
