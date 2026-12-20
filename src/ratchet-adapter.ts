/**
 * Ratchet adapter seam separating PQXDH shared-secret derivation (SK) from the
 * ongoing message ratchet. Designed so Double Ratchet Rev. 4 §4 (DR_HE_V1) can
 * be swapped for Triple Ratchet / SPQR Rev. 4 §§5–6 (SPQR_TRIPLE_V1) without
 * modifying group management, credentials, or wire-agnostic upper layers.
 */

import {hkdf} from '@noble/hashes/hkdf.js';
import {sha512} from '@noble/hashes/sha2.js';
import type {DRState} from './double-ratchet/DR_Interfaces.js';
import type {KeyPair} from './double-ratchet/CryptoUtils.js';
import type {RatchetMessage} from './types.js';
import {DR_Init_HE} from './double-ratchet/DR_Init_HE.js';
import {ratchetEncryptHE, ratchetDecryptHE} from './double-ratchet/DR_Ratchet_HE.js';

export type RatchetSuite = 'DR_HE_V1' | 'SPQR_TRIPLE_V1';

export interface RatchetAdapter<TState = DRState, TMessage = RatchetMessage> {
    readonly suite: RatchetSuite;
    initAliceFromSK(sk: Uint8Array, bobRatchetPublicKey: Uint8Array): Promise<TState>;
    initBobFromSK(sk: Uint8Array, bobRatchetKeyPair: KeyPair): Promise<TState>;
    encrypt(state: TState, plaintext: Uint8Array, ad: Uint8Array): Promise<[TMessage, TState]>;
    decrypt(state: TState, message: TMessage, ad: Uint8Array): Promise<[Uint8Array, TState]>;
}

const DR_INIT_INFO = 'DIGITAL5_DR_INIT';
const ZERO_SALT_64 = new Uint8Array(64);
const TEXT_ENCODER = new TextEncoder();

function expandDrInitFromSK(sk: Uint8Array): [Uint8Array, Uint8Array, Uint8Array] {
    const drInit = hkdf(sha512, sk, ZERO_SALT_64, TEXT_ENCODER.encode(DR_INIT_INFO), 96);
    try {
        return [drInit.slice(0, 32), drInit.slice(32, 64), drInit.slice(64, 96)];
    } finally {
        drInit.fill(0);
    }
}

/** Double Ratchet Rev. 4 §4 (header-encryption variant) adapter. */
export const drHeAdapter: RatchetAdapter<DRState, RatchetMessage> = {
    suite: 'DR_HE_V1',

    async initAliceFromSK(sk: Uint8Array, bobRatchetPublicKey: Uint8Array): Promise<DRState> {
        const [RK, HKA, NHKB] = expandDrInitFromSK(sk);
        return DR_Init_HE({
            role: 'alice',
            rootKey: RK,
            theirRatchetPublicKey: bobRatchetPublicKey,
            headerKey: HKA,
            nextReceivingHeaderKey: NHKB,
        });
    },

    async initBobFromSK(sk: Uint8Array, bobRatchetKeyPair: KeyPair): Promise<DRState> {
        const [RK, HKA, NHKB] = expandDrInitFromSK(sk);
        return DR_Init_HE({
            role: 'bob',
            rootKey: RK,
            ourRatchetKeyPair: bobRatchetKeyPair,
            nextSendingHeaderKey: NHKB,
            nextReceivingHeaderKey: HKA,
        });
    },

    async encrypt(state: DRState, plaintext: Uint8Array, ad: Uint8Array): Promise<[RatchetMessage, DRState]> {
        return ratchetEncryptHE(state, plaintext, ad);
    },

    async decrypt(state: DRState, message: RatchetMessage, ad: Uint8Array): Promise<[Uint8Array, DRState]> {
        return ratchetDecryptHE(state, message, ad);
    },
};
