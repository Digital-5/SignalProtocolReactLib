import {KeyPair, deriveSharedSecret, generateKeyPair} from './CryptoUtils.js';
import {DRState, SkippedMessageKey} from './DR_Interfaces.js';
import {HKDF} from './HKDF.js';

/**
 * Parameters for DR_Init_HE, discriminated by role.
 * Alice MUST NOT supply her initial ratchet key pair (spec 4.4/7.1): it is
 * generated internally via GENERATE_DH().
 */
export interface DRInitAliceHEParams {
    role: 'alice';
    /** Root key from PQXDH (RK), 32 bytes. */
    rootKey: Uint8Array;
    /** Bob's ratchet public key DHr (= SPKB), 32 bytes. */
    theirRatchetPublicKey: Uint8Array;
    /** Alice's header key HKs (= HKA from PQXDH), 32 bytes. */
    headerKey: Uint8Array;
    /** Alice's next receiving header key NHKr (= NHKB from PQXDH), 32 bytes. */
    nextReceivingHeaderKey: Uint8Array;
}

export interface DRInitBobHEParams {
    role: 'bob';
    /** Root key from PQXDH (RK), 32 bytes. */
    rootKey: Uint8Array;
    /** Bob's ratchet key pair DHs (= SPKB key pair). */
    ourRatchetKeyPair: KeyPair;
    /** Bob's next sending header key NHKs (= NHKB from PQXDH), 32 bytes. */
    nextSendingHeaderKey: Uint8Array;
    /** Bob's next receiving header key NHKr (= HKA from PQXDH), 32 bytes. */
    nextReceivingHeaderKey: Uint8Array;
}

export type DRInitParamsHE = DRInitAliceHEParams | DRInitBobHEParams;

/**
 * Initialises a Double Ratchet state with header encryption.
 * Signal Protocol Specification Section 4.4 (RatchetInitAliceHE / RatchetInitBobHE).
 */
export async function DR_Init_HE(params: DRInitParamsHE): Promise<DRState> {
    const skippedKeys = new Map<string, SkippedMessageKey>();

    if (params.role === 'alice') {
        // RatchetInitAliceHE: Alice generates her own ratchet key pair internally
        const ourRatchetKeyPair = await generateKeyPair();
        const dhOutput = await deriveSharedSecret(
            ourRatchetKeyPair.privateKey,
            params.theirRatchetPublicKey
        );

        const [RK, CKs, NHKs] = await KDF_RK_HE(params.rootKey, dhOutput);
        dhOutput.fill(0);

        return {
            rootKey: RK,
            sendingChainKey: CKs,
            receivingChainKey: null, // CKr = None until first received message
            ourEphemeralKeyPair: ourRatchetKeyPair,
            theirEphemeralPublicKey: params.theirRatchetPublicKey,
            messageNumbers: {sending: 0, receiving: 0},
            pn: 0,
            skippedMessageKeys: skippedKeys,
            HeaderKeys: {
                sendingHeaderKey: params.headerKey,       // HKs = HKA
                sendingNextHeaderKey: NHKs,
                receivingHeaderKey: null,                 // HKr = None
                receivingNextHeaderKey: params.nextReceivingHeaderKey, // NHKr = NHKB
            }
        };
    }

    // RatchetInitBobHE: DHs = SPKB key pair, DHr stays unset until Alice's first reply
    return {
        rootKey: params.rootKey,
        sendingChainKey: null,    // CKs = None until first DH ratchet step
        receivingChainKey: null,  // CKr = None until first DH ratchet step
        ourEphemeralKeyPair: params.ourRatchetKeyPair,
        theirEphemeralPublicKey: new Uint8Array(32), // DHr = None (unused before first ratchet)
        messageNumbers: {sending: 0, receiving: 0},
        pn: 0,
        skippedMessageKeys: skippedKeys,
        HeaderKeys: {
            sendingHeaderKey: null,                        // HKs = None
            sendingNextHeaderKey: params.nextSendingHeaderKey,   // NHKs = NHKB
            receivingHeaderKey: null,                      // HKr = None
            receivingNextHeaderKey: params.nextReceivingHeaderKey // NHKr = HKA
        }
    };
}

// KDF_RK_HE: HKDF-SHA512 keyed by RK over the DH output -> RK || CK || NHK
async function KDF_RK_HE(rk: Uint8Array, dhOutput: Uint8Array): Promise<[Uint8Array, Uint8Array, Uint8Array]> {
    const hkdf = new HKDF('SHA-512');
    return hkdf.deriveKeysHE(rk, dhOutput);
}
