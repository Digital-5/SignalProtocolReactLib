/**
 * Double Ratchet mit Header Encryption
 * Implementiert Signal Protocol Specification Section 4.5 und 4.6
 * https://signal.org/docs/specifications/doubleratchet/
 */

import {DRState, MessageHeader, RatchetMessageHE} from './DR_Interfaces.js';
import {encryptHeader, decryptHeader} from './HeaderEncryption.js';
import {HKDF} from './HKDF.js';
import {deriveSharedSecret, generateKeyPair, aesGcmEncrypt, aesGcmDecrypt} from './CryptoUtils.js';
import {DecryptionFailedError, SessionNotReadyError, TooManySkippedMessagesError} from '../errors.js';
import {toBase64} from '../encoding.js';
import {hmac} from '@noble/hashes/hmac.js';
import {sha256} from '@noble/hashes/sha2.js';

/** Single-byte constant for message key derivation per Signal spec */
const KDF_CK_MSG_KEY_CONST = new Uint8Array([0x01]);
/** Single-byte constant for chain key derivation per Signal spec */
const KDF_CK_CHAIN_KEY_CONST = new Uint8Array([0x02]);

/** Max messages that may be skipped in one chain (spec 8.4, chosen value). */
export const MAX_SKIP = 1000;
/** Max skipped message keys kept per session; oldest are evicted first. */
export const MAX_SKIPPED_TOTAL = 2000;

/**
 * Derives a message key from a chain key via HMAC-SHA256 (KDF_CK).
 * Spec: HMAC(ck, 0x01) -> message_key, HMAC(ck, 0x02) -> new_chain_key
 */
async function deriveMessageKey(chainKey: Uint8Array | null): Promise<[Uint8Array, Uint8Array]> {
    if (!chainKey) {
        throw new Error('Cannot derive message key: chain key is null');
    }
    const messageKey = hmac(sha256, chainKey, KDF_CK_MSG_KEY_CONST);
    const newChainKey = hmac(sha256, chainKey, KDF_CK_CHAIN_KEY_CONST);
    return [new Uint8Array(newChainKey), new Uint8Array(messageKey)];
}

/**
 * Builds the AEAD associated data for message encryption (spec 3.1):
 * CONCAT(AD, enc_header) = u32be(len(AD)) || AD || enc_header
 */
function buildAssociatedData(associatedData: Uint8Array, encryptedHeader: Uint8Array): Uint8Array {
    const result = new Uint8Array(4 + associatedData.length + encryptedHeader.length);
    const view = new DataView(result.buffer);
    view.setUint32(0, associatedData.length, false);
    result.set(associatedData, 4);
    result.set(encryptedHeader, 4 + associatedData.length);
    return result;
}

async function encryptMessageContent(
    messageKey: Uint8Array,
    plaintext: Uint8Array,
    encryptedHeader: Uint8Array,
    associatedData: Uint8Array
): Promise<Uint8Array> {
    const ad = buildAssociatedData(associatedData, encryptedHeader);
    return aesGcmEncrypt(messageKey, plaintext, ad);
}

async function decryptMessageContent(
    messageKey: Uint8Array,
    ciphertext: Uint8Array,
    encryptedHeader: Uint8Array,
    associatedData: Uint8Array
): Promise<Uint8Array> {
    const ad = buildAssociatedData(associatedData, encryptedHeader);
    return aesGcmDecrypt(messageKey, ciphertext, ad);
}

/**
 * Encrypts a message with header encryption (RatchetEncryptHE).
 *
 * @param state current Double Ratchet state
 * @param plaintext message to encrypt
 * @param associatedData required session AD (EncodeEC(IKA) || EncodeEC(IKB))
 * @returns [message, new state]
 * @throws SessionNotReadyError when the sending chain is not initialized (Bob before first receive)
 */
export async function ratchetEncryptHE(
    state: DRState,
    plaintext: Uint8Array,
    associatedData: Uint8Array
): Promise<[RatchetMessageHE, DRState]> {
    if (!state.sendingChainKey || !state.HeaderKeys.sendingHeaderKey) {
        throw new SessionNotReadyError('Cannot encrypt: sending chain is not initialized');
    }

    // CKs, mk = KDF_CK(CKs)
    const [newSendingChainKey, messageKey] = await deriveMessageKey(state.sendingChainKey);

    // header = HEADER(DHRs, PN, Ns); enc_header = HENCRYPT(HKs, header)
    const header: MessageHeader = {
        dh: state.ourEphemeralKeyPair.publicKey,
        pn: state.pn,
        n: state.messageNumbers.sending
    };
    const encryptedHeader = encryptHeader(state.HeaderKeys.sendingHeaderKey, header);

    // ciphertext = ENCRYPT(mk, plaintext, CONCAT(AD, enc_header))
    const ciphertext = await encryptMessageContent(messageKey, plaintext, encryptedHeader, associatedData);
    messageKey.fill(0);

    const newState: DRState = {
        ...state,
        sendingChainKey: newSendingChainKey,
        messageNumbers: {
            ...state.messageNumbers,
            sending: state.messageNumbers.sending + 1
        }
    };

    return [{header: encryptedHeader, ciphertext}, newState];
}

/**
 * Decrypts a message with header encryption (RatchetDecryptHE).
 *
 * @returns [plaintext, new state]
 * @throws DecryptionFailedError on any authentication/decoding failure (state unchanged)
 * @throws TooManySkippedMessagesError when MAX_SKIP would be exceeded
 */
export async function ratchetDecryptHE(
    state: DRState,
    message: RatchetMessageHE,
    associatedData: Uint8Array
): Promise<[Uint8Array, DRState]> {
    // TrySkippedMessageKeysHE
    const skippedResult = await trySkippedMessageKeysHE(state, message, associatedData);
    if (skippedResult) {
        return skippedResult;
    }

    // DecryptHeader
    const {header, dhRatchet} = await decryptHeaderHE(state, message.header);

    try {
        if (dhRatchet) {
            // SkipMessageKeysHE(pn) then DHRatchetHE
            state = await skipMessageKeysHE(state, header.pn);
            state = await performDHRatchetHE(state, header);
        }

        // SkipMessageKeysHE(n)
        state = await skipMessageKeysHE(state, header.n);
    } catch (e) {
        if (e instanceof TooManySkippedMessagesError) {
            throw e;
        }
        throw new DecryptionFailedError();
    }

    // CKr, mk = KDF_CK(CKr)
    if (!state.receivingChainKey) {
        throw new DecryptionFailedError();
    }
    const [newReceivingChainKey, messageKey] = await deriveMessageKey(state.receivingChainKey);

    // DECRYPT(mk, ciphertext, CONCAT(AD, enc_header)); state stays unchanged on failure
    let plaintext: Uint8Array;
    try {
        plaintext = await decryptMessageContent(messageKey, message.ciphertext, message.header, associatedData);
    } catch {
        messageKey.fill(0);
        throw new DecryptionFailedError();
    }
    messageKey.fill(0);

    const newState: DRState = {
        ...state,
        receivingChainKey: newReceivingChainKey,
        messageNumbers: {
            ...state.messageNumbers,
            receiving: header.n + 1
        }
    };

    return [plaintext, newState];
}

/**
 * DecryptHeader: tries HKr first, then NHKr (which signals a DH ratchet step).
 */
async function decryptHeaderHE(
    state: DRState,
    encryptedHeader: Uint8Array
): Promise<{ header: MessageHeader; dhRatchet: boolean }> {
    let header = decryptHeader(state.HeaderKeys.receivingHeaderKey, encryptedHeader);
    if (header) {
        return {header, dhRatchet: false};
    }

    header = decryptHeader(state.HeaderKeys.receivingNextHeaderKey, encryptedHeader);
    if (header) {
        return {header, dhRatchet: true};
    }

    throw new DecryptionFailedError();
}

/**
 * DHRatchetHE: performs the DH ratchet step after a header decrypted with NHKr.
 */
async function performDHRatchetHE(state: DRState, header: MessageHeader): Promise<DRState> {
    const hkdf = new HKDF('SHA-512');

    const pn = state.messageNumbers.sending;

    // Rotate header keys: HKs = NHKs, HKr = NHKr
    const sendingHeaderKey = state.HeaderKeys.sendingNextHeaderKey;
    const receivingHeaderKey = state.HeaderKeys.receivingNextHeaderKey;

    const theirPublicKey = header.dh;

    // RK, CKr, NHKr = KDF_RK_HE(RK, DH(DHRs, DHRr))
    const dhOutput1 = await deriveSharedSecret(state.ourEphemeralKeyPair.privateKey, theirPublicKey);
    const [rootKey1, receivingChainKey, nextReceivingHeaderKey] = await hkdf.deriveKeysHE(state.rootKey, dhOutput1);
    dhOutput1.fill(0);

    // DHs = GENERATE_DH(); RK, CKs, NHKs = KDF_RK_HE(RK, DH(DHs, DHRr))
    const newKeyPair = await generateKeyPair();
    const dhOutput2 = await deriveSharedSecret(newKeyPair.privateKey, theirPublicKey);
    const [rootKey2, sendingChainKey, nextSendingHeaderKey] = await hkdf.deriveKeysHE(rootKey1, dhOutput2);
    dhOutput2.fill(0);

    return {
        rootKey: rootKey2,
        sendingChainKey: sendingChainKey,
        receivingChainKey: receivingChainKey,
        ourEphemeralKeyPair: newKeyPair,
        theirEphemeralPublicKey: theirPublicKey,
        messageNumbers: {sending: 0, receiving: 0},
        pn: pn,
        skippedMessageKeys: state.skippedMessageKeys,
        HeaderKeys: {
            sendingHeaderKey: sendingHeaderKey,
            sendingNextHeaderKey: nextSendingHeaderKey,
            receivingHeaderKey: receivingHeaderKey,
            receivingNextHeaderKey: nextReceivingHeaderKey
        }
    };
}

/**
 * TrySkippedMessageKeysHE: tries each stored (hk, n) -> mk entry.
 */
async function trySkippedMessageKeysHE(
    state: DRState,
    message: RatchetMessageHE,
    associatedData: Uint8Array
): Promise<[Uint8Array, DRState] | null> {
    for (const [keyId, skippedKey] of state.skippedMessageKeys.entries()) {
        const header = decryptHeader(skippedKey.headerKey, message.header);
        if (!header) {
            continue;
        }
        const expectedKeyId = skippedKeyId(skippedKey.headerKey, header.n);
        if (expectedKeyId !== keyId) {
            continue;
        }
        try {
            const plaintext = await decryptMessageContent(
                skippedKey.messageKey,
                message.ciphertext,
                message.header,
                associatedData
            );

            const newSkippedKeys = new Map(state.skippedMessageKeys);
            newSkippedKeys.delete(keyId);
            return [plaintext, {...state, skippedMessageKeys: newSkippedKeys}];
        } catch {
            // try next key
        }
    }
    return null;
}

/**
 * SkipMessageKeysHE: derives and stores message keys up to `until` so that
 * delayed out-of-order messages can still be decrypted.
 * @throws TooManySkippedMessagesError when more than MAX_SKIP keys would be skipped
 *
 * Internal; exported for tests only (not part of the public index API).
 */
export async function skipMessageKeysHE(state: DRState, until: number): Promise<DRState> {
    // Spec 4.6/8.4: enforce MAX_SKIP before any other check
    if (state.messageNumbers.receiving + MAX_SKIP < until) {
        throw new TooManySkippedMessagesError();
    }

    if (state.messageNumbers.receiving >= until || !state.receivingChainKey) {
        return state;
    }

    let currentChainKey = state.receivingChainKey;
    const newSkippedKeys = new Map(state.skippedMessageKeys);
    const currentHKr = state.HeaderKeys.receivingHeaderKey;

    while (state.messageNumbers.receiving < until) {
        const [newChainKey, messageKey] = await deriveMessageKey(currentChainKey);

        const keyId = skippedKeyId(currentHKr!, state.messageNumbers.receiving);
        newSkippedKeys.set(keyId, {
            headerKey: currentHKr!,
            messageKey: messageKey,
            timestamp: Date.now()
        });

        // MAX_SKIPPED_TOTAL: evict the oldest entry (Map preserves insertion order)
        while (newSkippedKeys.size > MAX_SKIPPED_TOTAL) {
            const oldestKey = newSkippedKeys.keys().next().value!;
            newSkippedKeys.delete(oldestKey);
        }

        currentChainKey = newChainKey;
        state = {
            ...state,
            messageNumbers: {
                ...state.messageNumbers,
                receiving: state.messageNumbers.receiving + 1
            }
        };
    }

    return {
        ...state,
        receivingChainKey: currentChainKey,
        skippedMessageKeys: newSkippedKeys
    };
}

/** Map key of a skipped message key: base64(header key) + ":" + message number. */
function skippedKeyId(headerKey: Uint8Array, n: number): string {
    return `${toBase64(headerKey)}:${n}`;
}
