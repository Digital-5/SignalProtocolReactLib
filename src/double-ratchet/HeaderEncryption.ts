/**
 * Header Encryption for the Double Ratchet
 * Implements Signal Protocol Specification Section 4
 * https://signal.org/docs/specifications/doubleratchet/
 *
 * HENCRYPT/HDECRYPT use XChaCha20-Poly1305 with a 192-bit random nonce:
 * header keys are reused across many messages, so the spec requires either a
 * stateful nonce or a random nonce with >= 128 bits of entropy.
 */

import {xchacha20poly1305} from '@noble/ciphers/chacha.js';
import {MessageHeader} from './DR_Interfaces.js';
import {getRandomBytes} from './CryptoUtils.js';

/** Header plaintext layout: u16 dhLen || dh || u32 pn || u32 n (dh is always 32 bytes). */
const HEADER_PLAINTEXT_LENGTH = 2 + 32 + 4 + 4; // 42
/** nonce(24) || header plaintext(42) || tag(16) */
export const ENCRYPTED_HEADER_LENGTH = 24 + HEADER_PLAINTEXT_LENGTH + 16; // 82

/**
 * Encrypts a message header (HENCRYPT).
 * @param headerKey 32-byte header key
 * @param header the plaintext header
 * @returns nonce || ciphertext || tag (82 bytes)
 */
export function encryptHeader(
    headerKey: Uint8Array,
    header: MessageHeader
): Uint8Array {
    if (headerKey.length !== 32) {
        throw new Error(`XChaCha20-Poly1305 requires a 32-byte key, got ${headerKey.length}`);
    }
    const headerBytes = serializeHeaderForEncryption(header);
    const nonce = getRandomBytes(24);
    const cipher = xchacha20poly1305(headerKey, nonce);
    const ciphertext = cipher.encrypt(headerBytes);

    const result = new Uint8Array(nonce.length + ciphertext.length);
    result.set(nonce, 0);
    result.set(ciphertext, nonce.length);
    return result;
}

/**
 * Decrypts an encrypted message header (HDECRYPT).
 * @returns the header, or null if the key is empty or authentication fails
 */
export function decryptHeader(
    headerKey: Uint8Array | null,
    encryptedHeader: Uint8Array
): MessageHeader | null {
    // Spec: "If authentication fails, or if the header key hk is empty (None), returns None"
    if (!headerKey || encryptedHeader.length !== ENCRYPTED_HEADER_LENGTH) {
        return null;
    }

    try {
        const nonce = encryptedHeader.slice(0, 24);
        const ciphertext = encryptedHeader.slice(24);
        const cipher = xchacha20poly1305(headerKey, nonce);
        const plaintext = cipher.decrypt(ciphertext);
        return deserializeHeaderFromEncryption(plaintext);
    } catch {
        return null;
    }
}

/**
 * Serializes a header for encryption: dh_length(2) + dh + pn(4) + n(4).
 */
function serializeHeaderForEncryption(header: MessageHeader): Uint8Array {
    const MAX_UINT32 = 0xFFFFFFFF;
    if (header.n >= MAX_UINT32 || header.pn >= MAX_UINT32) {
        throw new Error('Message counter overflow (n/pn >= 2^32)');
    }
    if (header.dh.length !== 32) {
        throw new Error(`Header DH public key must be 32 bytes, got ${header.dh.length}`);
    }

    const result = new Uint8Array(HEADER_PLAINTEXT_LENGTH);
    const view = new DataView(result.buffer);
    view.setUint16(0, header.dh.length, false);
    result.set(header.dh, 2);
    view.setUint32(2 + header.dh.length, header.pn, false);
    view.setUint32(2 + header.dh.length + 4, header.n, false);
    return result;
}

function deserializeHeaderFromEncryption(data: Uint8Array): MessageHeader {
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const dhLength = view.getUint16(0, false);
    // Reject anything that is not the exact expected layout
    if (dhLength !== 32 || data.length !== HEADER_PLAINTEXT_LENGTH) {
        throw new Error('Malformed header plaintext');
    }
    const dh = data.slice(2, 2 + dhLength);
    const pn = view.getUint32(2 + dhLength, false);
    const n = view.getUint32(2 + dhLength + 4, false);
    return {dh, pn, n};
}
