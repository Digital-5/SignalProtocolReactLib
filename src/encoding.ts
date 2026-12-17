/**
 * Internal base64 helpers. Standard padded base64 only; no Buffer (React Native
 * has none), no guessing of alternative alphabets.
 */

import {InvalidSerializedStateError} from './errors.js';

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_STRICT_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const B64_LOOKUP: Int16Array = (() => {
    const table = new Int16Array(128).fill(-1);
    for (let i = 0; i < B64_ALPHABET.length; i++) {
        table[B64_ALPHABET.charCodeAt(i)] = i;
    }
    return table;
})();

/** Encodes bytes as standard padded base64. */
export function toBase64(bytes: Uint8Array): string {
    let out = '';
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
        out += B64_ALPHABET[(n >> 18) & 63]
            + B64_ALPHABET[(n >> 12) & 63]
            + B64_ALPHABET[(n >> 6) & 63]
            + B64_ALPHABET[n & 63];
    }
    const remaining = bytes.length - i;
    if (remaining === 1) {
        const n = bytes[i] << 16;
        out += B64_ALPHABET[(n >> 18) & 63] + B64_ALPHABET[(n >> 12) & 63] + '==';
    } else if (remaining === 2) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
        out += B64_ALPHABET[(n >> 18) & 63] + B64_ALPHABET[(n >> 12) & 63]
            + B64_ALPHABET[(n >> 6) & 63] + '=';
    }
    return out;
}

/**
 * Decodes a strictly formatted standard padded base64 string.
 * @param str the base64 string
 * @param expectedLength if given, the decoded byte length must match exactly
 * @param field field name used in the error (values are never included)
 * @throws InvalidSerializedStateError on malformed input or length mismatch
 */
export function fromBase64Strict(str: string, expectedLength: number | undefined, field: string): Uint8Array {
    if (typeof str !== 'string' || str.length % 4 !== 0 || !B64_STRICT_RE.test(str)) {
        throw new InvalidSerializedStateError(`Invalid base64 in field ${field}`);
    }
    const cleanLength = str.endsWith('==') ? str.length - 2 : str.endsWith('=') ? str.length - 1 : str.length;
    const padding = str.length - cleanLength;
    if (padding && (B64_LOOKUP[str.charCodeAt(cleanLength - 1)] & (padding === 2 ? 15 : 3))) {
        throw new InvalidSerializedStateError(`Invalid base64 in field ${field}`);
    }
    const byteLength = Math.floor((cleanLength * 6) / 8);
    if (expectedLength !== undefined && byteLength !== expectedLength) {
        throw new InvalidSerializedStateError(`Invalid length in field ${field}`);
    }
    const bytes = new Uint8Array(byteLength);
    let out = 0;
    for (let i = 0; i < cleanLength; i += 4) {
        const c0 = B64_LOOKUP[str.charCodeAt(i)];
        const c1 = B64_LOOKUP[str.charCodeAt(i + 1)];
        const c2 = i + 2 < cleanLength ? B64_LOOKUP[str.charCodeAt(i + 2)] : 0;
        const c3 = i + 3 < cleanLength ? B64_LOOKUP[str.charCodeAt(i + 3)] : 0;
        const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
        if (out < byteLength) bytes[out++] = (n >> 16) & 0xff;
        if (out < byteLength) bytes[out++] = (n >> 8) & 0xff;
        if (out < byteLength) bytes[out++] = n & 0xff;
    }
    return bytes;
}

/** Encodes bytes as base64url without padding. */
export function toBase64Url(bytes: Uint8Array): string {
    return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Decodes base64url (with or without padding) used for JWT segments. Internal. */
export function fromBase64Url(str: string): Uint8Array {
    const std = str.replace(/-/g, '+').replace(/_/g, '/');
    const padded = std.length % 4 === 0 ? std : std + '='.repeat(4 - (std.length % 4));
    return fromBase64Strict(padded, undefined, 'base64url');
}

const HEX_RE = /^[0-9a-f]+$/;

/** Decodes lowercase hex. Internal (auth token signature output). */
export function toHex(bytes: Uint8Array): string {
    let hex = '';
    for (const b of bytes) {
        hex += b.toString(16).padStart(2, '0');
    }
    return hex;
}

/** Decodes lowercase hex, or throws InvalidSerializedStateError. */
export function fromHexStrict(hex: string, expectedLength: number | undefined, field: string): Uint8Array {
    if (typeof hex !== 'string' || hex.length % 2 !== 0 || !HEX_RE.test(hex)) {
        throw new InvalidSerializedStateError(`Invalid hex in field ${field}`);
    }
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    if (expectedLength !== undefined && bytes.length !== expectedLength) {
        throw new InvalidSerializedStateError(`Invalid length in field ${field}`);
    }
    return bytes;
}

/** Validates an unsigned 32-bit integer key id. */
export function requireKeyId(id: unknown, field: string): number {
    if (!Number.isInteger(id) || (id as number) < 0 || (id as number) > 0xFFFFFFFF) {
        throw new InvalidSerializedStateError(`Invalid id in field ${field}`);
    }
    return id as number;
}
