/**
 * Ristretto255 group primitives, scalar arithmetic mod q, domain-separated
 * hashing (RFC 9496 §4.3.4), deterministic 16-byte reversible EncodeToG /
 * DecodeFromG, and RFC 4122 UUID byte helpers.
 */

import {ristretto255, ristretto255_hasher} from '@noble/curves/ed25519.js';
import {sha512} from '@noble/hashes/sha2.js';
import {getRandomBytes} from '../double-ratchet/CryptoUtils.js';
import {InvalidCiphertextError, InvalidSerializedStateError} from '../errors.js';

export type RistrettoPoint = ReturnType<typeof ristretto255.Point.fromBytes>;

/** Prime order q of Ristretto255 (= 2^252 + 27742317777372353535851937790883648493). */
export const GROUP_ORDER = 7237005577332262213973186563042994240857116359379907606001950938285454250989n;

export const POINT_LENGTH = 32;
export const SCALAR_LENGTH = 32;
export const UUID_BYTES_LENGTH = 16;
export const PROFILE_KEY_LENGTH = 32;
export const GROUP_MASTER_KEY_LENGTH = 32;

const TEXT_ENCODER = new TextEncoder();
const ENCODE_PAD_LABEL = TEXT_ENCODER.encode('D5_ENCODE_TO_G_V1');

export const POINT_BASE: RistrettoPoint = ristretto255.Point.BASE;
export const POINT_ZERO: RistrettoPoint = ristretto255.Point.ZERO;

export function modQ(n: bigint): bigint {
    const r = n % GROUP_ORDER;
    return r >= 0n ? r : r + GROUP_ORDER;
}

export function scalarAdd(a: bigint, b: bigint): bigint {
    return modQ(a + b);
}

export function scalarSub(a: bigint, b: bigint): bigint {
    return modQ(a - b);
}

export function scalarMul(a: bigint, b: bigint): bigint {
    return modQ(a * b);
}

export function scalarNeg(a: bigint): bigint {
    return modQ(-a);
}

export function scalarToBytes(s: bigint): Uint8Array {
    let v = modQ(s);
    const out = new Uint8Array(SCALAR_LENGTH);
    for (let i = 0; i < SCALAR_LENGTH; i++) {
        out[i] = Number(v & 0xFFn);
        v >>= 8n;
    }
    return out;
}

export function leBytesToBigInt(bytes: Uint8Array): bigint {
    let v = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) {
        v = (v << 8n) | BigInt(bytes[i]);
    }
    return v;
}

/** Parses a strictly canonical 32-byte little-endian scalar (< q). */
export function bytesToScalarStrict(bytes: Uint8Array, field = 'scalar'): bigint {
    if (!(bytes instanceof Uint8Array) || bytes.length !== SCALAR_LENGTH) {
        throw new InvalidSerializedStateError(`Invalid ${field} length`);
    }
    const v = leBytesToBigInt(bytes);
    if (v >= GROUP_ORDER) {
        throw new InvalidSerializedStateError(`Non-canonical ${field}`);
    }
    return v;
}

/** Uniformly random non-zero scalar in [1, q-1]. */
export function randomScalar(): bigint {
    while (true) {
        const wide = getRandomBytes(64);
        const s = modQ(leBytesToBigInt(wide));
        wide.fill(0);
        if (s !== 0n) {
            return s;
        }
    }
}

export function pointFromBytes(bytes: Uint8Array, field = 'point'): RistrettoPoint {
    if (!(bytes instanceof Uint8Array) || bytes.length !== POINT_LENGTH) {
        throw new InvalidSerializedStateError(`Invalid ${field} length`);
    }
    try {
        return ristretto255.Point.fromBytes(bytes);
    } catch {
        throw new InvalidSerializedStateError(`Invalid ${field} encoding`);
    }
}

export function pointToBytes(p: RistrettoPoint): Uint8Array {
    return p.toBytes();
}

/** Scalar multiplication supporting 0n -> POINT_ZERO safely. */
export function pointMul(p: RistrettoPoint, s: bigint): RistrettoPoint {
    const k = modQ(s);
    if (k === 0n || p.is0()) {
        return POINT_ZERO;
    }
    return p.multiply(k);
}

export function pointAdd(a: RistrettoPoint, b: RistrettoPoint): RistrettoPoint {
    return a.add(b);
}

export function pointSub(a: RistrettoPoint, b: RistrettoPoint): RistrettoPoint {
    return a.subtract(b);
}

export function pointNeg(p: RistrettoPoint): RistrettoPoint {
    return p.negate();
}

export function pointEquals(a: RistrettoPoint, b: RistrettoPoint): boolean {
    return a.equals(b);
}

export function randomPoint(): RistrettoPoint {
    return pointMul(POINT_BASE, randomScalar());
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const p of parts) {
        out.set(p, offset);
        offset += p.length;
    }
    return out;
}

export function u32be(n: number): Uint8Array {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, n >>> 0, false);
    return out;
}

export function u64be(n: bigint | number): Uint8Array {
    const out = new Uint8Array(8);
    new DataView(out.buffer).setBigUint64(0, BigInt(n), false);
    return out;
}

/** Domain-separated SHA-512(utf8(label) || 0x00 || data) -> RFC 9496 deriveToCurve. */
export function hashToGroup(label: string, ...parts: Uint8Array[]): RistrettoPoint {
    const labelBytes = TEXT_ENCODER.encode(label);
    const input = concatBytes(labelBytes, new Uint8Array([0]), ...parts);
    const digest = sha512(input);
    const derive = ristretto255_hasher.deriveToCurve;
    if (!derive) {
        throw new Error('ristretto255_hasher.deriveToCurve is unavailable');
    }
    return derive(digest);
}

/** Domain-separated SHA-512(utf8(label) || 0x00 || data) -> scalar mod q. */
export function hashToScalar(label: string, ...parts: Uint8Array[]): bigint {
    const labelBytes = TEXT_ENCODER.encode(label);
    const input = concatBytes(labelBytes, new Uint8Array([0]), ...parts);
    const digest = sha512(input);
    return modQ(leBytesToBigInt(digest));
}

function encodeCandidateBytes(ctr: number, bytes16: Uint8Array): Uint8Array {
    const ctrBytes = new Uint8Array([ctr & 0xFF, (ctr >>> 8) & 0xFF]);
    const tag = sha512(concatBytes(ENCODE_PAD_LABEL, new Uint8Array([0]), ctrBytes, bytes16));
    const buf = new Uint8Array(POINT_LENGTH);
    buf[0] = ctrBytes[0];
    buf[1] = ctrBytes[1];
    buf.set(bytes16, 2);
    buf.set(tag.subarray(0, 13), 18);
    buf[31] = 0x00;
    return buf;
}

/**
 * Deterministic, injective, reversible encoding of 16 bytes into a non-identity
 * Ristretto255 point using canonical counter-tagged RFC 9496 point bytes.
 */
export function encodeToGroup(bytes16: Uint8Array): RistrettoPoint {
    if (!(bytes16 instanceof Uint8Array) || bytes16.length !== UUID_BYTES_LENGTH) {
        throw new InvalidSerializedStateError('encodeToGroup requires exactly 16 bytes');
    }
    for (let ctr = 0; ctr <= 0xFFFF; ctr++) {
        const candidate = encodeCandidateBytes(ctr, bytes16);
        try {
            const p = ristretto255.Point.fromBytes(candidate);
            if (!p.is0()) {
                return p;
            }
        } catch {
            // Try next counter (~25% hit rate per counter; average 4 iterations)
        }
    }
    throw new Error('encodeToGroup exhausted counter space');
}

/**
 * Reverses encodeToGroup and verifies both the 13-byte integrity tag and
 * canonical minimal counter uniqueness.
 */
export function decodeFromGroup(point: RistrettoPoint): Uint8Array {
    if (point.is0()) {
        throw new InvalidCiphertextError('Cannot decode identity point');
    }
    const buf = point.toBytes();
    if (buf[31] !== 0x00) {
        throw new InvalidCiphertextError('Invalid encoded point marker');
    }
    const ctr = buf[0] | (buf[1] << 8);
    const payload = buf.slice(2, 18);
    const expected = encodeCandidateBytes(ctr, payload);
    let diff = 0;
    for (let i = 0; i < POINT_LENGTH; i++) {
        diff |= buf[i] ^ expected[i];
    }
    if (diff !== 0) {
        throw new InvalidCiphertextError('Invalid encoded point tag');
    }
    // Verify canonical minimality (unique encoding per 16-byte plaintext)
    const canonical = encodeToGroup(payload);
    if (!canonical.equals(point)) {
        throw new InvalidCiphertextError('Non-canonical encoded point');
    }
    return payload;
}

const UUID_REGEX = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/** Converts a standard RFC 4122 UUID string to 16 bytes. */
export function uuidToBytes(uuid: string): Uint8Array {
    if (typeof uuid !== 'string' || !UUID_REGEX.test(uuid)) {
        throw new InvalidSerializedStateError('Invalid UUID format');
    }
    const hex = uuid.replace(/-/g, '');
    const out = new Uint8Array(UUID_BYTES_LENGTH);
    for (let i = 0; i < UUID_BYTES_LENGTH; i++) {
        out[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    return out;
}

/** Converts 16 bytes to lowercase RFC 4122 UUID string. */
export function bytesToUuid(bytes16: Uint8Array): string {
    if (!(bytes16 instanceof Uint8Array) || bytes16.length !== UUID_BYTES_LENGTH) {
        throw new InvalidSerializedStateError('UUID must be 16 bytes');
    }
    let hex = '';
    for (let i = 0; i < UUID_BYTES_LENGTH; i++) {
        hex += bytes16[i].toString(16).padStart(2, '0');
    }
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}
