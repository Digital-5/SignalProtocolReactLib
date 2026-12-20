import {concatenateUint8Arrays} from './CryptoMath.js';
import {hkdf} from '@noble/hashes/hkdf.js';
import {sha512} from '@noble/hashes/sha2.js';

/** PQXDH KDF info string (ML-KEM-1024, FIPS 203). */
export const PQXDH_INFO = 'DIGITAL5_CURVE25519_SHA-512_ML-KEM-1024';
/** Ratchet-initialisation KDF info string. */
export const DR_INIT_INFO = 'DIGITAL5_DR_INIT';

const ZERO_SALT_64 = new Uint8Array(64);
const TEXT_ENCODER = new TextEncoder();

/**
 * HKDF-SHA512 with a fixed 64-byte zero salt, per PQXDH spec section 3.3 KDF.
 */
export function hkdfSha512(ikm: Uint8Array, info: string | Uint8Array, length: number): Uint8Array {
    const infoBytes = typeof info === 'string' ? TEXT_ENCODER.encode(info) : info;
    return hkdf(sha512, ikm, ZERO_SALT_64, infoBytes, length);
}

/**
 * PQXDH SK derivation: HKDF-SHA512(IKM = 0xFF*32 || KM, salt = 64 zero bytes,
 * info = DIGITAL5_CURVE25519_SHA-512_ML-KEM-1024, 32).
 * Kept for the legacy hex helper; new code calls deriveSessionSecrets directly.
 */
export function HKDF_Func(input: Uint8Array): Uint8Array {
    const prefix = new Uint8Array(32).fill(0xFF);
    return hkdfSha512(concatenateUint8Arrays([prefix, input]), PQXDH_INFO, 32);
}
