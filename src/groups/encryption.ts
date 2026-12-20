/**
 * Deterministic symmetric verifiable encryption for UIDs (16 B -> 2 points) and
 * 32-byte ProfileKeys (split into two 16 B Lizard points -> 3 points with
 * independent masking scalars b_a, b_b), plus GroupMasterKey derivation and
 * ProfileKeyCommitment helpers.
 */

import {hkdf} from '@noble/hashes/hkdf.js';
import {sha256, sha512} from '@noble/hashes/sha2.js';
import {getRandomBytes} from '../double-ratchet/CryptoUtils.js';
import {toBase64Url} from '../encoding.js';
import {GroupDecryptionError, InvalidCiphertextError, InvalidSerializedStateError} from '../errors.js';
import {getGenerators} from './params.js';
import {
    GROUP_MASTER_KEY_LENGTH,
    POINT_LENGTH,
    PROFILE_KEY_LENGTH,
    bytesToUuid,
    concatBytes,
    decodeFromGroup,
    encodeToGroup,
    hashToGroup,
    hashToScalar,
    leBytesToBigInt,
    modQ,
    pointAdd,
    pointEquals,
    pointFromBytes,
    pointMul,
    pointSub,
    pointToBytes,
    scalarAdd,
    scalarMul,
    uuidToBytes,
    type RistrettoPoint,
} from './ristretto.js';
import type {
    GroupSecretParams,
    ProfileKeyCiphertext,
    ProfileKeyCommitment,
    UidCiphertext,
} from './types.js';

const TEXT_ENCODER = new TextEncoder();
const ZERO_SALT_64 = new Uint8Array(64);

const GROUP_DERIVE_INFO = TEXT_ENCODER.encode('D5_PG_GROUP_SECRET_V1');
const HASH_UID_G_LABEL = 'D5_PG_UID_G_V1';
const HASH_UID_S_LABEL = 'D5_PG_UID_S_V1';
const HASH_PK_G_LABEL = 'D5_PG_PK_G_V1';
const HASH_PK_S_LABEL = 'D5_PG_PK_S_V1';

export function generateGroupMasterKey(): Uint8Array {
    return getRandomBytes(GROUP_MASTER_KEY_LENGTH);
}

export function generateProfileKey(): Uint8Array {
    return getRandomBytes(PROFILE_KEY_LENGTH);
}

/** Derives GroupSecretParams = (a, a0, a1, ba, bb, b0, b1) from a 32-byte GroupMasterKey. */
export function deriveGroupSecretParams(masterKey: Uint8Array): GroupSecretParams {
    if (!(masterKey instanceof Uint8Array) || masterKey.length !== GROUP_MASTER_KEY_LENGTH) {
        throw new InvalidSerializedStateError('GroupMasterKey must be 32 bytes');
    }
    // 7 * 64 = 448 bytes of HKDF-SHA512 output; wide reduction mod q for each scalar
    const okm = hkdf(sha512, masterKey, ZERO_SALT_64, GROUP_DERIVE_INFO, 7 * 64);
    try {
        const scalars: bigint[] = [];
        for (let i = 0; i < 7; i++) {
            const s = modQ(leBytesToBigInt(okm.subarray(i * 64, (i + 1) * 64)));
            // Non-zero guarantee (negligible probability of 0, but guard cleanly)
            scalars.push(s === 0n ? 1n : s);
        }
        return {
            masterKey: new Uint8Array(masterKey),
            a: scalars[0],
            a0: scalars[1],
            a1: scalars[2],
            ba: scalars[3],
            bb: scalars[4],
            b0: scalars[5],
            b1: scalars[6],
        };
    } finally {
        okm.fill(0);
    }
}

/** Computes GroupPublicParams (32-byte Ristretto255 commitment to all 7 scalars). */
export function deriveGroupPublicParams(secret: GroupSecretParams): Uint8Array {
    const g = getGenerators();
    let pk = pointMul(g.G_a, secret.a);
    pk = pointAdd(pk, pointMul(g.G_a0, secret.a0));
    pk = pointAdd(pk, pointMul(g.G_a1, secret.a1));
    pk = pointAdd(pk, pointMul(g.G_ba, secret.ba));
    pk = pointAdd(pk, pointMul(g.G_bb, secret.bb));
    pk = pointAdd(pk, pointMul(g.G_b0, secret.b0));
    pk = pointAdd(pk, pointMul(g.G_b1, secret.b1));
    return pointToBytes(pk);
}

/** Computes collision-resistant GroupIdentifier = base64url(SHA-256(GroupPublicParams)). */
export function deriveGroupIdentifier(groupPublicParams: Uint8Array): string {
    if (!(groupPublicParams instanceof Uint8Array) || groupPublicParams.length !== POINT_LENGTH) {
        throw new InvalidSerializedStateError('GroupPublicParams must be 32 bytes');
    }
    return toBase64Url(sha256(groupPublicParams));
}

/** Computes UID attributes (M1, M2, m3) from RFC 4122 UUID string. */
export function computeUidAttributes(uid: string): {
    uidBytes: Uint8Array;
    m1: RistrettoPoint;
    m2: RistrettoPoint;
    m3: bigint;
} {
    const uidBytes = uuidToBytes(uid);
    return {
        uidBytes,
        m1: encodeToGroup(uidBytes),
        m2: hashToGroup(HASH_UID_G_LABEL, uidBytes),
        m3: hashToScalar(HASH_UID_S_LABEL, uidBytes),
    };
}

/** Computes 32-byte ProfileKey attributes (N4, N5, N6, n7) bound to UID (paper §5.9). */
export function computeProfileKeyAttributes(uid: string, profileKey: Uint8Array): {
    uidBytes: Uint8Array;
    n4: RistrettoPoint;
    n5: RistrettoPoint;
    n6: RistrettoPoint;
    n7: bigint;
} {
    if (!(profileKey instanceof Uint8Array) || profileKey.length !== PROFILE_KEY_LENGTH) {
        throw new InvalidSerializedStateError('ProfileKey must be 32 bytes');
    }
    const uidBytes = uuidToBytes(uid);
    return {
        uidBytes,
        n4: encodeToGroup(profileKey.subarray(0, 16)),
        n5: encodeToGroup(profileKey.subarray(16, 32)),
        n6: hashToGroup(HASH_PK_G_LABEL, profileKey, uidBytes),
        n7: hashToScalar(HASH_PK_S_LABEL, profileKey, uidBytes),
    };
}

/** Deterministic 4-point (128 B) ProfileKeyCommitment = (G^n7, H1^n7 N4, H2^n7 N5, H3^n7 N6). */
export function computeProfileKeyCommitment(uid: string, profileKey: Uint8Array): ProfileKeyCommitment {
    const g = getGenerators();
    const {n4, n5, n6, n7} = computeProfileKeyAttributes(uid, profileKey);
    return {
        j1: pointToBytes(pointMul(g.G, n7)),
        j2: pointToBytes(pointAdd(pointMul(g.H1, n7), n4)),
        j3: pointToBytes(pointAdd(pointMul(g.H2, n7), n5)),
        j4: pointToBytes(pointAdd(pointMul(g.H3, n7), n6)),
    };
}

export function profileKeyCommitmentToBytes(c: ProfileKeyCommitment): Uint8Array {
    return concatBytes(c.j1, c.j2, c.j3, c.j4);
}

export function profileKeyCommitmentFromBytes(bytes: Uint8Array): ProfileKeyCommitment {
    if (!(bytes instanceof Uint8Array) || bytes.length !== POINT_LENGTH * 4) {
        throw new InvalidSerializedStateError('ProfileKeyCommitment must be 128 bytes');
    }
    // Validate each 32-byte point encoding
    pointFromBytes(bytes.subarray(0, 32), 'j1');
    pointFromBytes(bytes.subarray(32, 64), 'j2');
    pointFromBytes(bytes.subarray(64, 96), 'j3');
    pointFromBytes(bytes.subarray(96, 128), 'j4');
    return {
        j1: bytes.slice(0, 32),
        j2: bytes.slice(32, 64),
        j3: bytes.slice(64, 96),
        j4: bytes.slice(96, 128),
    };
}

/** Collision-resistant ProfileKeyVersion = base64url(SHA-256(J1 || J2 || J3 || J4)). */
export function computeProfileKeyVersion(commitment: ProfileKeyCommitment): string {
    return toBase64Url(sha256(profileKeyCommitmentToBytes(commitment)));
}

/** Deterministic verifiable encryption of UID -> (EA1, EA2) = 64 bytes. */
export function encryptUid(secret: GroupSecretParams, uid: string): UidCiphertext {
    const {m1, m2, m3} = computeUidAttributes(uid);
    const exp = scalarAdd(secret.a0, scalarMul(secret.a1, m3));
    const ea1 = pointMul(m2, exp);
    if (ea1.is0()) {
        throw new InvalidCiphertextError('Degenerate EA1');
    }
    const ea2 = pointAdd(pointMul(ea1, secret.a), m1);
    return {ea1: pointToBytes(ea1), ea2: pointToBytes(ea2)};
}

/** Decrypts UidCiphertext and enforces EA1 != 1 and deterministic consistency. */
export function decryptUid(secret: GroupSecretParams, ct: UidCiphertext): string {
    const ea1 = pointFromBytes(ct.ea1, 'ea1');
    const ea2 = pointFromBytes(ct.ea2, 'ea2');
    if (ea1.is0()) {
        throw new GroupDecryptionError('Identity EA1');
    }
    const m1Prime = pointSub(ea2, pointMul(ea1, secret.a));
    let uidBytes: Uint8Array;
    try {
        uidBytes = decodeFromGroup(m1Prime);
    } catch {
        throw new GroupDecryptionError('UID decode failed');
    }
    const uid = bytesToUuid(uidBytes);
    const {m2, m3} = computeUidAttributes(uid);
    const expectedEa1 = pointMul(m2, scalarAdd(secret.a0, scalarMul(secret.a1, m3)));
    if (!pointEquals(ea1, expectedEa1)) {
        throw new GroupDecryptionError('UID deterministic check failed');
    }
    return uid;
}

/** Deterministic verifiable encryption of 32-byte ProfileKey -> (EB1, EB2, EB3) = 96 bytes. */
export function encryptProfileKey(
    secret: GroupSecretParams,
    uid: string,
    profileKey: Uint8Array
): ProfileKeyCiphertext {
    const {n4, n5, n6, n7} = computeProfileKeyAttributes(uid, profileKey);
    const exp = scalarAdd(secret.b0, scalarMul(secret.b1, n7));
    const eb1 = pointMul(n6, exp);
    if (eb1.is0()) {
        throw new InvalidCiphertextError('Degenerate EB1');
    }
    const eb2 = pointAdd(pointMul(eb1, secret.ba), n4);
    const eb3 = pointAdd(pointMul(eb1, secret.bb), n5);
    return {eb1: pointToBytes(eb1), eb2: pointToBytes(eb2), eb3: pointToBytes(eb3)};
}

/** Decrypts ProfileKeyCiphertext (bound to `uid`) and enforces EB1 != 1 and consistency. */
export function decryptProfileKey(
    secret: GroupSecretParams,
    uid: string,
    ct: ProfileKeyCiphertext
): Uint8Array {
    const eb1 = pointFromBytes(ct.eb1, 'eb1');
    const eb2 = pointFromBytes(ct.eb2, 'eb2');
    const eb3 = pointFromBytes(ct.eb3, 'eb3');
    if (eb1.is0()) {
        throw new GroupDecryptionError('Identity EB1');
    }
    const n4Prime = pointSub(eb2, pointMul(eb1, secret.ba));
    const n5Prime = pointSub(eb3, pointMul(eb1, secret.bb));
    let pkA: Uint8Array;
    let pkB: Uint8Array;
    try {
        pkA = decodeFromGroup(n4Prime);
        pkB = decodeFromGroup(n5Prime);
    } catch {
        throw new GroupDecryptionError('ProfileKey decode failed');
    }
    const profileKey = concatBytes(pkA, pkB);
    const {n6, n7} = computeProfileKeyAttributes(uid, profileKey);
    const expectedEb1 = pointMul(n6, scalarAdd(secret.b0, scalarMul(secret.b1, n7)));
    if (!pointEquals(eb1, expectedEb1)) {
        throw new GroupDecryptionError('ProfileKey deterministic check failed');
    }
    return profileKey;
}

export function uidCiphertextToBytes(ct: UidCiphertext): Uint8Array {
    return concatBytes(ct.ea1, ct.ea2);
}

export function uidCiphertextFromBytes(bytes: Uint8Array): UidCiphertext {
    if (!(bytes instanceof Uint8Array) || bytes.length !== POINT_LENGTH * 2) {
        throw new InvalidSerializedStateError('UidCiphertext must be 64 bytes');
    }
    pointFromBytes(bytes.subarray(0, 32), 'ea1');
    pointFromBytes(bytes.subarray(32, 64), 'ea2');
    return {ea1: bytes.slice(0, 32), ea2: bytes.slice(32, 64)};
}

export function profileKeyCiphertextToBytes(ct: ProfileKeyCiphertext): Uint8Array {
    return concatBytes(ct.eb1, ct.eb2, ct.eb3);
}

export function profileKeyCiphertextFromBytes(bytes: Uint8Array): ProfileKeyCiphertext {
    if (!(bytes instanceof Uint8Array) || bytes.length !== POINT_LENGTH * 3) {
        throw new InvalidSerializedStateError('ProfileKeyCiphertext must be 96 bytes');
    }
    pointFromBytes(bytes.subarray(0, 32), 'eb1');
    pointFromBytes(bytes.subarray(32, 64), 'eb2');
    pointFromBytes(bytes.subarray(64, 96), 'eb3');
    return {eb1: bytes.slice(0, 32), eb2: bytes.slice(32, 64), eb3: bytes.slice(64, 96)};
}
