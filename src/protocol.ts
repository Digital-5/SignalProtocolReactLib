/**
 * PQXDH handshake + Double Ratchet session API.
 * The library owns the whole protocol: apps never assemble DH outputs, SK, AD
 * or header keys themselves. All functions are pure: state in, state out.
 */

import {hkdf} from '@noble/hashes/hkdf.js';
import {sha512} from '@noble/hashes/sha2.js';
import {MlKem1024} from 'crystals-kyber-js';

import {
    Identity,
    SignedPreKey,
    KemPreKey,
    OneTimePreKey,
    Session,
    RatchetMessage,
    InitialMessage,
    ResponderKeys,
    PublicKeyUpload,
    PreKeyBundle,
    SafetyNumberQrResult,
} from './types.js';
import {
    InvalidSignatureError,
    InvalidSerializedStateError,
    DecryptionFailedError,
    SessionNotReadyError,
} from './errors.js';
import {toBase64, fromBase64Strict, toBase64Url, toHex, requireKeyId} from './encoding.js';
import {generateX25519KeyPair} from './pqxdh/algorithms/X25519.js';
import {deriveSharedSecret, getRandomBytes} from './double-ratchet/CryptoUtils.js';
import {xeddsa_sign, xeddsa_verify} from './pqxdh/algorithms/XEdDSA.js';
import {concatenateUint8Arrays, stringToUint8Array} from './pqxdh/algorithms/CryptoMath.js';
import {DR_Init_HE} from './double-ratchet/DR_Init_HE.js';
import {ratchetEncryptHE, ratchetDecryptHE} from './double-ratchet/DR_Ratchet_HE.js';

const PQXDH_INFO = 'DIGITAL5_CURVE25519_SHA-512_ML-KEM-1024';
const DR_INIT_INFO = 'DIGITAL5_DR_INIT';
const ZERO_SALT_64 = new Uint8Array(64);
const FF_PREFIX_32 = new Uint8Array(32).fill(0xFF);

export const ENCODE_EC_PREFIX = 0x05;
export const ENCODE_KEM_PREFIX = 0x0A;
export const ENCODE_EC_LENGTH = 33;    // prefix || 32-byte u
export const ENCODE_KEM_LENGTH = 1569; // prefix || 1568-byte ML-KEM-1024 pk
export const MLKEM_PUBLIC_KEY_LENGTH = 1568;
export const MLKEM_PRIVATE_KEY_LENGTH = 3168;
export const MLKEM_CIPHERTEXT_LENGTH = 1568;
export const SIGNATURE_LENGTH = 64;
export const CURVE_KEY_LENGTH = 32;
export const AD_LENGTH = 66;
export const AUTH_TOKEN_MAX_TTL_SECONDS = 86400;
export const SAFETY_NUMBER_VERSION = 0;
export const SAFETY_NUMBER_ITERATIONS = 5200;
export const SAFETY_NUMBER_QR_PREFIX = 'D5:sn:1:';
const SAFETY_NUMBER_QR_HASH_LENGTH = 32;
const SAFETY_NUMBER_QR_SEGMENT_LENGTH = 43; // ceil(32 * 8 / 6) unpadded base64url chars
const SAFETY_NUMBER_QR_LENGTH =
    SAFETY_NUMBER_QR_PREFIX.length + SAFETY_NUMBER_QR_SEGMENT_LENGTH + 1 + SAFETY_NUMBER_QR_SEGMENT_LENGTH;
const B64URL_HASH32_RE = /^[A-Za-z0-9_-]{43}$/;

const TEXT_ENCODER = new TextEncoder();

/** EncodeEC: 0x05 || raw 32-byte Montgomery u. */
export function encodeEC(publicKey: Uint8Array): Uint8Array {
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== CURVE_KEY_LENGTH) {
        throw new InvalidSerializedStateError('Invalid EC public key length');
    }
    const out = new Uint8Array(ENCODE_EC_LENGTH);
    out[0] = ENCODE_EC_PREFIX;
    out.set(publicKey, 1);
    return out;
}

/** EncodeKEM: 0x0A || raw 1568-byte ML-KEM-1024 public key. */
export function encodeKEM(publicKey: Uint8Array): Uint8Array {
    if (publicKey.length !== MLKEM_PUBLIC_KEY_LENGTH) {
        throw new InvalidSerializedStateError('Invalid KEM public key length');
    }
    const out = new Uint8Array(ENCODE_KEM_LENGTH);
    out[0] = ENCODE_KEM_PREFIX;
    out.set(publicKey, 1);
    return out;
}

// ---------------------------------------------------------------------------
// Key generation (§5.1)
// ---------------------------------------------------------------------------

/** Generates an X25519 identity key pair (clamped private key, XEdDSA-capable). */
export function generateIdentity(): Identity {
    const kp = generateX25519KeyPair();
    return {publicKey: kp.publicKey, privateKey: kp.privateKey};
}

function requireKeyIdValue(id: number, field: string): number {
    if (!Number.isInteger(id) || id < 0 || id > 0xFFFFFFFF) {
        throw new InvalidSerializedStateError(`Invalid id in ${field}`);
    }
    return id;
}

/** Generates a signed EC prekey: Sig(IK, EncodeEC(SPK), Z). */
export function generateSignedPreKey(identity: Identity, id: number): SignedPreKey {
    requireKeyIdValue(id, 'id');
    const kp = generateX25519KeyPair();
    const signature = xeddsa_sign(identity.privateKey, encodeEC(kp.publicKey), getRandomBytes(64));
    return {
        id,
        publicKey: kp.publicKey,
        privateKey: kp.privateKey,
        signature,
        createdAt: Date.now(),
    };
}

/** Generates the last-resort ML-KEM-1024 prekey: Sig(IK, EncodeKEM(pk), Z), lastResort = true. */
export async function generateLastResortKemPreKey(identity: Identity, id: number): Promise<KemPreKey> {
    requireKeyIdValue(id, 'id');
    const kem = new MlKem1024();
    const [publicKey, privateKey] = await kem.generateKeyPair();
    const signature = xeddsa_sign(identity.privateKey, encodeKEM(publicKey), getRandomBytes(64));
    return {
        id,
        publicKey,
        privateKey,
        signature,
        lastResort: true,
        createdAt: Date.now(),
    };
}

/** Generates `count` unsigned one-time EC prekeys, ids startId..startId+count-1. */
export function generateOneTimePreKeys(startId: number, count: number): OneTimePreKey[] {
    requireKeyIdValue(startId, 'startId');
    if (!Number.isInteger(count) || count < 0 || startId + count - 1 > 0xFFFFFFFF) {
        throw new InvalidSerializedStateError('Invalid count');
    }
    const keys: OneTimePreKey[] = [];
    for (let i = 0; i < count; i++) {
        const kp = generateX25519KeyPair();
        keys.push({id: startId + i, publicKey: kp.publicKey, privateKey: kp.privateKey});
    }
    return keys;
}

/** Generates `count` signed one-time ML-KEM-1024 prekeys (lastResort = false). */
export async function generateOneTimeKemPreKeys(
    identity: Identity,
    startId: number,
    count: number
): Promise<KemPreKey[]> {
    requireKeyIdValue(startId, 'startId');
    if (!Number.isInteger(count) || count < 0 || startId + count - 1 > 0xFFFFFFFF) {
        throw new InvalidSerializedStateError('Invalid count');
    }
    const kem = new MlKem1024();
    const keys: KemPreKey[] = [];
    for (let i = 0; i < count; i++) {
        const [publicKey, privateKey] = await kem.generateKeyPair();
        const signature = xeddsa_sign(identity.privateKey, encodeKEM(publicKey), getRandomBytes(64));
        keys.push({id: startId + i, publicKey, privateKey, signature, lastResort: false, createdAt: Date.now()});
    }
    return keys;
}

/** Builds the PublicKeyUpload DTO sent to the backend (PUT /api/v1/keys). */
export function toPublicUpload(
    identity: Identity,
    signedPreKey: SignedPreKey,
    lastResortKem: KemPreKey,
    oneTimePreKeys: OneTimePreKey[],
    oneTimeKemPreKeys: KemPreKey[]
): PublicKeyUpload {
    return {
        identityKey: toBase64(encodeEC(identity.publicKey)),
        signedPreKey: {
            id: signedPreKey.id,
            publicKey: toBase64(encodeEC(signedPreKey.publicKey)),
            signature: toBase64(signedPreKey.signature),
        },
        kemPreKey: {
            id: lastResortKem.id,
            publicKey: toBase64(encodeKEM(lastResortKem.publicKey)),
            signature: toBase64(lastResortKem.signature),
            lastResort: true,
        },
        oneTimePreKeys: oneTimePreKeys.map(k => ({id: k.id, publicKey: toBase64(encodeEC(k.publicKey))})),
        oneTimeKemPreKeys: oneTimeKemPreKeys.map(k => ({
            id: k.id,
            publicKey: toBase64(encodeKEM(k.publicKey)),
            signature: toBase64(k.signature),
        })),
    };
}

// ---------------------------------------------------------------------------
// Handshake (§5.2)
// ---------------------------------------------------------------------------

interface DecodedBundle {
    identityKey: Uint8Array;      // raw u, 32 B
    signedPreKey: {id: number; publicKey: Uint8Array; signature: Uint8Array};
    kemPreKey: {id: number; publicKey: Uint8Array; signature: Uint8Array; lastResort: boolean};
    oneTimePreKey?: {id: number; publicKey: Uint8Array};
}

/** Strictly decodes and validates a wire PreKeyBundle. */
function decodeBundle(bundle: PreKeyBundle): DecodedBundle {
    if (bundle === null || typeof bundle !== 'object') {
        throw new InvalidSerializedStateError('Malformed bundle');
    }
    const encIdentity = decodePrefixed(bundle.identityKey, ENCODE_EC_PREFIX, ENCODE_EC_LENGTH, 'identityKey');

    if (bundle.signedPreKey === null || typeof bundle.signedPreKey !== 'object') {
        throw new InvalidSerializedStateError('Malformed bundle');
    }
    const spk = {
        id: requireKeyId(bundle.signedPreKey.id, 'signedPreKey.id'),
        publicKey: decodePrefixed(bundle.signedPreKey.publicKey, ENCODE_EC_PREFIX, ENCODE_EC_LENGTH, 'signedPreKey.publicKey'),
        signature: fromBase64Strict(bundle.signedPreKey.signature, SIGNATURE_LENGTH, 'signedPreKey.signature'),
    };

    if (bundle.kemPreKey === null || typeof bundle.kemPreKey !== 'object'
        || typeof bundle.kemPreKey.lastResort !== 'boolean') {
        throw new InvalidSerializedStateError('Malformed bundle');
    }
    const kem = {
        id: requireKeyId(bundle.kemPreKey.id, 'kemPreKey.id'),
        publicKey: decodePrefixed(bundle.kemPreKey.publicKey, ENCODE_KEM_PREFIX, ENCODE_KEM_LENGTH, 'kemPreKey.publicKey'),
        signature: fromBase64Strict(bundle.kemPreKey.signature, SIGNATURE_LENGTH, 'kemPreKey.signature'),
        lastResort: bundle.kemPreKey.lastResort,
    };

    let opk: DecodedBundle['oneTimePreKey'];
    if (bundle.oneTimePreKey !== undefined && bundle.oneTimePreKey !== null) {
        if (typeof bundle.oneTimePreKey !== 'object') {
            throw new InvalidSerializedStateError('Malformed bundle');
        }
        opk = {
            id: requireKeyId(bundle.oneTimePreKey.id, 'oneTimePreKey.id'),
            publicKey: decodePrefixed(bundle.oneTimePreKey.publicKey, ENCODE_EC_PREFIX, ENCODE_EC_LENGTH, 'oneTimePreKey.publicKey'),
        };
    }

    return {identityKey: encIdentity, signedPreKey: spk, kemPreKey: kem, oneTimePreKey: opk};
}

/** Decodes a base64 field that must have an exact length and a type prefix byte. */
function decodePrefixed(b64: unknown, prefix: number, totalLength: number, field: string): Uint8Array {
    if (typeof b64 !== 'string') {
        throw new InvalidSerializedStateError(`Missing field ${field}`);
    }
    const bytes = fromBase64Strict(b64, totalLength, field);
    if (bytes[0] !== prefix) {
        throw new InvalidSerializedStateError(`Invalid prefix in field ${field}`);
    }
    return bytes.slice(1);
}

async function deriveRatchetInit(
    ss: Uint8Array, dhPairs: ReadonlyArray<readonly [Uint8Array, Uint8Array]>
): Promise<[Uint8Array, Uint8Array, Uint8Array]> {
    const ikm = new Uint8Array(32 + 32 * dhPairs.length + ss.length);
    ikm.set(FF_PREFIX_32);
    let sk: Uint8Array | undefined;
    let drInit: Uint8Array | undefined;
    try {
        for (let i = 0; i < dhPairs.length; i++) {
            const dh = await deriveSharedSecret(...dhPairs[i]);
            ikm.set(dh, 32 + 32 * i);
            dh.fill(0);
        }
        ikm.set(ss, 32 + 32 * dhPairs.length);
        sk = hkdf(sha512, ikm, ZERO_SALT_64, TEXT_ENCODER.encode(PQXDH_INFO), 32);
        drInit = hkdf(sha512, sk, ZERO_SALT_64, TEXT_ENCODER.encode(DR_INIT_INFO), 96);
        return [drInit.slice(0, 32), drInit.slice(32, 64), drInit.slice(64, 96)];
    } finally {
        ss.fill(0);
        ikm.fill(0);
        sk?.fill(0);
        drInit?.fill(0);
    }
}

/**
 * PQXDH initiator (Alice). Verifies the bundle signatures, performs the DHs and
 * the KEM encapsulation, derives SK/RK/header keys, initialises her ratchet and
 * encrypts firstPlaintext.
 *
 * @returns session (with pendingPreKey set) and the InitialMessage to send
 * @throws InvalidSerializedStateError on malformed bundle fields
 * @throws InvalidSignatureError when a bundle signature does not verify
 */
export async function pqxdhInitiate(
    identity: Identity,
    bundle: PreKeyBundle,
    firstPlaintext: Uint8Array
): Promise<{session: Session; initialMessage: InitialMessage}> {
    const decoded = decodeBundle(bundle);
    const IKB = decoded.identityKey;
    const SPKB = decoded.signedPreKey.publicKey;
    const PQPKB = decoded.kemPreKey.publicKey;

    // Verify SPK signature: xeddsa_verify(IKB, EncodeEC(SPKB), sig)
    if (!xeddsa_verify(IKB, encodeEC(SPKB), decoded.signedPreKey.signature)) {
        throw new InvalidSignatureError();
    }
    // Verify KEM signature: xeddsa_verify(IKB, EncodeKEM(PQPKB), sig)
    if (!xeddsa_verify(IKB, encodeKEM(PQPKB), decoded.kemPreKey.signature)) {
        throw new InvalidSignatureError();
    }

    const EK = generateX25519KeyPair();
    const opk = decoded.oneTimePreKey;
    const dhPairs: [Uint8Array, Uint8Array][] = [
        [identity.privateKey, SPKB], [EK.privateKey, IKB], [EK.privateKey, SPKB],
    ];
    if (opk) dhPairs.push([EK.privateKey, opk.publicKey]);
    let CT: Uint8Array;
    let init: [Uint8Array, Uint8Array, Uint8Array];
    try {
        const [ciphertext, ss] = await new MlKem1024().encap(PQPKB);
        CT = ciphertext;
        init = await deriveRatchetInit(ss, dhPairs);
    } finally {
        EK.privateKey.fill(0);
    }
    const [RK, HKA, NHKB] = init;

    // AD = EncodeEC(IKA) || EncodeEC(IKB)
    const ad = concatenateUint8Arrays([encodeEC(identity.publicKey), encodeEC(IKB)]);

    // RatchetInitAliceHE(RK, DHr = SPKB, HKs = HKA, NHKr = NHKB); DHs generated internally
    const state = await DR_Init_HE({
        role: 'alice',
        rootKey: RK,
        theirRatchetPublicKey: SPKB,
        headerKey: HKA,
        nextReceivingHeaderKey: NHKB,
    });

    let session: Session = {
        version: 1,
        ad,
        remoteIdentityKey: IKB,
        state,
        pendingPreKey: {
            identityKey: identity.publicKey,
            ephemeralKey: EK.publicKey,
            kemCiphertext: CT,
            signedPreKeyId: decoded.signedPreKey.id,
            kemPreKeyId: decoded.kemPreKey.id,
            ...(opk ? {oneTimePreKeyId: opk.id} : {}),
        },
    };

    // Encrypt the first plaintext
    const [ratchetMessage, newState] = await ratchetEncryptHE(state, firstPlaintext, ad);
    session = {...session, state: newState};

    const initialMessage: InitialMessage = {
        version: 1,
        identityKey: identity.publicKey,
        ephemeralKey: EK.publicKey,
        kemCiphertext: CT,
        signedPreKeyId: decoded.signedPreKey.id,
        kemPreKeyId: decoded.kemPreKey.id,
        ...(opk ? {oneTimePreKeyId: opk.id} : {}),
        message: ratchetMessage,
    };

    return {session, initialMessage};
}

/**
 * PQXDH responder (Bob). Decapsulates, derives the same secrets, initialises
 * Bob's ratchet (DHs = SPKB) and decrypts the embedded RatchetMessage.
 * On any failure throws and returns nothing.
 *
 * @returns the new session, the first plaintext and the ids of consumed
 *          one-time keys the app MUST delete (last-resort KEM is never listed)
 * @throws DecryptionFailedError on key-id mismatch, decap or decrypt failure
 */
export async function pqxdhRespond(
    identity: Identity,
    keys: ResponderKeys,
    initialMessage: InitialMessage
): Promise<{
    session: Session;
    plaintext: Uint8Array;
    usedOneTimePreKeyId?: number;
    usedOneTimeKemPreKeyId?: number;
}> {
    if (initialMessage === null || typeof initialMessage !== 'object'
        || initialMessage.version !== 1
        || !(initialMessage.identityKey instanceof Uint8Array) || initialMessage.identityKey.length !== 32
        || !(initialMessage.ephemeralKey instanceof Uint8Array) || initialMessage.ephemeralKey.length !== 32
        || !(initialMessage.kemCiphertext instanceof Uint8Array) || initialMessage.kemCiphertext.length !== MLKEM_CIPHERTEXT_LENGTH
        || !Number.isInteger(initialMessage.signedPreKeyId)
        || !Number.isInteger(initialMessage.kemPreKeyId)
        || initialMessage.message === null || typeof initialMessage.message !== 'object') {
        throw new DecryptionFailedError();
    }

    // The supplied keys must be the ones the message references
    if (keys.signedPreKey.id !== initialMessage.signedPreKeyId
        || keys.kemPreKey.id !== initialMessage.kemPreKeyId) {
        throw new DecryptionFailedError();
    }
    const opk = keys.oneTimePreKey;
    if (opk?.id !== initialMessage.oneTimePreKeyId) {
        throw new DecryptionFailedError();
    }

    const IKA = initialMessage.identityKey;
    const EKA = initialMessage.ephemeralKey;
    const kem = new MlKem1024();

    try {
        const dhPairs: [Uint8Array, Uint8Array][] = [
            [keys.signedPreKey.privateKey, IKA], [identity.privateKey, EKA], [keys.signedPreKey.privateKey, EKA],
        ];
        if (opk) dhPairs.push([opk.privateKey, EKA]);
        const ss = await kem.decap(initialMessage.kemCiphertext, keys.kemPreKey.privateKey);
        const [RK, HKA, NHKB] = await deriveRatchetInit(ss, dhPairs);

        const ad = concatenateUint8Arrays([encodeEC(IKA), encodeEC(identity.publicKey)]);

        // RatchetInitBobHE(RK, DHs = SPKB, NHKs = NHKB, NHKr = HKA)
        const state = await DR_Init_HE({
            role: 'bob',
            rootKey: RK,
            ourRatchetKeyPair: {
                publicKey: keys.signedPreKey.publicKey,
                privateKey: keys.signedPreKey.privateKey,
            },
            nextSendingHeaderKey: NHKB,
            nextReceivingHeaderKey: HKA,
        });

        const session: Session = {
            version: 1,
            ad,
            remoteIdentityKey: IKA,
            state,
            pendingPreKey: null,
        };

        const [plaintext, newState] = await ratchetDecryptHE(state, initialMessage.message, ad);

        return {
            session: {...session, state: newState},
            plaintext,
            ...(opk ? {usedOneTimePreKeyId: opk.id} : {}),
            ...(keys.kemPreKey.lastResort === false ? {usedOneTimeKemPreKeyId: keys.kemPreKey.id} : {}),
        };
    } catch (e) {
        if (e instanceof DecryptionFailedError) {
            throw e;
        }
        throw new DecryptionFailedError();
    }
}

// ---------------------------------------------------------------------------
// Messaging (§5.3)
// ---------------------------------------------------------------------------

/** Type guard for InitialMessage. */
export function isInitialMessage(msg: RatchetMessage | InitialMessage): msg is InitialMessage {
    return (msg as InitialMessage).version === 1
        && (msg as InitialMessage).kemCiphertext instanceof Uint8Array
        && (msg as InitialMessage).message !== undefined;
}

/** Message kind for envelope typing. */
export function messageType(msg: RatchetMessage | InitialMessage): 'INITIAL' | 'RATCHET' {
    return isInitialMessage(msg) ? 'INITIAL' : 'RATCHET';
}

/**
 * Encrypts a message in an established session.
 * While session.pendingPreKey is set (Alice, before the first reply) the result
 * is an InitialMessage carrying the PQXDH fields; afterwards a RatchetMessage.
 *
 * @throws SessionNotReadyError when the session cannot send yet
 */
export async function encrypt(
    session: Session,
    plaintext: Uint8Array
): Promise<{message: RatchetMessage | InitialMessage; session: Session}> {
    const [ratchetMessage, newState] = await ratchetEncryptHE(session.state, plaintext, session.ad);
    const newSession: Session = {...session, state: newState};

    if (session.pendingPreKey) {
        const p = session.pendingPreKey;
        const initialMessage: InitialMessage = {
            version: 1,
            identityKey: p.identityKey,
            ephemeralKey: p.ephemeralKey,
            kemCiphertext: p.kemCiphertext,
            signedPreKeyId: p.signedPreKeyId,
            kemPreKeyId: p.kemPreKeyId,
            ...(p.oneTimePreKeyId !== undefined ? {oneTimePreKeyId: p.oneTimePreKeyId} : {}),
            message: ratchetMessage,
        };
        return {message: initialMessage, session: newSession};
    }
    return {message: ratchetMessage, session: newSession};
}

/**
 * Decrypts a RatchetMessage or (for an existing session) an InitialMessage.
 * The app calls pqxdhRespond when it has no session for the peer, otherwise
 * this function. On a successful decrypt the session's pendingPreKey is cleared
 * (Alice stops attaching PQXDH fields once Bob has replied).
 *
 * @throws DecryptionFailedError on any failure; the input session is not mutated
 */
export async function decrypt(
    session: Session,
    msg: RatchetMessage | InitialMessage
): Promise<{plaintext: Uint8Array; session: Session}> {
    let ratchetMessage: RatchetMessage;
    if (isInitialMessage(msg)) {
        if (!(session.remoteIdentityKey instanceof Uint8Array)
            || msg.identityKey.length !== session.remoteIdentityKey.length
            || !constantTimeEquals(msg.identityKey, session.remoteIdentityKey)) {
            throw new DecryptionFailedError();
        }
        ratchetMessage = msg.message;
    } else {
        ratchetMessage = msg;
    }

    const [plaintext, newState] = await ratchetDecryptHE(session.state, ratchetMessage, session.ad);
    const newSession: Session = {...session, state: newState, pendingPreKey: null};
    return {plaintext, session: newSession};
}

function constantTimeEquals(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) {
        return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
}

// ---------------------------------------------------------------------------
// Auth + fingerprint helpers
// ---------------------------------------------------------------------------

/**
 * Creates the XEdDSA-signed JWT used for API authentication; must match the
 * backend JWTService exactly.
 * token = b64url(header) + "." + b64url(payload) + "." + hex(XEdDSA(signingInput))
 * where signingInput is the ASCII bytes of "b64url(header).b64url(payload)".
 * base64url is unpadded; the signature is 128 lowercase hex chars.
 */
export function createAuthToken(
    identity: Identity,
    userId: string,
    nowSeconds: number = Math.floor(Date.now() / 1000),
    ttlSeconds: number = 3600
): string {
    if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > AUTH_TOKEN_MAX_TTL_SECONDS) {
        throw new InvalidSerializedStateError('Invalid ttl');
    }
    const header = toBase64Url(TEXT_ENCODER.encode('{"alg":"XEdDSA","typ":"JWT"}'));
    const payload = toBase64Url(TEXT_ENCODER.encode(
        `{"sub":${JSON.stringify(userId)},"iat":${nowSeconds},"exp":${nowSeconds + ttlSeconds}}`
    ));
    const signingInput = `${header}.${payload}`;
    const signature = xeddsa_sign(identity.privateKey, stringToUint8Array(signingInput), getRandomBytes(64));
    return `${signingInput}.${toHex(signature)}`;
}

/**
 * Safety-number style fingerprint of an identity public key:
 * SHA-512(EncodeEC(pk)) first 30 bytes as hex, grouped in 5-char blocks.
 */
export function fingerprint(identityPublicKey: Uint8Array): string {
    const digest = sha512(encodeEC(identityPublicKey));
    const hex = toHex(digest.slice(0, 30));
    const groups: string[] = [];
    for (let i = 0; i < hex.length; i += 5) {
        groups.push(hex.substring(i, i + 5));
    }
    return groups.join(' ');
}

interface ValidatedPartyInput {
    idBytes: Uint8Array;
    encodedPk: Uint8Array;
}

function validatePartyInput(id: string, identityPublicKey: Uint8Array): ValidatedPartyInput {
    if (typeof id !== 'string') {
        throw new InvalidSerializedStateError('Invalid party identifier');
    }
    return {
        idBytes: TEXT_ENCODER.encode(id),
        encodedPk: encodeEC(identityPublicKey),
    };
}

function computePartyDigest(party: ValidatedPartyInput): Uint8Array {
    const {idBytes, encodedPk} = party;
    const init = new Uint8Array(2 + encodedPk.length + idBytes.length);
    init[0] = (SAFETY_NUMBER_VERSION >> 8) & 0xff;
    init[1] = SAFETY_NUMBER_VERSION & 0xff;
    init.set(encodedPk, 2);
    init.set(idBytes, 2 + encodedPk.length);

    let digest = sha512(init);

    const iterBuf = new Uint8Array(digest.length + encodedPk.length);
    iterBuf.set(encodedPk, digest.length);
    for (let i = 1; i < SAFETY_NUMBER_ITERATIONS; i++) {
        iterBuf.set(digest, 0);
        digest = sha512(iterBuf);
    }
    return digest;
}

function encodeSafetyNumberHalf(digest: Uint8Array): string {
    const blocks: string[] = [];
    for (let offset = 0; offset < 30; offset += 5) {
        const chunk =
            digest[offset] * 0x100000000 +
            digest[offset + 1] * 0x1000000 +
            digest[offset + 2] * 0x10000 +
            digest[offset + 3] * 0x100 +
            digest[offset + 4];
        blocks.push((chunk % 100000).toString().padStart(5, '0'));
    }
    return blocks.join(' ');
}

/**
 * Signal Numeric Fingerprint v0 symmetric safety number (12x5 decimal digits):
 * 5200 iterations of SHA-512 per party over u16be(0) || EncodeEC(pk) || UTF8(id),
 * six 5-byte big-endian unsigned chunks mod 100000 zero-padded to 5 digits,
 * lexicographically sorted (min + max) into 12 space-separated 5-digit blocks.
 */
export function safetyNumber(
    localId: string,
    localIdentityPublicKey: Uint8Array,
    remoteId: string,
    remoteIdentityPublicKey: Uint8Array
): string {
    const local = validatePartyInput(localId, localIdentityPublicKey);
    const remote = validatePartyInput(remoteId, remoteIdentityPublicKey);
    const localHalf = encodeSafetyNumberHalf(computePartyDigest(local));
    const remoteHalf = encodeSafetyNumberHalf(computePartyDigest(remote));
    return localHalf <= remoteHalf ? `${localHalf} ${remoteHalf}` : `${remoteHalf} ${localHalf}`;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
    const len = Math.min(a.length, b.length);
    for (let i = 0; i < len; i++) {
        if (a[i] !== b[i]) {
            return a[i] - b[i];
        }
    }
    return a.length - b.length;
}

function sortedPartyHashes32(
    local: ValidatedPartyInput,
    remote: ValidatedPartyInput
): [Uint8Array, Uint8Array] {
    const localHash = computePartyDigest(local).slice(0, SAFETY_NUMBER_QR_HASH_LENGTH);
    const remoteHash = computePartyDigest(remote).slice(0, SAFETY_NUMBER_QR_HASH_LENGTH);
    return compareBytes(localHash, remoteHash) <= 0 ? [localHash, remoteHash] : [remoteHash, localHash];
}

/**
 * Compact versioned QR URI encoding the sorted 32-byte party digests:
 * "D5:sn:1:<b64url(hashA32)>:<b64url(hashB32)>"
 * Contains zero plaintext usernames or user IDs.
 */
export function safetyNumberQr(
    localId: string,
    localIdentityPublicKey: Uint8Array,
    remoteId: string,
    remoteIdentityPublicKey: Uint8Array
): string {
    const local = validatePartyInput(localId, localIdentityPublicKey);
    const remote = validatePartyInput(remoteId, remoteIdentityPublicKey);
    const [hashA, hashB] = sortedPartyHashes32(local, remote);
    return `${SAFETY_NUMBER_QR_PREFIX}${toBase64Url(hashA)}:${toBase64Url(hashB)}`;
}

function decodeStrictBase64Url32(segment: string): Uint8Array | null {
    if (!B64URL_HASH32_RE.test(segment)) {
        return null;
    }
    const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '=';
    try {
        return fromBase64Strict(padded, SAFETY_NUMBER_QR_HASH_LENGTH, 'safetyNumberQr');
    } catch {
        return null;
    }
}

/**
 * Verifies a scanned safety number QR URI ("D5:sn:1:<b64url(hashA32)>:<b64url(hashB32)>")
 * against the local and remote party identities using constant-time byte comparison.
 */
export function verifySafetyNumberQr(
    scanned: string,
    localId: string,
    localIdentityPublicKey: Uint8Array,
    remoteId: string,
    remoteIdentityPublicKey: Uint8Array
): SafetyNumberQrResult {
    const local = validatePartyInput(localId, localIdentityPublicKey);
    const remote = validatePartyInput(remoteId, remoteIdentityPublicKey);

    if (
        typeof scanned !== 'string'
        || scanned.length !== SAFETY_NUMBER_QR_LENGTH
        || !scanned.startsWith(SAFETY_NUMBER_QR_PREFIX)
    ) {
        return 'invalid';
    }
    const sepIndex = SAFETY_NUMBER_QR_PREFIX.length + SAFETY_NUMBER_QR_SEGMENT_LENGTH;
    if (scanned.charCodeAt(sepIndex) !== 0x3A /* ':' */) {
        return 'invalid';
    }
    const scannedA = decodeStrictBase64Url32(
        scanned.substring(SAFETY_NUMBER_QR_PREFIX.length, sepIndex)
    );
    const scannedB = decodeStrictBase64Url32(scanned.substring(sepIndex + 1));
    if (scannedA === null || scannedB === null) {
        return 'invalid';
    }

    const [expectedA, expectedB] = sortedPartyHashes32(local, remote);
    const expected = concatenateUint8Arrays([expectedA, expectedB]);
    const received = concatenateUint8Arrays([scannedA, scannedB]);
    return constantTimeEquals(received, expected) ? 'match' : 'mismatch';
}
