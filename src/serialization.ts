/**
 * Versioned, strictly validated serialization for secure storage and the wire.
 * Format: JSON { "v": 1, "type": "...", ...fields } with bytes as standard
 * padded base64. Deserialization validates every field; no guessing.
 */

import {
    Identity,
    SignedPreKey,
    KemPreKey,
    OneTimePreKey,
    Session,
    PendingPreKey,
    RatchetMessage,
    InitialMessage,
} from './types.js';
import {InvalidSerializedStateError} from './errors.js';
import {toBase64, fromBase64Strict, requireKeyId} from './encoding.js';
import {DRState, SkippedMessageKey} from './double-ratchet/DR_Interfaces.js';
import {MAX_SKIPPED_TOTAL} from './double-ratchet/DR_Ratchet_HE.js';
import {ENCRYPTED_HEADER_LENGTH} from './double-ratchet/HeaderEncryption.js';
import {
    ENCODE_EC_LENGTH,
    ENCODE_EC_PREFIX,
    MLKEM_PUBLIC_KEY_LENGTH,
    MLKEM_PRIVATE_KEY_LENGTH,
    MLKEM_CIPHERTEXT_LENGTH,
    SIGNATURE_LENGTH,
    CURVE_KEY_LENGTH,
    AD_LENGTH,
} from './protocol.js';

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

// ---------------------------------------------------------------------------
// Internal validation helpers (no values in error messages)
// ---------------------------------------------------------------------------

function fail(field: string): never {
    throw new InvalidSerializedStateError(`Invalid field ${field}`);
}

function parseJson(str: string, expectedType: string): Record<string, unknown> {
    if (typeof str !== 'string') {
        fail('document');
    }
    let obj: unknown;
    try {
        obj = JSON.parse(str);
    } catch {
        fail('document');
    }
    if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
        fail('document');
    }
    const rec = obj as Record<string, unknown>;
    if (rec.v !== 1) {
        fail('v');
    }
    if (rec.type !== expectedType) {
        fail('type');
    }
    return rec;
}

function reqBytes(rec: Record<string, unknown>, field: string, length: number): Uint8Array {
    const v = rec[field];
    if (typeof v !== 'string') {
        fail(field);
    }
    return fromBase64Strict(v as string, length, field);
}

function nullableBytes(rec: Record<string, unknown>, field: string, length: number): Uint8Array | null {
    const v = rec[field];
    if (v === null) {
        return null;
    }
    return reqBytes(rec, field, length);
}

function reqUint(rec: Record<string, unknown>, field: string): number {
    const v = rec[field];
    if (!Number.isInteger(v) || (v as number) < 0 || !Number.isSafeInteger(v)) {
        fail(field);
    }
    return v as number;
}

function reqBool(rec: Record<string, unknown>, field: string): boolean {
    const v = rec[field];
    if (typeof v !== 'boolean') {
        fail(field);
    }
    return v;
}

function reqObj(rec: Record<string, unknown>, field: string): Record<string, unknown> {
    const v = rec[field];
    if (v === null || typeof v !== 'object' || Array.isArray(v)) {
        fail(field);
    }
    return v as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

export function serializeIdentity(identity: Identity): string {
    return JSON.stringify({
        v: 1,
        type: 'identity',
        publicKey: toBase64(identity.publicKey),
        privateKey: toBase64(identity.privateKey),
    });
}

export function deserializeIdentity(str: string): Identity {
    const rec = parseJson(str, 'identity');
    return {
        publicKey: reqBytes(rec, 'publicKey', CURVE_KEY_LENGTH),
        privateKey: reqBytes(rec, 'privateKey', CURVE_KEY_LENGTH),
    };
}

export function serializeSignedPreKey(key: SignedPreKey): string {
    return JSON.stringify({
        v: 1,
        type: 'signed-prekey',
        id: key.id,
        publicKey: toBase64(key.publicKey),
        privateKey: toBase64(key.privateKey),
        signature: toBase64(key.signature),
        createdAt: key.createdAt,
    });
}

export function deserializeSignedPreKey(str: string): SignedPreKey {
    const rec = parseJson(str, 'signed-prekey');
    return {
        id: requireKeyId(rec.id, 'id'),
        publicKey: reqBytes(rec, 'publicKey', CURVE_KEY_LENGTH),
        privateKey: reqBytes(rec, 'privateKey', CURVE_KEY_LENGTH),
        signature: reqBytes(rec, 'signature', SIGNATURE_LENGTH),
        createdAt: reqUint(rec, 'createdAt'),
    };
}

export function serializeKemPreKey(key: KemPreKey): string {
    return JSON.stringify({
        v: 1,
        type: 'kem-prekey',
        id: key.id,
        publicKey: toBase64(key.publicKey),
        privateKey: toBase64(key.privateKey),
        signature: toBase64(key.signature),
        lastResort: key.lastResort,
        createdAt: key.createdAt,
    });
}

export function deserializeKemPreKey(str: string): KemPreKey {
    const rec = parseJson(str, 'kem-prekey');
    return {
        id: requireKeyId(rec.id, 'id'),
        publicKey: reqBytes(rec, 'publicKey', MLKEM_PUBLIC_KEY_LENGTH),
        privateKey: reqBytes(rec, 'privateKey', MLKEM_PRIVATE_KEY_LENGTH),
        signature: reqBytes(rec, 'signature', SIGNATURE_LENGTH),
        lastResort: reqBool(rec, 'lastResort'),
        createdAt: reqUint(rec, 'createdAt'),
    };
}

export function serializeOneTimePreKey(key: OneTimePreKey): string {
    return JSON.stringify({
        v: 1,
        type: 'one-time-prekey',
        id: key.id,
        publicKey: toBase64(key.publicKey),
        privateKey: toBase64(key.privateKey),
    });
}

export function deserializeOneTimePreKey(str: string): OneTimePreKey {
    const rec = parseJson(str, 'one-time-prekey');
    return {
        id: requireKeyId(rec.id, 'id'),
        publicKey: reqBytes(rec, 'publicKey', CURVE_KEY_LENGTH),
        privateKey: reqBytes(rec, 'privateKey', CURVE_KEY_LENGTH),
    };
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

export function serializeSession(session: Session): string {
    const s = session.state;
    return JSON.stringify({
        v: 1,
        type: 'session',
        ad: toBase64(session.ad),
        remoteIdentityKey: toBase64(session.remoteIdentityKey),
        pendingPreKey: serializePendingPreKey(session.pendingPreKey),
        state: {
            rootKey: toBase64(s.rootKey),
            sendingChainKey: s.sendingChainKey ? toBase64(s.sendingChainKey) : null,
            receivingChainKey: s.receivingChainKey ? toBase64(s.receivingChainKey) : null,
            ourEphemeralKeyPair: {
                publicKey: toBase64(s.ourEphemeralKeyPair.publicKey),
                privateKey: toBase64(s.ourEphemeralKeyPair.privateKey),
            },
            theirEphemeralPublicKey: toBase64(s.theirEphemeralPublicKey),
            messageNumbers: {
                sending: s.messageNumbers.sending,
                receiving: s.messageNumbers.receiving,
            },
            pn: s.pn,
            headerKeys: {
                sendingHeaderKey: s.HeaderKeys.sendingHeaderKey ? toBase64(s.HeaderKeys.sendingHeaderKey) : null,
                sendingNextHeaderKey: s.HeaderKeys.sendingNextHeaderKey ? toBase64(s.HeaderKeys.sendingNextHeaderKey) : null,
                receivingHeaderKey: s.HeaderKeys.receivingHeaderKey ? toBase64(s.HeaderKeys.receivingHeaderKey) : null,
                receivingNextHeaderKey: s.HeaderKeys.receivingNextHeaderKey ? toBase64(s.HeaderKeys.receivingNextHeaderKey) : null,
            },
            // Map preserved as ordered array so insertion order survives a round trip
            skippedMessageKeys: Array.from(s.skippedMessageKeys.entries()).map(([keyId, k]) => ({
                hk: toBase64(k.headerKey),
                n: skippedNFromKeyId(keyId),
                mk: toBase64(k.messageKey),
                ts: k.timestamp,
            })),
        },
    });
}

function serializePendingPreKey(p: PendingPreKey | null): Record<string, unknown> | null {
    if (!p) {
        return null;
    }
    return {
        identityKey: toBase64(p.identityKey),
        ephemeralKey: toBase64(p.ephemeralKey),
        kemCiphertext: toBase64(p.kemCiphertext),
        signedPreKeyId: p.signedPreKeyId,
        kemPreKeyId: p.kemPreKeyId,
        oneTimePreKeyId: p.oneTimePreKeyId ?? null,
    };
}

function skippedNFromKeyId(keyId: string): number {
    return parseInt(keyId.substring(keyId.lastIndexOf(':') + 1), 10);
}

export function deserializeSession(str: string): Session {
    const rec = parseJson(str, 'session');
    const st = reqObj(rec, 'state');

    const kp = reqObj(st, 'ourEphemeralKeyPair');
    const mn = reqObj(st, 'messageNumbers');
    const hk = reqObj(st, 'headerKeys');

    const skippedRaw = st.skippedMessageKeys;
    if (!Array.isArray(skippedRaw) || skippedRaw.length > MAX_SKIPPED_TOTAL) {
        fail('skippedMessageKeys');
    }
    const skippedMessageKeys = new Map<string, SkippedMessageKey>();
    for (const entry of skippedRaw) {
        if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
            fail('skippedMessageKeys');
        }
        const e = entry as Record<string, unknown>;
        const headerKey = reqBytes(e, 'hk', CURVE_KEY_LENGTH);
        const n = reqUint(e, 'n');
        const messageKey = reqBytes(e, 'mk', CURVE_KEY_LENGTH);
        const timestamp = reqUint(e, 'ts');
        const id = `${toBase64(headerKey)}:${n}`;
        if (skippedMessageKeys.has(id)) {
            fail('skippedMessageKeys');
        }
        skippedMessageKeys.set(id, {headerKey, messageKey, timestamp});
    }

    let pendingPreKey: PendingPreKey | null = null;
    if (rec.pendingPreKey !== null) {
        const p = reqObj(rec, 'pendingPreKey');
        pendingPreKey = {
            identityKey: reqBytes(p, 'identityKey', CURVE_KEY_LENGTH),
            ephemeralKey: reqBytes(p, 'ephemeralKey', CURVE_KEY_LENGTH),
            kemCiphertext: reqBytes(p, 'kemCiphertext', MLKEM_CIPHERTEXT_LENGTH),
            signedPreKeyId: requireKeyId(p.signedPreKeyId, 'signedPreKeyId'),
            kemPreKeyId: requireKeyId(p.kemPreKeyId, 'kemPreKeyId'),
            ...(p.oneTimePreKeyId !== null && p.oneTimePreKeyId !== undefined
                ? {oneTimePreKeyId: requireKeyId(p.oneTimePreKeyId, 'oneTimePreKeyId')}
                : {}),
        };
    }

    const state: DRState = {
        rootKey: reqBytes(st, 'rootKey', CURVE_KEY_LENGTH),
        sendingChainKey: nullableBytes(st, 'sendingChainKey', CURVE_KEY_LENGTH),
        receivingChainKey: nullableBytes(st, 'receivingChainKey', CURVE_KEY_LENGTH),
        ourEphemeralKeyPair: {
            publicKey: reqBytes(kp, 'publicKey', CURVE_KEY_LENGTH),
            privateKey: reqBytes(kp, 'privateKey', CURVE_KEY_LENGTH),
        },
        theirEphemeralPublicKey: reqBytes(st, 'theirEphemeralPublicKey', CURVE_KEY_LENGTH),
        messageNumbers: {
            sending: reqUint(mn, 'sending'),
            receiving: reqUint(mn, 'receiving'),
        },
        pn: reqUint(st, 'pn'),
        skippedMessageKeys,
        HeaderKeys: {
            sendingHeaderKey: nullableBytes(hk, 'sendingHeaderKey', CURVE_KEY_LENGTH),
            sendingNextHeaderKey: nullableBytes(hk, 'sendingNextHeaderKey', CURVE_KEY_LENGTH),
            receivingHeaderKey: nullableBytes(hk, 'receivingHeaderKey', CURVE_KEY_LENGTH),
            receivingNextHeaderKey: nullableBytes(hk, 'receivingNextHeaderKey', CURVE_KEY_LENGTH),
        },
    };

    return {
        version: 1,
        ad: reqBytes(rec, 'ad', AD_LENGTH),
        remoteIdentityKey: reqBytes(rec, 'remoteIdentityKey', CURVE_KEY_LENGTH),
        pendingPreKey,
        state,
    };
}

// ---------------------------------------------------------------------------
// Messages (envelope content, §7.4)
// ---------------------------------------------------------------------------

/** Serializes a message for the envelope `content` field: base64(UTF-8(JSON)). */
export function serializeMessage(msg: RatchetMessage | InitialMessage): string {
    let json: string;
    if (isInitialMessageShape(msg)) {
        json = JSON.stringify({
            v: 1,
            type: 'initial-message',
            identityKey: toBase64(msg.identityKey),
            ephemeralKey: toBase64(msg.ephemeralKey),
            kemCiphertext: toBase64(msg.kemCiphertext),
            signedPreKeyId: msg.signedPreKeyId,
            kemPreKeyId: msg.kemPreKeyId,
            oneTimePreKeyId: msg.oneTimePreKeyId ?? null,
            message: {
                header: toBase64(msg.message.header),
                ciphertext: toBase64(msg.message.ciphertext),
            },
        });
    } else {
        json = JSON.stringify({
            v: 1,
            type: 'ratchet-message',
            header: toBase64(msg.header),
            ciphertext: toBase64(msg.ciphertext),
        });
    }
    return toBase64(TEXT_ENCODER.encode(json));
}

function isInitialMessageShape(msg: RatchetMessage | InitialMessage): msg is InitialMessage {
    return (msg as InitialMessage).version === 1 && (msg as InitialMessage).message !== undefined;
}

/** Strictly decodes a base64(UTF-8(JSON)) message produced by serializeMessage. */
export function deserializeMessage(str: string): RatchetMessage | InitialMessage {
    const json = fromBase64Strict(str, undefined, 'content');
    let obj: unknown;
    try {
        obj = JSON.parse(TEXT_DECODER.decode(json));
    } catch {
        throw new InvalidSerializedStateError('Invalid field document');
    }
    if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
        fail('document');
    }
    const rec = obj as Record<string, unknown>;
    if (rec.v !== 1) {
        fail('v');
    }
    if (rec.type === 'ratchet-message') {
        return {
            header: reqBytes(rec, 'header', ENCRYPTED_HEADER_LENGTH),
            ciphertext: reqBytesMin(rec, 'ciphertext', 28),
        };
    }
    if (rec.type === 'initial-message') {
        const m = reqObj(rec, 'message');
        const initial: InitialMessage = {
            version: 1,
            identityKey: reqBytes(rec, 'identityKey', CURVE_KEY_LENGTH),
            ephemeralKey: reqBytes(rec, 'ephemeralKey', CURVE_KEY_LENGTH),
            kemCiphertext: reqBytes(rec, 'kemCiphertext', MLKEM_CIPHERTEXT_LENGTH),
            signedPreKeyId: requireKeyId(rec.signedPreKeyId, 'signedPreKeyId'),
            kemPreKeyId: requireKeyId(rec.kemPreKeyId, 'kemPreKeyId'),
            ...(rec.oneTimePreKeyId !== null && rec.oneTimePreKeyId !== undefined
                ? {oneTimePreKeyId: requireKeyId(rec.oneTimePreKeyId, 'oneTimePreKeyId')}
                : {}),
            message: {
                header: reqBytes(m, 'header', ENCRYPTED_HEADER_LENGTH),
                ciphertext: reqBytesMin(m, 'ciphertext', 28),
            },
        };
        return initial;
    }
    fail('type');
}

/** Variable-length byte field with a minimum length (ciphertexts). */
function reqBytesMin(rec: Record<string, unknown>, field: string, minLength: number): Uint8Array {
    const v = rec[field];
    if (typeof v !== 'string') {
        fail(field);
    }
    const bytes = fromBase64Strict(v as string, undefined, field);
    if (bytes.length < minLength) {
        fail(field);
    }
    return bytes;
}
