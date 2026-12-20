/**
 * Strict, versioned serialization for Private Group System objects (both local
 * storage and server wire DTOs). All binary fields use standard padded base64
 * with exact length validation.
 */

import {fromBase64Strict, toBase64} from '../encoding.js';
import {InvalidSerializedStateError} from '../errors.js';
import {
    POINT_LENGTH,
    PROFILE_KEY_LENGTH,
    SCALAR_LENGTH,
    bytesToScalarStrict,
    pointFromBytes,
    uuidToBytes,
} from './ristretto.js';
import {
    profileKeyCiphertextFromBytes,
    profileKeyCiphertextToBytes,
    uidCiphertextFromBytes,
    uidCiphertextToBytes,
} from './encryption.js';
import type {
    AuthCredential,
    AuthCredentialPresentation,
    AuthCredentialResponse,
    ProfileKeyCredential,
    ProfileKeyCredentialPresentation,
    ProfileKeyCredentialRequest,
    ProfileKeyCredentialRequestContext,
    ProfileKeyCredentialResponse,
    ServerPublicParams,
} from './types.js';

function fail(field: string): never {
    throw new InvalidSerializedStateError(`Invalid field ${field}`);
}

function parseDoc(str: string, expectedType: string): Record<string, unknown> {
    if (typeof str !== 'string') fail('document');
    let obj: unknown;
    try {
        obj = JSON.parse(str);
    } catch {
        fail('document');
    }
    if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) fail('document');
    const rec = obj as Record<string, unknown>;
    if (rec.v !== 1) fail('v');
    if (rec.type !== expectedType) fail('type');
    return rec;
}

function reqB64(rec: Record<string, unknown>, field: string, len: number): Uint8Array {
    const v = rec[field];
    if (typeof v !== 'string') fail(field);
    return fromBase64Strict(v, len, field);
}

function reqPoint(rec: Record<string, unknown>, field: string): Uint8Array {
    const bytes = reqB64(rec, field, POINT_LENGTH);
    pointFromBytes(bytes, field);
    return bytes;
}

function reqScalar(rec: Record<string, unknown>, field: string): Uint8Array {
    const bytes = reqB64(rec, field, SCALAR_LENGTH);
    bytesToScalarStrict(bytes, field);
    return bytes;
}

function reqUint(rec: Record<string, unknown>, field: string): number {
    const v = rec[field];
    if (!Number.isInteger(v) || (v as number) < 0 || !Number.isSafeInteger(v)) fail(field);
    return v as number;
}

function reqUuid(rec: Record<string, unknown>, field: string): string {
    const v = rec[field];
    if (typeof v !== 'string') fail(field);
    uuidToBytes(v);
    return v.toLowerCase();
}

function reqObj(rec: Record<string, unknown>, field: string): Record<string, unknown> {
    const v = rec[field];
    if (v === null || typeof v !== 'object' || Array.isArray(v)) fail(field);
    return v as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// ServerPublicParams
// ---------------------------------------------------------------------------

export function serializeServerPublicParams(p: ServerPublicParams): string {
    return JSON.stringify({
        v: 1,
        type: 'server-public-params',
        auth: {cw: toBase64(p.auth.cw), i: toBase64(p.auth.i)},
        profileKey: {cw: toBase64(p.profileKey.cw), i: toBase64(p.profileKey.i)},
    });
}

export function deserializeServerPublicParams(str: string): ServerPublicParams {
    const rec = parseDoc(str, 'server-public-params');
    const auth = reqObj(rec, 'auth');
    const pk = reqObj(rec, 'profileKey');
    return {
        version: 1,
        auth: {cw: reqPoint(auth, 'cw'), i: reqPoint(auth, 'i')},
        profileKey: {cw: reqPoint(pk, 'cw'), i: reqPoint(pk, 'i')},
    };
}

// ---------------------------------------------------------------------------
// AuthCredential & Response
// ---------------------------------------------------------------------------

export function serializeAuthCredential(c: AuthCredential): string {
    return JSON.stringify({
        v: 1,
        type: 'auth-credential',
        uid: c.uid,
        redemptionDay: c.redemptionDay,
        t: toBase64(c.t),
        u: toBase64(c.u),
        vPoint: toBase64(c.v),
    });
}

export function deserializeAuthCredential(str: string): AuthCredential {
    const rec = parseDoc(str, 'auth-credential');
    return {
        uid: reqUuid(rec, 'uid'),
        redemptionDay: reqUint(rec, 'redemptionDay'),
        t: reqScalar(rec, 't'),
        u: reqPoint(rec, 'u'),
        v: reqPoint(rec, 'vPoint'),
    };
}

export function authCredentialResponseToWire(r: AuthCredentialResponse): Record<string, unknown> {
    return {
        redemptionDay: r.redemptionDay,
        t: toBase64(r.t),
        u: toBase64(r.u),
        v: toBase64(r.v),
        proof: toBase64(r.proof),
    };
}

export function authCredentialResponseFromWire(obj: Record<string, unknown>): AuthCredentialResponse {
    return {
        redemptionDay: reqUint(obj, 'redemptionDay'),
        t: reqScalar(obj, 't'),
        u: reqPoint(obj, 'u'),
        v: reqPoint(obj, 'v'),
        proof: reqB64(obj, 'proof', SCALAR_LENGTH * 9),
    };
}

// ---------------------------------------------------------------------------
// ProfileKeyCredential, Request, Context & Response
// ---------------------------------------------------------------------------

export function serializeProfileKeyCredential(c: ProfileKeyCredential): string {
    return JSON.stringify({
        v: 1,
        type: 'profile-key-credential',
        uid: c.uid,
        profileKey: toBase64(c.profileKey),
        t: toBase64(c.t),
        u: toBase64(c.u),
        vPoint: toBase64(c.v),
    });
}

export function deserializeProfileKeyCredential(str: string): ProfileKeyCredential {
    const rec = parseDoc(str, 'profile-key-credential');
    return {
        uid: reqUuid(rec, 'uid'),
        profileKey: reqB64(rec, 'profileKey', PROFILE_KEY_LENGTH),
        t: reqScalar(rec, 't'),
        u: reqPoint(rec, 'u'),
        v: reqPoint(rec, 'vPoint'),
    };
}

export function profileKeyRequestToWire(r: ProfileKeyCredentialRequest): Record<string, string> {
    return {
        publicKeyY: toBase64(r.publicKeyY),
        d1: toBase64(r.d1),
        d2: toBase64(r.d2),
        e1: toBase64(r.e1),
        e2: toBase64(r.e2),
        f1: toBase64(r.f1),
        f2: toBase64(r.f2),
        k1: toBase64(r.k1),
        k2: toBase64(r.k2),
        proof: toBase64(r.proof),
    };
}

export function profileKeyRequestFromWire(obj: Record<string, unknown>): ProfileKeyCredentialRequest {
    return {
        publicKeyY: reqPoint(obj, 'publicKeyY'),
        d1: reqPoint(obj, 'd1'),
        d2: reqPoint(obj, 'd2'),
        e1: reqPoint(obj, 'e1'),
        e2: reqPoint(obj, 'e2'),
        f1: reqPoint(obj, 'f1'),
        f2: reqPoint(obj, 'f2'),
        k1: reqPoint(obj, 'k1'),
        k2: reqPoint(obj, 'k2'),
        proof: reqB64(obj, 'proof', SCALAR_LENGTH * 7),
    };
}

export function serializeProfileKeyRequestContext(ctx: ProfileKeyCredentialRequestContext): string {
    return JSON.stringify({
        v: 1,
        type: 'profile-key-request-context',
        uid: ctx.uid,
        profileKey: toBase64(ctx.profileKey),
        elgamalPrivateKey: toBase64(ctx.elgamalPrivateKey),
        request: profileKeyRequestToWire(ctx.request),
    });
}

export function deserializeProfileKeyRequestContext(str: string): ProfileKeyCredentialRequestContext {
    const rec = parseDoc(str, 'profile-key-request-context');
    return {
        uid: reqUuid(rec, 'uid'),
        profileKey: reqB64(rec, 'profileKey', PROFILE_KEY_LENGTH),
        elgamalPrivateKey: reqScalar(rec, 'elgamalPrivateKey'),
        request: profileKeyRequestFromWire(reqObj(rec, 'request')),
    };
}

export function profileKeyResponseToWire(r: ProfileKeyCredentialResponse): Record<string, string> {
    return {
        s1: toBase64(r.s1),
        s2: toBase64(r.s2),
        t: toBase64(r.t),
        u: toBase64(r.u),
        proof: toBase64(r.proof),
    };
}

export function profileKeyResponseFromWire(obj: Record<string, unknown>): ProfileKeyCredentialResponse {
    return {
        s1: reqPoint(obj, 's1'),
        s2: reqPoint(obj, 's2'),
        t: reqScalar(obj, 't'),
        u: reqPoint(obj, 'u'),
        proof: reqB64(obj, 'proof', SCALAR_LENGTH * 13),
    };
}

// ---------------------------------------------------------------------------
// Presentations (Wire DTOs)
// ---------------------------------------------------------------------------

export function authPresentationToWire(p: AuthCredentialPresentation): Record<string, unknown> {
    return {
        redemptionDay: p.redemptionDay,
        uidCiphertext: toBase64(uidCiphertextToBytes(p.uidCiphertext)),
        cx0: toBase64(p.cx0),
        cx1: toBase64(p.cx1),
        cy1: toBase64(p.cy1),
        cy2: toBase64(p.cy2),
        cy3: toBase64(p.cy3),
        cy4: toBase64(p.cy4),
        cv: toBase64(p.cv),
        cy2Prime: toBase64(p.cy2Prime),
        proof: toBase64(p.proof),
    };
}

export function authPresentationFromWire(obj: Record<string, unknown>): AuthCredentialPresentation {
    return {
        redemptionDay: reqUint(obj, 'redemptionDay'),
        uidCiphertext: uidCiphertextFromBytes(reqB64(obj, 'uidCiphertext', POINT_LENGTH * 2)),
        cx0: reqPoint(obj, 'cx0'),
        cx1: reqPoint(obj, 'cx1'),
        cy1: reqPoint(obj, 'cy1'),
        cy2: reqPoint(obj, 'cy2'),
        cy3: reqPoint(obj, 'cy3'),
        cy4: reqPoint(obj, 'cy4'),
        cv: reqPoint(obj, 'cv'),
        cy2Prime: reqPoint(obj, 'cy2Prime'),
        proof: reqB64(obj, 'proof', SCALAR_LENGTH * 13),
    };
}

export function profileKeyPresentationToWire(p: ProfileKeyCredentialPresentation): Record<string, string> {
    return {
        uidCiphertext: toBase64(uidCiphertextToBytes(p.uidCiphertext)),
        profileKeyCiphertext: toBase64(profileKeyCiphertextToBytes(p.profileKeyCiphertext)),
        cx0: toBase64(p.cx0),
        cx1: toBase64(p.cx1),
        cy1: toBase64(p.cy1),
        cy2: toBase64(p.cy2),
        cy3: toBase64(p.cy3),
        cy4: toBase64(p.cy4),
        cy5: toBase64(p.cy5),
        cy6: toBase64(p.cy6),
        cy7: toBase64(p.cy7),
        cv: toBase64(p.cv),
        cy2Prime: toBase64(p.cy2Prime),
        cy6Prime: toBase64(p.cy6Prime),
        proof: toBase64(p.proof),
    };
}

export function profileKeyPresentationFromWire(obj: Record<string, unknown>): ProfileKeyCredentialPresentation {
    return {
        uidCiphertext: uidCiphertextFromBytes(reqB64(obj, 'uidCiphertext', POINT_LENGTH * 2)),
        profileKeyCiphertext: profileKeyCiphertextFromBytes(reqB64(obj, 'profileKeyCiphertext', POINT_LENGTH * 3)),
        cx0: reqPoint(obj, 'cx0'),
        cx1: reqPoint(obj, 'cx1'),
        cy1: reqPoint(obj, 'cy1'),
        cy2: reqPoint(obj, 'cy2'),
        cy3: reqPoint(obj, 'cy3'),
        cy4: reqPoint(obj, 'cy4'),
        cy5: reqPoint(obj, 'cy5'),
        cy6: reqPoint(obj, 'cy6'),
        cy7: reqPoint(obj, 'cy7'),
        cv: reqPoint(obj, 'cv'),
        cy2Prime: reqPoint(obj, 'cy2Prime'),
        cy6Prime: reqPoint(obj, 'cy6Prime'),
        proof: reqB64(obj, 'proof', SCALAR_LENGTH * 15),
    };
}
