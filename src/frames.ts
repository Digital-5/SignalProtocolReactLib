/**
 * Typed inner plaintext frames carried inside E2E-encrypted 1:1 envelopes.
 * Because framing sits strictly inside the pairwise ciphertext, the relay server
 * cannot distinguish group messages, invites, profile-key shares, or DMs.
 */

import {InvalidSerializedStateError} from './errors.js';

export type InnerFrame =
    | {t: 'dm'; text: string}
    | {t: 'grp_msg'; gid: string; gmk: string; msgId: string; text: string; ts: number}
    | {t: 'grp_invite'; gid: string; gmk: string; name?: string; profileKey?: string}
    | {t: 'profile_key'; key: string};

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();
const FRAME_MARKER = 1;

export function encodeInnerFrame(frame: InnerFrame): Uint8Array {
    switch (frame.t) {
        case 'dm':
            return TEXT_ENCODER.encode(JSON.stringify({_d5f: FRAME_MARKER, t: 'dm', text: frame.text}));
        case 'grp_msg':
            return TEXT_ENCODER.encode(JSON.stringify({
                _d5f: FRAME_MARKER,
                t: 'grp_msg',
                gid: frame.gid,
                gmk: frame.gmk,
                msgId: frame.msgId,
                text: frame.text,
                ts: frame.ts,
            }));
        case 'grp_invite':
            return TEXT_ENCODER.encode(JSON.stringify({
                _d5f: FRAME_MARKER,
                t: 'grp_invite',
                gid: frame.gid,
                gmk: frame.gmk,
                ...(frame.name !== undefined ? {name: frame.name} : {}),
                ...(frame.profileKey !== undefined ? {profileKey: frame.profileKey} : {}),
            }));
        case 'profile_key':
            return TEXT_ENCODER.encode(JSON.stringify({_d5f: FRAME_MARKER, t: 'profile_key', key: frame.key}));
    }
}

/**
 * Decodes an inner frame. Unframed UTF-8 strings (legacy 1:1 DMs) are returned
 * cleanly as `{ t: 'dm', text }` for backward compatibility.
 */
export function decodeInnerFrame(bytes: Uint8Array): InnerFrame {
    const raw = TEXT_DECODER.decode(bytes);
    if (!raw.startsWith('{')) {
        return {t: 'dm', text: raw};
    }
    let parsed: unknown;
    try {
        parsed = JSON.parse(raw);
    } catch {
        return {t: 'dm', text: raw};
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return {t: 'dm', text: raw};
    }
    const rec = parsed as Record<string, unknown>;
    if (rec._d5f !== FRAME_MARKER) {
        return {t: 'dm', text: raw};
    }
    switch (rec.t) {
        case 'dm':
            if (typeof rec.text !== 'string') {
                throw new InvalidSerializedStateError('Invalid dm frame');
            }
            return {t: 'dm', text: rec.text};
        case 'grp_msg':
            if (typeof rec.gid !== 'string' || typeof rec.gmk !== 'string'
                || typeof rec.msgId !== 'string' || typeof rec.text !== 'string'
                || typeof rec.ts !== 'number' || !Number.isSafeInteger(rec.ts) || rec.ts < 0) {
                throw new InvalidSerializedStateError('Invalid grp_msg frame');
            }
            return {t: 'grp_msg', gid: rec.gid, gmk: rec.gmk, msgId: rec.msgId, text: rec.text, ts: rec.ts};
        case 'grp_invite':
            if (typeof rec.gid !== 'string' || typeof rec.gmk !== 'string'
                || (rec.name !== undefined && typeof rec.name !== 'string')
                || (rec.profileKey !== undefined && typeof rec.profileKey !== 'string')) {
                throw new InvalidSerializedStateError('Invalid grp_invite frame');
            }
            return {
                t: 'grp_invite',
                gid: rec.gid,
                gmk: rec.gmk,
                ...(rec.name !== undefined ? {name: rec.name} : {}),
                ...(rec.profileKey !== undefined ? {profileKey: rec.profileKey} : {}),
            };
        case 'profile_key':
            if (typeof rec.key !== 'string') {
                throw new InvalidSerializedStateError('Invalid profile_key frame');
            }
            return {t: 'profile_key', key: rec.key};
        default:
            throw new InvalidSerializedStateError('Unknown inner frame type');
    }
}
