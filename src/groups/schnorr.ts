/**
 * Generalized non-interactive Fiat-Shamir Schnorr proof engine over Ristretto255.
 * Each statement consists of E linear group equations over W secret scalars:
 *   lhs_e = sum_{(witnessIdx, base)} s_{witnessIdx} * base
 * Proof wire encoding: challenge (32 B) || r_0 (32 B) || ... || r_{W-1} (32 B).
 */

import {
    POINT_ZERO,
    SCALAR_LENGTH,
    bytesToScalarStrict,
    concatBytes,
    hashToScalar,
    pointAdd,
    pointMul,
    pointSub,
    pointToBytes,
    randomScalar,
    scalarAdd,
    scalarMul,
    scalarToBytes,
    u32be,
    type RistrettoPoint,
} from './ristretto.js';

export interface SchnorrTerm {
    readonly witnessIndex: number;
    readonly base: RistrettoPoint;
}

export interface SchnorrEquation {
    readonly lhs: RistrettoPoint;
    readonly terms: ReadonlyArray<SchnorrTerm>;
}

export interface SchnorrStatement {
    readonly label: string;
    readonly witnessCount: number;
    readonly equations: ReadonlyArray<SchnorrEquation>;
    /** Public points bound into the Fiat-Shamir transcript (including dynamic bases). */
    readonly extraPublicPoints: ReadonlyArray<RistrettoPoint>;
    /** Arbitrary domain/request context bytes bound into the challenge hash. */
    readonly context: Uint8Array;
}

const TEXT_ENCODER = new TextEncoder();
const SCHNORR_DOMAIN = 'D5_SCHNORR_V1';

function computeChallenge(
    statement: SchnorrStatement,
    announcements: ReadonlyArray<RistrettoPoint>
): bigint {
    const labelBytes = TEXT_ENCODER.encode(statement.label);
    const parts: Uint8Array[] = [
        u32be(labelBytes.length),
        labelBytes,
        u32be(statement.context.length),
        statement.context,
        u32be(statement.extraPublicPoints.length),
    ];
    for (const p of statement.extraPublicPoints) {
        parts.push(pointToBytes(p));
    }
    parts.push(u32be(statement.equations.length));
    for (const eq of statement.equations) {
        parts.push(pointToBytes(eq.lhs));
    }
    for (const a of announcements) {
        parts.push(pointToBytes(a));
    }
    return hashToScalar(SCHNORR_DOMAIN, ...parts);
}

/** Proves knowledge of `witnesses` satisfying `statement`. */
export function proveSchnorr(
    statement: SchnorrStatement,
    witnesses: ReadonlyArray<bigint>,
    nonces?: ReadonlyArray<bigint>
): Uint8Array {
    if (witnesses.length !== statement.witnessCount) {
        throw new Error(`Expected ${statement.witnessCount} witnesses, got ${witnesses.length}`);
    }
    const k: bigint[] = nonces
        ? [...nonces]
        : Array.from({length: statement.witnessCount}, () => randomScalar());
    if (k.length !== statement.witnessCount) {
        throw new Error(`Expected ${statement.witnessCount} nonces`);
    }

    const announcements: RistrettoPoint[] = statement.equations.map(eq => {
        let acc = POINT_ZERO;
        for (const term of eq.terms) {
            acc = pointAdd(acc, pointMul(term.base, k[term.witnessIndex]));
        }
        return acc;
    });

    const challenge = computeChallenge(statement, announcements);
    const out = new Uint8Array(SCALAR_LENGTH * (1 + statement.witnessCount));
    out.set(scalarToBytes(challenge), 0);
    for (let i = 0; i < statement.witnessCount; i++) {
        const r = scalarAdd(k[i], scalarMul(challenge, witnesses[i]));
        out.set(scalarToBytes(r), SCALAR_LENGTH * (1 + i));
    }
    return out;
}

/** Verifies a generalized Schnorr proof against `statement`. */
export function verifySchnorr(statement: SchnorrStatement, proof: Uint8Array): boolean {
    const expectedLen = SCALAR_LENGTH * (1 + statement.witnessCount);
    if (!(proof instanceof Uint8Array) || proof.length !== expectedLen) {
        return false;
    }
    let challenge: bigint;
    const responses: bigint[] = [];
    try {
        challenge = bytesToScalarStrict(proof.subarray(0, SCALAR_LENGTH), 'challenge');
        for (let i = 0; i < statement.witnessCount; i++) {
            const off = SCALAR_LENGTH * (1 + i);
            responses.push(bytesToScalarStrict(proof.subarray(off, off + SCALAR_LENGTH), 'response'));
        }
    } catch {
        return false;
    }

    const announcements: RistrettoPoint[] = statement.equations.map(eq => {
        let acc = POINT_ZERO;
        for (const term of eq.terms) {
            acc = pointAdd(acc, pointMul(term.base, responses[term.witnessIndex]));
        }
        return pointSub(acc, pointMul(eq.lhs, challenge));
    });

    const expectedChallenge = computeChallenge(statement, announcements);
    const cBytes = scalarToBytes(challenge);
    const eBytes = scalarToBytes(expectedChallenge);
    let diff = 0;
    for (let i = 0; i < SCALAR_LENGTH; i++) {
        diff |= cBytes[i] ^ eBytes[i];
    }
    return diff === 0;
}

/** Helper for computing canonical request-context hashes bound into π_A / π_P. */
export function buildRequestContext(
    action: string,
    groupId: string,
    expectedRevision: number,
    payloadBytes: Uint8Array = new Uint8Array(0)
): Uint8Array {
    const actionBytes = TEXT_ENCODER.encode(action);
    const gidBytes = TEXT_ENCODER.encode(groupId);
    const rev = new Uint8Array(8);
    new DataView(rev.buffer).setBigUint64(0, BigInt(expectedRevision), false);
    return concatBytes(
        u32be(actionBytes.length),
        actionBytes,
        u32be(gidBytes.length),
        gidBytes,
        rev,
        u32be(payloadBytes.length),
        payloadBytes
    );
}
