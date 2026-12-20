/**
 * Keyed-Verification Anonymous Credentials (KVAC) for Signal Private Groups:
 * - AuthCredential (4 attributes: M1, M2, M3, M4=redemptionDay) + π_I + π_A
 * - ProfileKeyCredential (7 attributes: N1..N3=UID, N4..N5=split 32B ProfileKey,
 *   N6=HashToG(PK,UID), N7=Gm7^HashToZq(PK,UID)) + blind issuance (π_B, π_BI) + π_P
 *
 * Includes both client operations and reference server issuer/verifier functions
 * (used for library self-tests and generating cross-language Java test vectors).
 */

import {InvalidProofError, InvalidSerializedStateError} from '../errors.js';
import {
    computeProfileKeyAttributes,
    computeProfileKeyCommitment,
    computeUidAttributes,
    deriveGroupPublicParams,
    encryptProfileKey,
    encryptUid,
} from './encryption.js';
import {getGenerators} from './params.js';
import {
    bytesToScalarStrict,
    concatBytes,
    modQ,
    pointAdd,
    pointFromBytes,
    pointMul,
    pointNeg,
    pointSub,
    pointToBytes,
    randomPoint,
    randomScalar,
    scalarAdd,
    scalarMul,
    scalarNeg,
    scalarToBytes,
    u64be,
    type RistrettoPoint,
} from './ristretto.js';
import {proveSchnorr, verifySchnorr, type SchnorrStatement} from './schnorr.js';
import type {
    AuthCredential,
    AuthCredentialPresentation,
    AuthCredentialResponse,
    GroupSecretParams,
    IssuerPublicParams,
    IssuerSecretKey,
    ProfileKeyCommitment,
    ProfileKeyCredential,
    ProfileKeyCredentialPresentation,
    ProfileKeyCredentialRequest,
    ProfileKeyCredentialRequestContext,
    ProfileKeyCredentialResponse,
    ServerPublicParams,
    ServerSecretParams,
} from './types.js';

const LABEL_PI_I = 'D5_PG_AUTH_ISSUE_V1';
const LABEL_PI_B = 'D5_PG_PK_REQ_V1';
const LABEL_PI_BI = 'D5_PG_PK_ISSUE_V1';
const LABEL_PI_A = 'D5_PG_AUTH_PRES_V1';
const LABEL_PI_P = 'D5_PG_PK_PRES_V1';

function requireRedemptionDay(day: number): number {
    if (!Number.isInteger(day) || day < 0 || !Number.isSafeInteger(day)) {
        throw new InvalidSerializedStateError('Invalid redemptionDay');
    }
    return day;
}

// ---------------------------------------------------------------------------
// Issuer Key Generation & Public Parameters
// ---------------------------------------------------------------------------

function generateIssuerSecretKey(attributeCount: number): IssuerSecretKey {
    return {
        w: randomScalar(),
        wPrime: randomScalar(),
        x0: randomScalar(),
        x1: randomScalar(),
        y: Array.from({length: attributeCount}, () => randomScalar()),
    };
}

export function deriveIssuerPublicParams(sk: IssuerSecretKey): IssuerPublicParams {
    const g = getGenerators();
    const cw = pointAdd(pointMul(g.G_w, sk.w), pointMul(g.G_w_prime, sk.wPrime));
    let denom = pointAdd(pointMul(g.G_x0, sk.x0), pointMul(g.G_x1, sk.x1));
    for (let i = 0; i < sk.y.length; i++) {
        denom = pointAdd(denom, pointMul(g.G_y[i + 1], sk.y[i]));
    }
    const ip = pointSub(g.G_V, denom);
    return {cw: pointToBytes(cw), i: pointToBytes(ip)};
}

export function generateServerSecretParams(): ServerSecretParams {
    return {
        version: 1,
        auth: generateIssuerSecretKey(4),
        profileKey: generateIssuerSecretKey(7),
    };
}

export function deriveServerPublicParams(secret: ServerSecretParams): ServerPublicParams {
    return {
        version: 1,
        auth: deriveIssuerPublicParams(secret.auth),
        profileKey: deriveIssuerPublicParams(secret.profileKey),
    };
}

// ---------------------------------------------------------------------------
// AuthCredential Issuance (π_I) — Paper §3.2 & §5.8 (with G_w^w erratum fixed)
// ---------------------------------------------------------------------------

function buildAuthIssueStatement(
    iparams: IssuerPublicParams,
    tBytes: Uint8Array,
    u: RistrettoPoint,
    tU: RistrettoPoint,
    v: RistrettoPoint,
    m1: RistrettoPoint,
    m2: RistrettoPoint,
    m3: RistrettoPoint,
    m4: RistrettoPoint
): SchnorrStatement {
    const g = getGenerators();
    const cw = pointFromBytes(iparams.cw, 'cw');
    const ip = pointFromBytes(iparams.i, 'i');
    // Witnesses (8): [w, w', x0, x1, y1, y2, y3, y4]
    return {
        label: LABEL_PI_I,
        witnessCount: 8,
        context: tBytes,
        extraPublicPoints: [cw, ip, u, tU, m1, m2, m3, m4, v],
        equations: [
            {
                lhs: cw,
                terms: [
                    {witnessIndex: 0, base: g.G_w},
                    {witnessIndex: 1, base: g.G_w_prime},
                ],
            },
            {
                lhs: pointSub(g.G_V, ip),
                terms: [
                    {witnessIndex: 2, base: g.G_x0},
                    {witnessIndex: 3, base: g.G_x1},
                    {witnessIndex: 4, base: g.G_y[1]},
                    {witnessIndex: 5, base: g.G_y[2]},
                    {witnessIndex: 6, base: g.G_y[3]},
                    {witnessIndex: 7, base: g.G_y[4]},
                ],
            },
            {
                lhs: v,
                terms: [
                    {witnessIndex: 0, base: g.G_w},
                    {witnessIndex: 2, base: u},
                    {witnessIndex: 3, base: tU},
                    {witnessIndex: 4, base: m1},
                    {witnessIndex: 5, base: m2},
                    {witnessIndex: 6, base: m3},
                    {witnessIndex: 7, base: m4},
                ],
            },
        ],
    };
}

/** Reference server issuance of an AuthCredential (used in tests & vector generation). */
export function issueAuthCredential(
    serverSecret: ServerSecretParams,
    uid: string,
    redemptionDay: number
): AuthCredentialResponse {
    const day = requireRedemptionDay(redemptionDay);
    const g = getGenerators();
    const sk = serverSecret.auth;
    const iparams = deriveIssuerPublicParams(sk);
    const {m1, m2, m3: m3Scalar} = computeUidAttributes(uid);
    const m3 = pointMul(g.G_m[3], m3Scalar);
    const m4 = pointMul(g.G_m[4], modQ(BigInt(day)));

    const t = randomScalar();
    const tBytes = scalarToBytes(t);
    const u = randomPoint();
    const tU = pointMul(u, t);
    let v = pointMul(g.G_w, sk.w);
    v = pointAdd(v, pointMul(u, scalarAdd(sk.x0, scalarMul(sk.x1, t))));
    v = pointAdd(v, pointMul(m1, sk.y[0]));
    v = pointAdd(v, pointMul(m2, sk.y[1]));
    v = pointAdd(v, pointMul(m3, sk.y[2]));
    v = pointAdd(v, pointMul(m4, sk.y[3]));

    const stmt = buildAuthIssueStatement(iparams, tBytes, u, tU, v, m1, m2, m3, m4);
    const proof = proveSchnorr(stmt, [sk.w, sk.wPrime, sk.x0, sk.x1, sk.y[0], sk.y[1], sk.y[2], sk.y[3]]);
    return {
        redemptionDay: day,
        t: tBytes,
        u: pointToBytes(u),
        v: pointToBytes(v),
        proof,
    };
}

/** Client verification of an AuthCredentialResponse -> verified AuthCredential. */
export function receiveAuthCredential(
    serverPublic: ServerPublicParams,
    uid: string,
    response: AuthCredentialResponse
): AuthCredential {
    const day = requireRedemptionDay(response.redemptionDay);
    const g = getGenerators();
    const t = bytesToScalarStrict(response.t, 't');
    const u = pointFromBytes(response.u, 'u');
    const v = pointFromBytes(response.v, 'v');
    if (u.is0()) {
        throw new InvalidProofError('Auth credential U cannot be identity');
    }
    const tU = pointMul(u, t);
    const {m1, m2, m3: m3Scalar} = computeUidAttributes(uid);
    const m3 = pointMul(g.G_m[3], m3Scalar);
    const m4 = pointMul(g.G_m[4], modQ(BigInt(day)));

    const stmt = buildAuthIssueStatement(serverPublic.auth, response.t, u, tU, v, m1, m2, m3, m4);
    if (!verifySchnorr(stmt, response.proof)) {
        throw new InvalidProofError('AuthCredential issuance proof failed');
    }
    return {
        uid,
        redemptionDay: day,
        t: new Uint8Array(response.t),
        u: new Uint8Array(response.u),
        v: new Uint8Array(response.v),
    };
}

// ---------------------------------------------------------------------------
// ProfileKeyCredential Blind Issuance (π_B, π_BI) — Paper §5.9 (32B split)
// ---------------------------------------------------------------------------

function buildProfileKeyRequestStatement(
    commitment: ProfileKeyCommitment,
    req: Omit<ProfileKeyCredentialRequest, 'proof'>
): SchnorrStatement {
    const g = getGenerators();
    const yPub = pointFromBytes(req.publicKeyY, 'publicKeyY');
    const d1 = pointFromBytes(req.d1, 'd1');
    const d2 = pointFromBytes(req.d2, 'd2');
    const e1 = pointFromBytes(req.e1, 'e1');
    const e2 = pointFromBytes(req.e2, 'e2');
    const f1 = pointFromBytes(req.f1, 'f1');
    const f2 = pointFromBytes(req.f2, 'f2');
    const k1 = pointFromBytes(req.k1, 'k1');
    const k2 = pointFromBytes(req.k2, 'k2');
    const j1 = pointFromBytes(commitment.j1, 'j1');
    const j2 = pointFromBytes(commitment.j2, 'j2');
    const j3 = pointFromBytes(commitment.j3, 'j3');
    const j4 = pointFromBytes(commitment.j4, 'j4');

    // Witnesses (6): [y, r1, r2, r3, r4, n7]
    return {
        label: LABEL_PI_B,
        witnessCount: 6,
        context: new Uint8Array(0),
        extraPublicPoints: [yPub, d1, d2, e1, e2, f1, f2, k1, k2, j1, j2, j3, j4],
        equations: [
            {lhs: yPub, terms: [{witnessIndex: 0, base: g.G}]},
            {lhs: d1, terms: [{witnessIndex: 1, base: g.G}]},
            {lhs: e1, terms: [{witnessIndex: 2, base: g.G}]},
            {lhs: f1, terms: [{witnessIndex: 3, base: g.G}]},
            {lhs: k1, terms: [{witnessIndex: 4, base: g.G}]},
            {lhs: j1, terms: [{witnessIndex: 5, base: g.G}]},
            {
                lhs: pointSub(d2, j2),
                terms: [
                    {witnessIndex: 1, base: yPub},
                    {witnessIndex: 5, base: pointNeg(g.H1)},
                ],
            },
            {
                lhs: pointSub(e2, j3),
                terms: [
                    {witnessIndex: 2, base: yPub},
                    {witnessIndex: 5, base: pointNeg(g.H2)},
                ],
            },
            {
                lhs: pointSub(f2, j4),
                terms: [
                    {witnessIndex: 3, base: yPub},
                    {witnessIndex: 5, base: pointNeg(g.H3)},
                ],
            },
            {
                lhs: k2,
                terms: [
                    {witnessIndex: 4, base: yPub},
                    {witnessIndex: 5, base: g.G_m[7]},
                ],
            },
        ],
    };
}

/** Client builds a blind ProfileKeyCredentialRequest and retains ephemeral key y. */
export function createProfileKeyCredentialRequest(
    uid: string,
    profileKey: Uint8Array
): ProfileKeyCredentialRequestContext {
    const g = getGenerators();
    const {n4, n5, n6, n7} = computeProfileKeyAttributes(uid, profileKey);
    const commitment = computeProfileKeyCommitment(uid, profileKey);

    const y = randomScalar();
    const yPub = pointMul(g.G, y);
    const r1 = randomScalar();
    const r2 = randomScalar();
    const r3 = randomScalar();
    const r4 = randomScalar();

    const body: Omit<ProfileKeyCredentialRequest, 'proof'> = {
        publicKeyY: pointToBytes(yPub),
        d1: pointToBytes(pointMul(g.G, r1)),
        d2: pointToBytes(pointAdd(pointMul(yPub, r1), n4)),
        e1: pointToBytes(pointMul(g.G, r2)),
        e2: pointToBytes(pointAdd(pointMul(yPub, r2), n5)),
        f1: pointToBytes(pointMul(g.G, r3)),
        f2: pointToBytes(pointAdd(pointMul(yPub, r3), n6)),
        k1: pointToBytes(pointMul(g.G, r4)),
        k2: pointToBytes(pointAdd(pointMul(yPub, r4), pointMul(g.G_m[7], n7))),
    };

    const stmt = buildProfileKeyRequestStatement(commitment, body);
    const proof = proveSchnorr(stmt, [y, r1, r2, r3, r4, n7]);

    return {
        uid,
        profileKey: new Uint8Array(profileKey),
        elgamalPrivateKey: scalarToBytes(y),
        request: {...body, proof},
    };
}

function buildProfileKeyBlindIssueStatement(
    iparams: IssuerPublicParams,
    req: ProfileKeyCredentialRequest,
    tBytes: Uint8Array,
    u: RistrettoPoint,
    tU: RistrettoPoint,
    n1: RistrettoPoint,
    n2: RistrettoPoint,
    n3: RistrettoPoint,
    s1: RistrettoPoint,
    s2: RistrettoPoint
): SchnorrStatement {
    const g = getGenerators();
    const cw = pointFromBytes(iparams.cw, 'cw');
    const ip = pointFromBytes(iparams.i, 'i');
    const yPub = pointFromBytes(req.publicKeyY, 'publicKeyY');
    const d1 = pointFromBytes(req.d1, 'd1');
    const d2 = pointFromBytes(req.d2, 'd2');
    const e1 = pointFromBytes(req.e1, 'e1');
    const e2 = pointFromBytes(req.e2, 'e2');
    const f1 = pointFromBytes(req.f1, 'f1');
    const f2 = pointFromBytes(req.f2, 'f2');
    const k1 = pointFromBytes(req.k1, 'k1');
    const k2 = pointFromBytes(req.k2, 'k2');

    // Witnesses (12): [w, w', x0, x1, y1, y2, y3, y4, y5, y6, y7, r']
    return {
        label: LABEL_PI_BI,
        witnessCount: 12,
        context: tBytes,
        extraPublicPoints: [cw, ip, yPub, d1, d2, e1, e2, f1, f2, k1, k2, u, tU, n1, n2, n3, s1, s2],
        equations: [
            {
                lhs: cw,
                terms: [
                    {witnessIndex: 0, base: g.G_w},
                    {witnessIndex: 1, base: g.G_w_prime},
                ],
            },
            {
                lhs: pointSub(g.G_V, ip),
                terms: [
                    {witnessIndex: 2, base: g.G_x0},
                    {witnessIndex: 3, base: g.G_x1},
                    {witnessIndex: 4, base: g.G_y[1]},
                    {witnessIndex: 5, base: g.G_y[2]},
                    {witnessIndex: 6, base: g.G_y[3]},
                    {witnessIndex: 7, base: g.G_y[4]},
                    {witnessIndex: 8, base: g.G_y[5]},
                    {witnessIndex: 9, base: g.G_y[6]},
                    {witnessIndex: 10, base: g.G_y[7]},
                ],
            },
            {
                lhs: s1,
                terms: [
                    {witnessIndex: 7, base: d1},
                    {witnessIndex: 8, base: e1},
                    {witnessIndex: 9, base: f1},
                    {witnessIndex: 10, base: k1},
                    {witnessIndex: 11, base: g.G},
                ],
            },
            {
                lhs: s2,
                terms: [
                    {witnessIndex: 7, base: d2},
                    {witnessIndex: 8, base: e2},
                    {witnessIndex: 9, base: f2},
                    {witnessIndex: 10, base: k2},
                    {witnessIndex: 11, base: yPub},
                    {witnessIndex: 0, base: g.G_w},
                    {witnessIndex: 2, base: u},
                    {witnessIndex: 3, base: tU},
                    {witnessIndex: 4, base: n1},
                    {witnessIndex: 5, base: n2},
                    {witnessIndex: 6, base: n3},
                ],
            },
        ],
    };
}

/** Reference server blind issuance of a ProfileKeyCredential. */
export function issueProfileKeyCredential(
    serverSecret: ServerSecretParams,
    uid: string,
    commitment: ProfileKeyCommitment,
    request: ProfileKeyCredentialRequest
): ProfileKeyCredentialResponse {
    const reqStmt = buildProfileKeyRequestStatement(commitment, request);
    if (!verifySchnorr(reqStmt, request.proof)) {
        throw new InvalidProofError('ProfileKeyCredentialRequest proof failed');
    }

    const g = getGenerators();
    const sk = serverSecret.profileKey;
    const iparams = deriveIssuerPublicParams(sk);
    const {m1: n1, m2: n2, m3: m3Scalar} = computeUidAttributes(uid);
    const n3 = pointMul(g.G_m[3], m3Scalar);

    const yPub = pointFromBytes(request.publicKeyY, 'publicKeyY');
    const d1 = pointFromBytes(request.d1, 'd1');
    const d2 = pointFromBytes(request.d2, 'd2');
    const e1 = pointFromBytes(request.e1, 'e1');
    const e2 = pointFromBytes(request.e2, 'e2');
    const f1 = pointFromBytes(request.f1, 'f1');
    const f2 = pointFromBytes(request.f2, 'f2');
    const k1 = pointFromBytes(request.k1, 'k1');
    const k2 = pointFromBytes(request.k2, 'k2');

    const t = randomScalar();
    const tBytes = scalarToBytes(t);
    const u = randomPoint();
    const tU = pointMul(u, t);
    const rPrime = randomScalar();

    let s1 = pointMul(d1, sk.y[3]);
    s1 = pointAdd(s1, pointMul(e1, sk.y[4]));
    s1 = pointAdd(s1, pointMul(f1, sk.y[5]));
    s1 = pointAdd(s1, pointMul(k1, sk.y[6]));
    s1 = pointAdd(s1, pointMul(g.G, rPrime));

    let s2 = pointMul(d2, sk.y[3]);
    s2 = pointAdd(s2, pointMul(e2, sk.y[4]));
    s2 = pointAdd(s2, pointMul(f2, sk.y[5]));
    s2 = pointAdd(s2, pointMul(k2, sk.y[6]));
    s2 = pointAdd(s2, pointMul(yPub, rPrime));
    s2 = pointAdd(s2, pointMul(g.G_w, sk.w));
    s2 = pointAdd(s2, pointMul(u, scalarAdd(sk.x0, scalarMul(sk.x1, t))));
    s2 = pointAdd(s2, pointMul(n1, sk.y[0]));
    s2 = pointAdd(s2, pointMul(n2, sk.y[1]));
    s2 = pointAdd(s2, pointMul(n3, sk.y[2]));

    const stmt = buildProfileKeyBlindIssueStatement(iparams, request, tBytes, u, tU, n1, n2, n3, s1, s2);
    const proof = proveSchnorr(stmt, [
        sk.w, sk.wPrime, sk.x0, sk.x1,
        sk.y[0], sk.y[1], sk.y[2], sk.y[3], sk.y[4], sk.y[5], sk.y[6],
        rPrime,
    ]);

    return {
        s1: pointToBytes(s1),
        s2: pointToBytes(s2),
        t: tBytes,
        u: pointToBytes(u),
        proof,
    };
}

/** Client verifies π_BI and unblinds (S1, S2) using y to recover ProfileKeyCredential. */
export function receiveProfileKeyCredential(
    serverPublic: ServerPublicParams,
    context: ProfileKeyCredentialRequestContext,
    response: ProfileKeyCredentialResponse
): ProfileKeyCredential {
    const g = getGenerators();
    const t = bytesToScalarStrict(response.t, 't');
    const u = pointFromBytes(response.u, 'u');
    const s1 = pointFromBytes(response.s1, 's1');
    const s2 = pointFromBytes(response.s2, 's2');
    if (u.is0()) {
        throw new InvalidProofError('ProfileKey credential U cannot be identity');
    }
    const tU = pointMul(u, t);
    const {m1: n1, m2: n2, m3: m3Scalar} = computeUidAttributes(context.uid);
    const n3 = pointMul(g.G_m[3], m3Scalar);

    const stmt = buildProfileKeyBlindIssueStatement(
        serverPublic.profileKey, context.request, response.t, u, tU, n1, n2, n3, s1, s2
    );
    if (!verifySchnorr(stmt, response.proof)) {
        throw new InvalidProofError('ProfileKeyCredential blind issuance proof failed');
    }

    const y = bytesToScalarStrict(context.elgamalPrivateKey, 'elgamalPrivateKey');
    const v = pointSub(s2, pointMul(s1, y));
    return {
        uid: context.uid,
        profileKey: new Uint8Array(context.profileKey),
        t: new Uint8Array(response.t),
        u: new Uint8Array(response.u),
        v: pointToBytes(v),
    };
}

// ---------------------------------------------------------------------------
// AuthCredentialPresentation (π_A) — Context-bound, Paper §5.11
// ---------------------------------------------------------------------------

function buildAuthPresentationStatement(
    iparams: IssuerPublicParams,
    groupPublicParams: Uint8Array,
    pres: Omit<AuthCredentialPresentation, 'proof'>,
    zPoint: RistrettoPoint,
    requestContext: Uint8Array
): SchnorrStatement {
    const g = getGenerators();
    const ip = pointFromBytes(iparams.i, 'i');
    const pk = pointFromBytes(groupPublicParams, 'groupPublicParams');
    const ea1 = pointFromBytes(pres.uidCiphertext.ea1, 'ea1');
    const ea2 = pointFromBytes(pres.uidCiphertext.ea2, 'ea2');
    const cx0 = pointFromBytes(pres.cx0, 'cx0');
    const cx1 = pointFromBytes(pres.cx1, 'cx1');
    const cy1 = pointFromBytes(pres.cy1, 'cy1');
    const cy2 = pointFromBytes(pres.cy2, 'cy2');
    const cy3 = pointFromBytes(pres.cy3, 'cy3');
    const cy4 = pointFromBytes(pres.cy4, 'cy4');
    const cv = pointFromBytes(pres.cv, 'cv');
    const cy2Prime = pointFromBytes(pres.cy2Prime, 'cy2Prime');

    // Witnesses (12): [z, a, a0, a1, ba, bb, b0, b1, z0, z1, m3, t]
    return {
        label: LABEL_PI_A,
        witnessCount: 12,
        context: concatBytes(u64be(pres.redemptionDay), requestContext),
        extraPublicPoints: [ip, pk, ea1, ea2, cx0, cx1, cy1, cy2, cy3, cy4, cv, cy2Prime, zPoint],
        equations: [
            {lhs: zPoint, terms: [{witnessIndex: 0, base: ip}]},
            {
                lhs: cx1,
                terms: [
                    {witnessIndex: 11, base: cx0},
                    {witnessIndex: 8, base: g.G_x0},
                    {witnessIndex: 0, base: g.G_x1},
                ],
            },
            {
                lhs: pk,
                terms: [
                    {witnessIndex: 1, base: g.G_a},
                    {witnessIndex: 2, base: g.G_a0},
                    {witnessIndex: 3, base: g.G_a1},
                    {witnessIndex: 4, base: g.G_ba},
                    {witnessIndex: 5, base: g.G_bb},
                    {witnessIndex: 6, base: g.G_b0},
                    {witnessIndex: 7, base: g.G_b1},
                ],
            },
            {
                lhs: pointSub(cy1, ea2),
                terms: [
                    {witnessIndex: 0, base: g.G_y[1]},
                    {witnessIndex: 1, base: pointNeg(ea1)},
                ],
            },
            {lhs: cy2Prime, terms: [{witnessIndex: 3, base: cy2}]},
            {
                lhs: ea1,
                terms: [
                    {witnessIndex: 2, base: cy2},
                    {witnessIndex: 10, base: cy2Prime},
                    {witnessIndex: 9, base: g.G_y[2]},
                ],
            },
            {
                lhs: cy3,
                terms: [
                    {witnessIndex: 0, base: g.G_y[3]},
                    {witnessIndex: 10, base: g.G_m[3]},
                ],
            },
            {lhs: cy4, terms: [{witnessIndex: 0, base: g.G_y[4]}]},
        ],
    };
}

/** Client creates a context-bound AuthCredentialPresentation (π_A). */
export function createAuthCredentialPresentation(
    serverPublic: ServerPublicParams,
    groupSecret: GroupSecretParams,
    credential: AuthCredential,
    requestContext: Uint8Array
): AuthCredentialPresentation {
    const day = requireRedemptionDay(credential.redemptionDay);
    const g = getGenerators();
    const pk = deriveGroupPublicParams(groupSecret);
    const uidCiphertext = encryptUid(groupSecret, credential.uid);
    const {m1, m2, m3} = computeUidAttributes(credential.uid);

    const t = bytesToScalarStrict(credential.t, 't');
    const u = pointFromBytes(credential.u, 'u');
    const v = pointFromBytes(credential.v, 'v');

    const z = randomScalar();
    const cy1 = pointAdd(pointMul(g.G_y[1], z), m1);
    const cy2 = pointAdd(pointMul(g.G_y[2], z), m2);
    const cy3 = pointAdd(pointMul(g.G_y[3], z), pointMul(g.G_m[3], m3));
    const cy4 = pointMul(g.G_y[4], z);
    const cx0 = pointAdd(pointMul(g.G_x0, z), u);
    const cx1 = pointAdd(pointMul(g.G_x1, z), pointMul(u, t));
    const cv = pointAdd(pointMul(g.G_V, z), v);
    const cy2Prime = pointMul(cy2, groupSecret.a1);

    const z0 = scalarNeg(scalarMul(t, z));
    const z1 = scalarNeg(scalarMul(z, scalarAdd(groupSecret.a0, scalarMul(groupSecret.a1, m3))));
    const ip = pointFromBytes(serverPublic.auth.i, 'i');
    const zPoint = pointMul(ip, z);

    const body: Omit<AuthCredentialPresentation, 'proof'> = {
        redemptionDay: day,
        uidCiphertext,
        cx0: pointToBytes(cx0),
        cx1: pointToBytes(cx1),
        cy1: pointToBytes(cy1),
        cy2: pointToBytes(cy2),
        cy3: pointToBytes(cy3),
        cy4: pointToBytes(cy4),
        cv: pointToBytes(cv),
        cy2Prime: pointToBytes(cy2Prime),
    };

    const stmt = buildAuthPresentationStatement(serverPublic.auth, pk, body, zPoint, requestContext);
    const proof = proveSchnorr(stmt, [
        z,
        groupSecret.a, groupSecret.a0, groupSecret.a1,
        groupSecret.ba, groupSecret.bb, groupSecret.b0, groupSecret.b1,
        z0, z1, m3, t,
    ]);

    return {...body, proof};
}

/** Reference server verification of an AuthCredentialPresentation (π_A). */
export function verifyAuthCredentialPresentation(
    serverSecret: ServerSecretParams,
    groupPublicParams: Uint8Array,
    presentation: AuthCredentialPresentation,
    requestContext: Uint8Array
): boolean {
    try {
        const day = requireRedemptionDay(presentation.redemptionDay);
        const g = getGenerators();
        const sk = serverSecret.auth;
        const iparams = deriveIssuerPublicParams(sk);

        const ea1 = pointFromBytes(presentation.uidCiphertext.ea1, 'ea1');
        if (ea1.is0()) {
            return false;
        }
        const cx0 = pointFromBytes(presentation.cx0, 'cx0');
        const cx1 = pointFromBytes(presentation.cx1, 'cx1');
        const cy1 = pointFromBytes(presentation.cy1, 'cy1');
        const cy2 = pointFromBytes(presentation.cy2, 'cy2');
        const cy3 = pointFromBytes(presentation.cy3, 'cy3');
        const cy4 = pointFromBytes(presentation.cy4, 'cy4');
        const cv = pointFromBytes(presentation.cv, 'cv');

        const m4Point = pointMul(g.G_m[4], modQ(BigInt(day)));
        let denom = pointMul(g.G_w, sk.w);
        denom = pointAdd(denom, pointMul(cx0, sk.x0));
        denom = pointAdd(denom, pointMul(cx1, sk.x1));
        denom = pointAdd(denom, pointMul(cy1, sk.y[0]));
        denom = pointAdd(denom, pointMul(cy2, sk.y[1]));
        denom = pointAdd(denom, pointMul(cy3, sk.y[2]));
        denom = pointAdd(denom, pointMul(pointAdd(cy4, m4Point), sk.y[3]));
        const zPoint = pointSub(cv, denom);

        const stmt = buildAuthPresentationStatement(iparams, groupPublicParams, presentation, zPoint, requestContext);
        return verifySchnorr(stmt, presentation.proof);
    } catch {
        return false;
    }
}

// ---------------------------------------------------------------------------
// ProfileKeyCredentialPresentation (π_P) — Context-bound, 7 attributes
// ---------------------------------------------------------------------------

function buildProfileKeyPresentationStatement(
    iparams: IssuerPublicParams,
    groupPublicParams: Uint8Array,
    pres: Omit<ProfileKeyCredentialPresentation, 'proof'>,
    zPoint: RistrettoPoint,
    requestContext: Uint8Array
): SchnorrStatement {
    const g = getGenerators();
    const ip = pointFromBytes(iparams.i, 'i');
    const pk = pointFromBytes(groupPublicParams, 'groupPublicParams');
    const ea1 = pointFromBytes(pres.uidCiphertext.ea1, 'ea1');
    const ea2 = pointFromBytes(pres.uidCiphertext.ea2, 'ea2');
    const eb1 = pointFromBytes(pres.profileKeyCiphertext.eb1, 'eb1');
    const eb2 = pointFromBytes(pres.profileKeyCiphertext.eb2, 'eb2');
    const eb3 = pointFromBytes(pres.profileKeyCiphertext.eb3, 'eb3');
    const cx0 = pointFromBytes(pres.cx0, 'cx0');
    const cx1 = pointFromBytes(pres.cx1, 'cx1');
    const cy1 = pointFromBytes(pres.cy1, 'cy1');
    const cy2 = pointFromBytes(pres.cy2, 'cy2');
    const cy3 = pointFromBytes(pres.cy3, 'cy3');
    const cy4 = pointFromBytes(pres.cy4, 'cy4');
    const cy5 = pointFromBytes(pres.cy5, 'cy5');
    const cy6 = pointFromBytes(pres.cy6, 'cy6');
    const cy7 = pointFromBytes(pres.cy7, 'cy7');
    const cv = pointFromBytes(pres.cv, 'cv');
    const cy2Prime = pointFromBytes(pres.cy2Prime, 'cy2Prime');
    const cy6Prime = pointFromBytes(pres.cy6Prime, 'cy6Prime');

    // Witnesses (14): [z, a, a0, a1, ba, bb, b0, b1, z0, z1, z2, m3, n7, t]
    return {
        label: LABEL_PI_P,
        witnessCount: 14,
        context: requestContext,
        extraPublicPoints: [
            ip, pk, ea1, ea2, eb1, eb2, eb3,
            cx0, cx1, cy1, cy2, cy3, cy4, cy5, cy6, cy7, cv, cy2Prime, cy6Prime, zPoint,
        ],
        equations: [
            {lhs: zPoint, terms: [{witnessIndex: 0, base: ip}]},
            {
                lhs: cx1,
                terms: [
                    {witnessIndex: 13, base: cx0},
                    {witnessIndex: 8, base: g.G_x0},
                    {witnessIndex: 0, base: g.G_x1},
                ],
            },
            {
                lhs: pk,
                terms: [
                    {witnessIndex: 1, base: g.G_a},
                    {witnessIndex: 2, base: g.G_a0},
                    {witnessIndex: 3, base: g.G_a1},
                    {witnessIndex: 4, base: g.G_ba},
                    {witnessIndex: 5, base: g.G_bb},
                    {witnessIndex: 6, base: g.G_b0},
                    {witnessIndex: 7, base: g.G_b1},
                ],
            },
            {
                lhs: pointSub(cy1, ea2),
                terms: [
                    {witnessIndex: 0, base: g.G_y[1]},
                    {witnessIndex: 1, base: pointNeg(ea1)},
                ],
            },
            {lhs: cy2Prime, terms: [{witnessIndex: 3, base: cy2}]},
            {
                lhs: ea1,
                terms: [
                    {witnessIndex: 2, base: cy2},
                    {witnessIndex: 11, base: cy2Prime},
                    {witnessIndex: 9, base: g.G_y[2]},
                ],
            },
            {
                lhs: cy3,
                terms: [
                    {witnessIndex: 0, base: g.G_y[3]},
                    {witnessIndex: 11, base: g.G_m[3]},
                ],
            },
            {
                lhs: pointSub(cy4, eb2),
                terms: [
                    {witnessIndex: 0, base: g.G_y[4]},
                    {witnessIndex: 4, base: pointNeg(eb1)},
                ],
            },
            {
                lhs: pointSub(cy5, eb3),
                terms: [
                    {witnessIndex: 0, base: g.G_y[5]},
                    {witnessIndex: 5, base: pointNeg(eb1)},
                ],
            },
            {lhs: cy6Prime, terms: [{witnessIndex: 7, base: cy6}]},
            {
                lhs: eb1,
                terms: [
                    {witnessIndex: 6, base: cy6},
                    {witnessIndex: 12, base: cy6Prime},
                    {witnessIndex: 10, base: g.G_y[6]},
                ],
            },
            {
                lhs: cy7,
                terms: [
                    {witnessIndex: 0, base: g.G_y[7]},
                    {witnessIndex: 12, base: g.G_m[7]},
                ],
            },
        ],
    };
}

/** Client creates a context-bound ProfileKeyCredentialPresentation (π_P). */
export function createProfileKeyCredentialPresentation(
    serverPublic: ServerPublicParams,
    groupSecret: GroupSecretParams,
    credential: ProfileKeyCredential,
    requestContext: Uint8Array
): ProfileKeyCredentialPresentation {
    const g = getGenerators();
    const pk = deriveGroupPublicParams(groupSecret);
    const uidCiphertext = encryptUid(groupSecret, credential.uid);
    const profileKeyCiphertext = encryptProfileKey(groupSecret, credential.uid, credential.profileKey);
    const {m1: n1, m2: n2, m3} = computeUidAttributes(credential.uid);
    const {n4, n5, n6, n7} = computeProfileKeyAttributes(credential.uid, credential.profileKey);

    const t = bytesToScalarStrict(credential.t, 't');
    const u = pointFromBytes(credential.u, 'u');
    const v = pointFromBytes(credential.v, 'v');

    const z = randomScalar();
    const cy1 = pointAdd(pointMul(g.G_y[1], z), n1);
    const cy2 = pointAdd(pointMul(g.G_y[2], z), n2);
    const cy3 = pointAdd(pointMul(g.G_y[3], z), pointMul(g.G_m[3], m3));
    const cy4 = pointAdd(pointMul(g.G_y[4], z), n4);
    const cy5 = pointAdd(pointMul(g.G_y[5], z), n5);
    const cy6 = pointAdd(pointMul(g.G_y[6], z), n6);
    const cy7 = pointAdd(pointMul(g.G_y[7], z), pointMul(g.G_m[7], n7));
    const cx0 = pointAdd(pointMul(g.G_x0, z), u);
    const cx1 = pointAdd(pointMul(g.G_x1, z), pointMul(u, t));
    const cv = pointAdd(pointMul(g.G_V, z), v);
    const cy2Prime = pointMul(cy2, groupSecret.a1);
    const cy6Prime = pointMul(cy6, groupSecret.b1);

    const z0 = scalarNeg(scalarMul(t, z));
    const z1 = scalarNeg(scalarMul(z, scalarAdd(groupSecret.a0, scalarMul(groupSecret.a1, m3))));
    const z2 = scalarNeg(scalarMul(z, scalarAdd(groupSecret.b0, scalarMul(groupSecret.b1, n7))));
    const ip = pointFromBytes(serverPublic.profileKey.i, 'i');
    const zPoint = pointMul(ip, z);

    const body: Omit<ProfileKeyCredentialPresentation, 'proof'> = {
        uidCiphertext,
        profileKeyCiphertext,
        cx0: pointToBytes(cx0),
        cx1: pointToBytes(cx1),
        cy1: pointToBytes(cy1),
        cy2: pointToBytes(cy2),
        cy3: pointToBytes(cy3),
        cy4: pointToBytes(cy4),
        cy5: pointToBytes(cy5),
        cy6: pointToBytes(cy6),
        cy7: pointToBytes(cy7),
        cv: pointToBytes(cv),
        cy2Prime: pointToBytes(cy2Prime),
        cy6Prime: pointToBytes(cy6Prime),
    };

    const stmt = buildProfileKeyPresentationStatement(serverPublic.profileKey, pk, body, zPoint, requestContext);
    const proof = proveSchnorr(stmt, [
        z,
        groupSecret.a, groupSecret.a0, groupSecret.a1,
        groupSecret.ba, groupSecret.bb, groupSecret.b0, groupSecret.b1,
        z0, z1, z2, m3, n7, t,
    ]);

    return {...body, proof};
}

/** Reference server verification of a ProfileKeyCredentialPresentation (π_P). */
export function verifyProfileKeyCredentialPresentation(
    serverSecret: ServerSecretParams,
    groupPublicParams: Uint8Array,
    presentation: ProfileKeyCredentialPresentation,
    requestContext: Uint8Array
): boolean {
    try {
        const g = getGenerators();
        const sk = serverSecret.profileKey;
        const iparams = deriveIssuerPublicParams(sk);

        const ea1 = pointFromBytes(presentation.uidCiphertext.ea1, 'ea1');
        const eb1 = pointFromBytes(presentation.profileKeyCiphertext.eb1, 'eb1');
        if (ea1.is0() || eb1.is0()) {
            return false;
        }
        const cx0 = pointFromBytes(presentation.cx0, 'cx0');
        const cx1 = pointFromBytes(presentation.cx1, 'cx1');
        const cy = [
            pointFromBytes(presentation.cy1, 'cy1'),
            pointFromBytes(presentation.cy2, 'cy2'),
            pointFromBytes(presentation.cy3, 'cy3'),
            pointFromBytes(presentation.cy4, 'cy4'),
            pointFromBytes(presentation.cy5, 'cy5'),
            pointFromBytes(presentation.cy6, 'cy6'),
            pointFromBytes(presentation.cy7, 'cy7'),
        ];
        const cv = pointFromBytes(presentation.cv, 'cv');

        let denom = pointMul(g.G_w, sk.w);
        denom = pointAdd(denom, pointMul(cx0, sk.x0));
        denom = pointAdd(denom, pointMul(cx1, sk.x1));
        for (let i = 0; i < 7; i++) {
            denom = pointAdd(denom, pointMul(cy[i], sk.y[i]));
        }
        const zPoint = pointSub(cv, denom);

        const stmt = buildProfileKeyPresentationStatement(iparams, groupPublicParams, presentation, zPoint, requestContext);
        return verifySchnorr(stmt, presentation.proof);
    } catch {
        return false;
    }
}
