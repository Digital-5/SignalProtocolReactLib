/**
 * Generates cross-language test vectors from the TypeScript Private Group
 * implementation so Backend Java tests verify byte-for-byte parity on:
 * - RFC 9496 hashToGroup / generators
 * - EncodeToG / DecodeFromG
 * - ServerPublicParams derivation
 * - AuthCredential issuance (π_I) and presentation (π_A)
 * - ProfileKeyCommitment, blind issuance (π_B, π_BI), and presentation (π_P)
 */

import {writeFileSync, mkdirSync} from 'node:fs';
import {dirname, resolve} from 'node:path';
import {
    getGenerators,
    pointToBytes,
    scalarToBytes,
    encodeToGroup,
    uuidToBytes,
    deriveServerPublicParams,
    deriveGroupSecretParams,
    deriveGroupPublicParams,
    deriveGroupIdentifier,
    computeProfileKeyCommitment,
    profileKeyCommitmentToBytes,
    computeProfileKeyVersion,
    issueAuthCredential,
    receiveAuthCredential,
    createProfileKeyCredentialRequest,
    issueProfileKeyCredential,
    receiveProfileKeyCredential,
    createAuthCredentialPresentation,
    createProfileKeyCredentialPresentation,
    buildRequestContext,
    authCredentialResponseToWire,
    profileKeyRequestToWire,
    profileKeyResponseToWire,
    authPresentationToWire,
    profileKeyPresentationToWire,
} from '../dist/index.js';

const b64 = (u8) => Buffer.from(u8).toString('base64');

const serverSecret = {
    version: 1,
    auth: {
        w: 111n, wPrime: 222n, x0: 333n, x1: 444n,
        y: [555n, 666n, 777n, 888n],
    },
    profileKey: {
        w: 1001n, wPrime: 1002n, x0: 1003n, x1: 1004n,
        y: [1005n, 1006n, 1007n, 1008n, 1009n, 1010n, 1011n],
    },
};

const serverPublic = deriveServerPublicParams(serverSecret);
const gens = getGenerators();

const aliceUid = '11111111-2222-4333-8444-555555555555';
const bobUid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const day = 20800;
const bobProfileKey = new Uint8Array(32).map((_, i) => (i * 7 + 3) & 0xFF);
const gmk = new Uint8Array(32).map((_, i) => (i * 13 + 5) & 0xFF);

const groupSecret = deriveGroupSecretParams(gmk);
const groupPublic = deriveGroupPublicParams(groupSecret);
const groupId = deriveGroupIdentifier(groupPublic);

const authResp = issueAuthCredential(serverSecret, aliceUid, day);
const authCred = receiveAuthCredential(serverPublic, aliceUid, authResp);

const commitment = computeProfileKeyCommitment(bobUid, bobProfileKey);
const version = computeProfileKeyVersion(commitment);
const pkReqCtx = createProfileKeyCredentialRequest(bobUid, bobProfileKey);
const pkResp = issueProfileKeyCredential(serverSecret, bobUid, commitment, pkReqCtx.request);
const pkCred = receiveProfileKeyCredential(serverPublic, pkReqCtx, pkResp);

const ctxAuth = buildRequestContext('FETCH_MEMBERS', groupId, 0);
const authPres = createAuthCredentialPresentation(serverPublic, groupSecret, authCred, ctxAuth);

const ctxPk = buildRequestContext('ADD_MEMBER', groupId, 1);
const pkPres = createProfileKeyCredentialPresentation(serverPublic, groupSecret, pkCred, ctxPk);

const vectors = {
    generators: {
        G: b64(pointToBytes(gens.G)),
        Gw: b64(pointToBytes(gens.G_w)),
        GwPrime: b64(pointToBytes(gens.G_w_prime)),
        Gx0: b64(pointToBytes(gens.G_x0)),
        Gx1: b64(pointToBytes(gens.G_x1)),
        GV: b64(pointToBytes(gens.G_V)),
        Gy1: b64(pointToBytes(gens.G_y[1])),
        Gy7: b64(pointToBytes(gens.G_y[7])),
        Gm3: b64(pointToBytes(gens.G_m[3])),
        Gm7: b64(pointToBytes(gens.G_m[7])),
        Ga: b64(pointToBytes(gens.G_a)),
        Gba: b64(pointToBytes(gens.G_ba)),
        Gbb: b64(pointToBytes(gens.G_bb)),
        H1: b64(pointToBytes(gens.H1)),
        H2: b64(pointToBytes(gens.H2)),
        H3: b64(pointToBytes(gens.H3)),
    },
    aliceUid,
    aliceUidEncoded: b64(pointToBytes(encodeToGroup(uuidToBytes(aliceUid)))),
    bobUid,
    bobProfileKey: b64(bobProfileKey),
    day,
    gmk: b64(gmk),
    groupPublic: b64(groupPublic),
    groupId,
    serverSecret: {
        auth: {
            w: b64(scalarToBytes(serverSecret.auth.w)),
            wPrime: b64(scalarToBytes(serverSecret.auth.wPrime)),
            x0: b64(scalarToBytes(serverSecret.auth.x0)),
            x1: b64(scalarToBytes(serverSecret.auth.x1)),
            y: serverSecret.auth.y.map(s => b64(scalarToBytes(s))),
        },
        profileKey: {
            w: b64(scalarToBytes(serverSecret.profileKey.w)),
            wPrime: b64(scalarToBytes(serverSecret.profileKey.wPrime)),
            x0: b64(scalarToBytes(serverSecret.profileKey.x0)),
            x1: b64(scalarToBytes(serverSecret.profileKey.x1)),
            y: serverSecret.profileKey.y.map(s => b64(scalarToBytes(s))),
        },
    },
    serverPublic: {
        auth: {cw: b64(serverPublic.auth.cw), i: b64(serverPublic.auth.i)},
        profileKey: {cw: b64(serverPublic.profileKey.cw), i: b64(serverPublic.profileKey.i)},
    },
    authResponse: authCredentialResponseToWire(authResp),
    commitment: b64(profileKeyCommitmentToBytes(commitment)),
    commitmentVersion: version,
    profileKeyRequest: profileKeyRequestToWire(pkReqCtx.request),
    profileKeyResponse: profileKeyResponseToWire(pkResp),
    authPresentationContext: b64(ctxAuth),
    authPresentation: authPresentationToWire(authPres),
    profileKeyPresentationContext: b64(ctxPk),
    profileKeyPresentation: profileKeyPresentationToWire(pkPres),
};

const outPath = resolve(process.argv[2] ?? '../Backend/src/test/resources/group-vectors.json');
mkdirSync(dirname(outPath), {recursive: true});
writeFileSync(outPath, JSON.stringify(vectors, null, 2) + '\n', 'utf8');
console.log(`Wrote group vectors to ${outPath}`);
