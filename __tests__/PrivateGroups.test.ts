import {
    generateServerSecretParams,
    deriveServerPublicParams,
    generateGroupMasterKey,
    generateProfileKey,
    deriveGroupSecretParams,
    deriveGroupPublicParams,
    deriveGroupIdentifier,
    computeProfileKeyCommitment,
    computeProfileKeyVersion,
    profileKeyCommitmentToBytes,
    profileKeyCommitmentFromBytes,
    encryptUid,
    decryptUid,
    encryptProfileKey,
    decryptProfileKey,
    issueAuthCredential,
    receiveAuthCredential,
    createProfileKeyCredentialRequest,
    issueProfileKeyCredential,
    receiveProfileKeyCredential,
    createAuthCredentialPresentation,
    verifyAuthCredentialPresentation,
    createProfileKeyCredentialPresentation,
    verifyProfileKeyCredentialPresentation,
    buildRequestContext,
    encodeToGroup,
    decodeFromGroup,
    uuidToBytes,
    bytesToUuid,
    serializeServerPublicParams,
    deserializeServerPublicParams,
    serializeAuthCredential,
    deserializeAuthCredential,
    serializeProfileKeyCredential,
    deserializeProfileKeyCredential,
    serializeProfileKeyRequestContext,
    deserializeProfileKeyRequestContext,
    authPresentationToWire,
    authPresentationFromWire,
    profileKeyPresentationToWire,
    profileKeyPresentationFromWire,
    InvalidProofError,
    GroupDecryptionError,
    InvalidSerializedStateError,
} from '../src/index.js';

const ALICE_UID = '11111111-2222-4333-8444-555555555555';
const BOB_UID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const DAY = 20800;

describe('Private Group System cryptography', () => {
    it('round-trips UUID and 16-byte EncodeToG / DecodeFromG deterministically', () => {
        const bytes = uuidToBytes(ALICE_UID);
        expect(bytesToUuid(bytes)).toBe(ALICE_UID);
        const p1 = encodeToGroup(bytes);
        const p2 = encodeToGroup(bytes);
        expect(p1.equals(p2)).toBe(true);
        expect(decodeFromGroup(p1)).toEqual(bytes);
    });

    it('verifies deterministic verifiable encryption of UID and 32-byte split ProfileKey', () => {
        const gmk = generateGroupMasterKey();
        const secret = deriveGroupSecretParams(gmk);
        const pk = generateProfileKey();

        const uidCt1 = encryptUid(secret, ALICE_UID);
        const uidCt2 = encryptUid(secret, ALICE_UID);
        expect(uidCt1).toEqual(uidCt2);
        expect(decryptUid(secret, uidCt1)).toBe(ALICE_UID);

        const pkCt1 = encryptProfileKey(secret, ALICE_UID, pk);
        const pkCt2 = encryptProfileKey(secret, ALICE_UID, pk);
        expect(pkCt1).toEqual(pkCt2);
        expect(decryptProfileKey(secret, ALICE_UID, pkCt1)).toEqual(pk);

        // Wrong UID fails deterministic check
        expect(() => decryptProfileKey(secret, BOB_UID, pkCt1)).toThrow(GroupDecryptionError);

        // Degenerate identity point EA1 = 0 / EB1 = 0 rejected
        expect(() => decryptUid(secret, {ea1: new Uint8Array(32), ea2: uidCt1.ea2})).toThrow(GroupDecryptionError);
        expect(() => decryptProfileKey(secret, ALICE_UID, {
            eb1: new Uint8Array(32),
            eb2: pkCt1.eb2,
            eb3: pkCt1.eb3,
        })).toThrow(GroupDecryptionError);
    });

    it('completes full AuthCredential issuance, presentation, and rejects tampering/replay', () => {
        const serverSecret = generateServerSecretParams();
        const serverPublic = deriveServerPublicParams(serverSecret);

        const resp = issueAuthCredential(serverSecret, ALICE_UID, DAY);
        const cred = receiveAuthCredential(serverPublic, ALICE_UID, resp);

        // Wrong UID during receive must fail π_I verification
        expect(() => receiveAuthCredential(serverPublic, BOB_UID, resp)).toThrow(InvalidProofError);

        // Tampered proof fails
        const badProof = new Uint8Array(resp.proof);
        badProof[0] ^= 0x01;
        expect(() => receiveAuthCredential(serverPublic, ALICE_UID, {...resp, proof: badProof}))
            .toThrow(InvalidProofError);

        const gmk = generateGroupMasterKey();
        const groupSecret = deriveGroupSecretParams(gmk);
        const groupPublic = deriveGroupPublicParams(groupSecret);
        const groupId = deriveGroupIdentifier(groupPublic);

        const ctxFetch = buildRequestContext('FETCH_MEMBERS', groupId, 0);
        const pres = createAuthCredentialPresentation(serverPublic, groupSecret, cred, ctxFetch);

        expect(verifyAuthCredentialPresentation(serverSecret, groupPublic, pres, ctxFetch)).toBe(true);

        // Cross-operation replay (same π_A reused for DELETE_MEMBER) MUST fail!
        const ctxDelete = buildRequestContext('DELETE_MEMBER', groupId, 0);
        expect(verifyAuthCredentialPresentation(serverSecret, groupPublic, pres, ctxDelete)).toBe(false);

        // Wrong groupPublicParams fails
        const otherPublic = deriveGroupPublicParams(deriveGroupSecretParams(generateGroupMasterKey()));
        expect(verifyAuthCredentialPresentation(serverSecret, otherPublic, pres, ctxFetch)).toBe(false);

        // Tampered redemptionDay fails
        expect(verifyAuthCredentialPresentation(
            serverSecret, groupPublic, {...pres, redemptionDay: DAY + 1}, ctxFetch
        )).toBe(false);
    });

    it('completes blind ProfileKeyCredential issuance (32B split), presentation, and rejects mismatches', () => {
        const serverSecret = generateServerSecretParams();
        const serverPublic = deriveServerPublicParams(serverSecret);

        const bobPk = generateProfileKey();
        const commitment = computeProfileKeyCommitment(BOB_UID, bobPk);
        const version = computeProfileKeyVersion(commitment);
        expect(version.length).toBeGreaterThan(20);
        expect(profileKeyCommitmentFromBytes(profileKeyCommitmentToBytes(commitment))).toEqual(commitment);

        // Alice (knowing Bob's ProfileKey) requests a blinded ProfileKeyCredential for Bob
        const reqCtx = createProfileKeyCredentialRequest(BOB_UID, bobPk);
        const resp = issueProfileKeyCredential(serverSecret, BOB_UID, commitment, reqCtx.request);
        const cred = receiveProfileKeyCredential(serverPublic, reqCtx, resp);

        // Wrong commitment on server rejects π_B
        const otherCommitment = computeProfileKeyCommitment(BOB_UID, generateProfileKey());
        expect(() => issueProfileKeyCredential(serverSecret, BOB_UID, otherCommitment, reqCtx.request))
            .toThrow(InvalidProofError);

        // Presentation for adding Bob to a group
        const groupSecret = deriveGroupSecretParams(generateGroupMasterKey());
        const groupPublic = deriveGroupPublicParams(groupSecret);
        const groupId = deriveGroupIdentifier(groupPublic);
        const ctxAdd = buildRequestContext('ADD_MEMBER', groupId, 1);

        const pres = createProfileKeyCredentialPresentation(serverPublic, groupSecret, cred, ctxAdd);
        expect(verifyProfileKeyCredentialPresentation(serverSecret, groupPublic, pres, ctxAdd)).toBe(true);

        // Replay to different revision fails
        const ctxWrongRev = buildRequestContext('ADD_MEMBER', groupId, 2);
        expect(verifyProfileKeyCredentialPresentation(serverSecret, groupPublic, pres, ctxWrongRev)).toBe(false);

        // Decrypting ciphertexts recovers Bob's exact UID and 32-byte ProfileKey
        const recoveredUid = decryptUid(groupSecret, pres.uidCiphertext);
        expect(recoveredUid).toBe(BOB_UID);
        const recoveredPk = decryptProfileKey(groupSecret, recoveredUid, pres.profileKeyCiphertext);
        expect(recoveredPk).toEqual(bobPk);
    });

    it('round-trips strict serialization for group credentials and wire presentations', () => {
        const serverSecret = generateServerSecretParams();
        const serverPublic = deriveServerPublicParams(serverSecret);
        expect(deserializeServerPublicParams(serializeServerPublicParams(serverPublic))).toEqual(serverPublic);

        const authCred = receiveAuthCredential(serverPublic, ALICE_UID, issueAuthCredential(serverSecret, ALICE_UID, DAY));
        expect(deserializeAuthCredential(serializeAuthCredential(authCred))).toEqual(authCred);

        const pk = generateProfileKey();
        const commitment = computeProfileKeyCommitment(ALICE_UID, pk);
        const reqCtx = createProfileKeyCredentialRequest(ALICE_UID, pk);
        expect(deserializeProfileKeyRequestContext(serializeProfileKeyRequestContext(reqCtx))).toEqual(reqCtx);

        const pkCred = receiveProfileKeyCredential(
            serverPublic, reqCtx, issueProfileKeyCredential(serverSecret, ALICE_UID, commitment, reqCtx.request)
        );
        expect(deserializeProfileKeyCredential(serializeProfileKeyCredential(pkCred))).toEqual(pkCred);

        const groupSecret = deriveGroupSecretParams(generateGroupMasterKey());
        const ctx = buildRequestContext('CREATE_GROUP', deriveGroupIdentifier(deriveGroupPublicParams(groupSecret)), 0);
        const authPres = createAuthCredentialPresentation(serverPublic, groupSecret, authCred, ctx);
        expect(authPresentationFromWire(authPresentationToWire(authPres))).toEqual(authPres);

        const pkPres = createProfileKeyCredentialPresentation(serverPublic, groupSecret, pkCred, ctx);
        expect(profileKeyPresentationFromWire(profileKeyPresentationToWire(pkPres))).toEqual(pkPres);

        expect(() => deserializeAuthCredential('{"v":2,"type":"auth-credential"}'))
            .toThrow(InvalidSerializedStateError);
    });
});
