import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {
    createAuthToken,
    generateIdentity,
    generateSignedPreKey,
    generateLastResortKemPreKey,
    generateOneTimePreKeys,
    generateOneTimeKemPreKeys,
    toPublicUpload,
    pqxdhInitiate,
    receivePeerMessage,
    serializeMessage,
    deserializeMessage,
    messageType,
    encodeInnerFrame,
    decodeInnerFrame,
    generateProfileKey,
    generateGroupMasterKey,
    deriveGroupSecretParams,
    deriveGroupPublicParams,
    deriveGroupIdentifier,
    computeProfileKeyCommitment,
    profileKeyCommitmentToBytes,
    computeProfileKeyVersion,
    receiveAuthCredential,
    createProfileKeyCredentialRequest,
    receiveProfileKeyCredential,
    createAuthCredentialPresentation,
    createProfileKeyCredentialPresentation,
    encryptUid,
    decryptUid,
    decryptProfileKey,
    uidCiphertextToBytes,
    uidCiphertextFromBytes,
    profileKeyCiphertextFromBytes,
    buildRequestContext,
    authCredentialResponseFromWire,
    profileKeyRequestToWire,
    profileKeyResponseFromWire,
    authPresentationToWire,
    profileKeyPresentationToWire,
} from '../dist/index.js';

const url = process.argv[2]?.replace(/\/$/, '');
assert(url, 'Usage: node scripts/test-groups-backend.mjs http://localhost:8080/api/v1');

const b64 = u8 => Buffer.from(u8).toString('base64');
const fromB64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const utf8 = s => new TextEncoder().encode(s);
const concat = (a, b) => {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
};

async function req(path, {method = 'GET', body, user, status = 200} = {}) {
    const res = await fetch(url + path, {
        method,
        headers: {
            ...(user ? {Authorization: `Bearer ${createAuthToken(user.identity, user.id)}`} : {}),
            ...(body !== undefined ? {'Content-Type': 'application/json'} : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(10_000),
    });
    const text = await res.text();
    assert.equal(res.status, status, `${method} ${path} -> ${res.status}: ${text}`);
    return text ? JSON.parse(text) : null;
}

async function registerUser() {
    const username = `grp${randomBytes(6).toString('hex')}`;
    const identity = generateIdentity();
    const signedPreKey = generateSignedPreKey(identity, 1);
    const lastResort = await generateLastResortKemPreKey(identity, 1);
    const ecKeys = generateOneTimePreKeys(2, 3);
    const kemKeys = await generateOneTimeKemPreKeys(identity, 2, 3);
    const upload = toPublicUpload(identity, signedPreKey, lastResort, ecKeys, kemKeys);
    const res = await fetch(url + '/account/register', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({username, ...upload}),
    });
    assert.equal(res.status, 200);
    const id = (await res.text()).replace(/^"|"$/g, '').trim();
    const profileKey = generateProfileKey();
    const commitment = computeProfileKeyCommitment(id, profileKey);
    const version = computeProfileKeyVersion(commitment);
    const user = {id, username, identity, signedPreKey, lastResort, ecKeys, kemKeys, profileKey, commitment, version};
    // Register ProfileKeyCommitment (authenticated)
    await req('/credentials/profile-key-commitment', {
        method: 'PUT',
        user,
        status: 204,
        body: {version, commitment: b64(profileKeyCommitmentToBytes(commitment))},
    });
    return user;
}

// 1. Fetch ServerPublicParams anonymously
const rawParams = await req('/credentials/params');
const serverPublic = {
    version: 1,
    auth: {cw: fromB64(rawParams.auth.cw), i: fromB64(rawParams.auth.i)},
    profileKey: {cw: fromB64(rawParams.profileKey.cw), i: fromB64(rawParams.profileKey.i)},
};

// 2. Register Alice, Bob, Charlie and fetch AuthCredentials
const [alice, bob, charlie] = await Promise.all([registerUser(), registerUser(), registerUser()]);

async function getAuthCred(user) {
    const wire = await req('/credentials/auth', {user});
    return receiveAuthCredential(serverPublic, user.id, authCredentialResponseFromWire(wire));
}

async function getProfileKeyCred(targetUser) {
    const ctx = createProfileKeyCredentialRequest(targetUser.id, targetUser.profileKey);
    // MUST work without JWT!
    const wire = await req('/credentials/profile-key', {
        method: 'POST',
        body: {
            userId: targetUser.id,
            version: targetUser.version,
            request: profileKeyRequestToWire(ctx.request),
        },
    });
    return receiveProfileKeyCredential(serverPublic, ctx, profileKeyResponseFromWire(wire));
}

const [aliceAuth, bobAuth, charlieAuth] = await Promise.all([
    getAuthCred(alice), getAuthCred(bob), getAuthCred(charlie),
]);

// 3. Verify accidental Authorization header on anonymous endpoints is REJECTED (400)
await req('/credentials/profile-key', {method: 'POST', user: alice, status: 400, body: {}});
await req('/groups', {method: 'POST', user: alice, status: 400, body: {}});

// 4. Blind-issue ProfileKeyCredentials anonymously
const alicePkCred = await getProfileKeyCred(alice);
const bobPkCred = await getProfileKeyCred(bob);
const charliePkCred = await getProfileKeyCred(charlie);

// 5. Alice creates a private group with Alice (ADMIN) and Bob (MEMBER)
const gmk = generateGroupMasterKey();
const groupSecret = deriveGroupSecretParams(gmk);
const groupPublic = deriveGroupPublicParams(groupSecret);
const groupId = deriveGroupIdentifier(groupPublic);

const ctxCreate = buildRequestContext('CREATE_GROUP', groupId, 0);
const createAuthPres = createAuthCredentialPresentation(serverPublic, groupSecret, aliceAuth, ctxCreate);
const aliceMemberPres = createProfileKeyCredentialPresentation(serverPublic, groupSecret, alicePkCred, ctxCreate);
const bobMemberPres = createProfileKeyCredentialPresentation(serverPublic, groupSecret, bobPkCred, ctxCreate);

// Duplicate member in CreateGroup must be rejected (400)
await req('/groups', {
    method: 'POST',
    status: 400,
    body: {
        groupPublicParams: b64(groupPublic),
        auth: authPresentationToWire(createAuthPres),
        members: [
            {presentation: profileKeyPresentationToWire(aliceMemberPres), role: 'ADMIN'},
            {presentation: profileKeyPresentationToWire(aliceMemberPres), role: 'MEMBER'},
        ],
    },
});

const created = await req('/groups', {
    method: 'POST',
    status: 201,
    body: {
        groupPublicParams: b64(groupPublic),
        auth: authPresentationToWire(createAuthPres),
        members: [
            {presentation: profileKeyPresentationToWire(aliceMemberPres), role: 'ADMIN'},
            {presentation: profileKeyPresentationToWire(bobMemberPres), role: 'MEMBER'},
        ],
    },
});
assert.equal(created.groupId, groupId);
assert.equal(created.revision, 0);

// 6. Bob fetches roster anonymously and decrypts Alice + Bob
const ctxFetch = buildRequestContext('FETCH_MEMBERS', groupId, 0);
const bobFetchPres = createAuthCredentialPresentation(serverPublic, groupSecret, bobAuth, ctxFetch);
const roster0 = await req(`/groups/${groupId}/members/fetch`, {
    method: 'POST',
    body: {auth: authPresentationToWire(bobFetchPres)},
});
assert.equal(roster0.revision, 0);
assert.equal(roster0.members.length, 2);
const decrypted0 = roster0.members.map(m => {
    const uid = decryptUid(groupSecret, uidCiphertextFromBytes(fromB64(m.uidCiphertext)));
    const pk = m.profileKeyCiphertext
        ? decryptProfileKey(groupSecret, uid, profileKeyCiphertextFromBytes(fromB64(m.profileKeyCiphertext)))
        : null;
    return {uid, pk, role: m.role};
});
assert.deepEqual(decrypted0.find(m => m.uid === alice.id)?.pk, alice.profileKey);
assert.deepEqual(decrypted0.find(m => m.uid === bob.id)?.pk, bob.profileKey);

// 7. Replay attack check: reusing Bob's FETCH_MEMBERS π_A on DELETE_MEMBER must fail (401)!
const bobUidCtBytes = uidCiphertextToBytes(encryptUid(groupSecret, bob.id));
await req(`/groups/${groupId}/members`, {
    method: 'DELETE',
    status: 401,
    body: {
        expectedRevision: 0,
        auth: authPresentationToWire(bobFetchPres),
        targetUidCiphertext: b64(bobUidCtBytes),
    },
});

// 8. Alice invites Charlie without Charlie's profile key (revision 0 -> 1)
const charlieUidCtBytes = uidCiphertextToBytes(encryptUid(groupSecret, charlie.id));
const ctxInvite = buildRequestContext('INVITE_MEMBER', groupId, 0, concat(charlieUidCtBytes, utf8('MEMBER')));
const invRes = await req(`/groups/${groupId}/invites`, {
    method: 'POST',
    body: {
        expectedRevision: 0,
        auth: authPresentationToWire(createAuthCredentialPresentation(serverPublic, groupSecret, aliceAuth, ctxInvite)),
        uidCiphertext: b64(charlieUidCtBytes),
        role: 'MEMBER',
    },
});
assert.equal(invRes.revision, 1);

// 9. Charlie (invited) CAN fetch roster, CANNOT delete Bob (403), CAN accept via PUT /profile-key (rev 1 -> 2)
const charlieFetchPres = createAuthCredentialPresentation(serverPublic, groupSecret, charlieAuth, ctxFetch);
const roster1 = await req(`/groups/${groupId}/members/fetch`, {
    method: 'POST',
    body: {auth: authPresentationToWire(charlieFetchPres)},
});
assert.equal(roster1.members.length, 3);
assert.equal(roster1.members.filter(m => m.profileKeyCiphertext === null).length, 1);

const ctxCharlieDelBob = buildRequestContext('DELETE_MEMBER', groupId, 1, bobUidCtBytes);
await req(`/groups/${groupId}/members`, {
    method: 'DELETE',
    status: 403,
    body: {
        expectedRevision: 1,
        auth: authPresentationToWire(createAuthCredentialPresentation(serverPublic, groupSecret, charlieAuth, ctxCharlieDelBob)),
        targetUidCiphertext: b64(bobUidCtBytes),
    },
});

const ctxAccept = buildRequestContext('UPDATE_PROFILE_KEY', groupId, 1, charlieUidCtBytes);
const accRes = await req(`/groups/${groupId}/profile-key`, {
    method: 'PUT',
    body: {
        expectedRevision: 1,
        auth: authPresentationToWire(createAuthCredentialPresentation(serverPublic, groupSecret, charlieAuth, ctxAccept)),
        profileKey: profileKeyPresentationToWire(createProfileKeyCredentialPresentation(serverPublic, groupSecret, charliePkCred, ctxAccept)),
    },
});
assert.equal(accRes.revision, 2);

// 10. Bob and Charlie exchange crossed-INITIAL group messages via PQXDH + Double Ratchet over /messages
const bobBundle = await req(`/keys/${bob.id}/1/bundle`, {user: charlie});
const charlieBundle = await req(`/keys/${charlie.id}/1/bundle`, {user: bob});
const frameFromBob = encodeInnerFrame({t: 'grp_msg', gid: groupId, gmk: b64(gmk), msgId: 'm-bob', text: 'hey group from bob', ts: Date.now()});
const frameFromCharlie = encodeInnerFrame({t: 'grp_msg', gid: groupId, gmk: b64(gmk), msgId: 'm-charlie', text: 'hey group from charlie', ts: Date.now()});
const bInit = await pqxdhInitiate(bob.identity, charlieBundle, frameFromBob);
const cInit = await pqxdhInitiate(charlie.identity, bobBundle, frameFromCharlie);

await req('/messages', {
    method: 'POST', user: bob, status: 201,
    body: {recipientUserId: charlie.id, recipientDeviceId: 1, type: messageType(bInit.initialMessage), content: serializeMessage(bInit.initialMessage)},
});
await req('/messages', {
    method: 'POST', user: charlie, status: 201,
    body: {recipientUserId: bob.id, recipientDeviceId: 1, type: messageType(cInit.initialMessage), content: serializeMessage(cInit.initialMessage)},
});

const bobInbox = await req('/messages', {user: bob});
const charlieInbox = await req('/messages', {user: charlie});
const resolveKeys = u => m => ({
    signedPreKey: u.signedPreKey,
    kemPreKey: m.kemPreKeyId === u.lastResort.id ? u.lastResort : u.kemKeys.find(k => k.id === m.kemPreKeyId),
    oneTimePreKey: m.oneTimePreKeyId !== undefined ? u.ecKeys.find(k => k.id === m.oneTimePreKeyId) : undefined,
});
const bobGot = await receivePeerMessage(bob.identity, bInit.session, null, deserializeMessage(bobInbox[0].content), resolveKeys(bob));
const charlieGot = await receivePeerMessage(charlie.identity, cInit.session, null, deserializeMessage(charlieInbox[0].content), resolveKeys(charlie));
assert.equal(decodeInnerFrame(bobGot.plaintext).text, 'hey group from charlie');
assert.equal(decodeInnerFrame(charlieGot.plaintext).text, 'hey group from bob');

// 11. Revision conflict (409), Bob leaves (rev 2->3), Alice removes Charlie (rev 3->4), Alice leaves -> group deleted (404)
await req(`/groups/${groupId}/members`, {
    method: 'DELETE',
    status: 409,
    body: {
        expectedRevision: 0,
        auth: authPresentationToWire(bobFetchPres),
        targetUidCiphertext: b64(bobUidCtBytes),
    },
});

const ctxBobLeave = buildRequestContext('DELETE_MEMBER', groupId, 2, bobUidCtBytes);
const del1 = await req(`/groups/${groupId}/members`, {
    method: 'DELETE',
    body: {
        expectedRevision: 2,
        auth: authPresentationToWire(createAuthCredentialPresentation(serverPublic, groupSecret, bobAuth, ctxBobLeave)),
        targetUidCiphertext: b64(bobUidCtBytes),
    },
});
assert.equal(del1.revision, 3);
assert.equal(del1.deleted, false);

const ctxAliceRemCharlie = buildRequestContext('DELETE_MEMBER', groupId, 3, charlieUidCtBytes);
const del2 = await req(`/groups/${groupId}/members`, {
    method: 'DELETE',
    body: {
        expectedRevision: 3,
        auth: authPresentationToWire(createAuthCredentialPresentation(serverPublic, groupSecret, aliceAuth, ctxAliceRemCharlie)),
        targetUidCiphertext: b64(charlieUidCtBytes),
    },
});
assert.equal(del2.revision, 4);
assert.equal(del2.deleted, false);

const aliceUidCtBytes = uidCiphertextToBytes(encryptUid(groupSecret, alice.id));
const ctxAliceLeave = buildRequestContext('DELETE_MEMBER', groupId, 4, aliceUidCtBytes);
const del3 = await req(`/groups/${groupId}/members`, {
    method: 'DELETE',
    body: {
        expectedRevision: 4,
        auth: authPresentationToWire(createAuthCredentialPresentation(serverPublic, groupSecret, aliceAuth, ctxAliceLeave)),
        targetUidCiphertext: b64(aliceUidCtBytes),
    },
});
assert.equal(del3.deleted, true);

// Group is now gone (404)
await req(`/groups/${groupId}/members/fetch`, {
    method: 'POST',
    status: 404,
    body: {auth: authPresentationToWire(createAuthCredentialPresentation(serverPublic, groupSecret, aliceAuth, ctxFetch))},
});

console.log('Private groups 3-client HTTP interoperability test passed!');
