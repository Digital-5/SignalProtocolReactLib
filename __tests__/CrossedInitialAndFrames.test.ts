import {
    generateIdentity,
    generateSignedPreKey,
    generateLastResortKemPreKey,
    generateOneTimePreKeys,
    generateOneTimeKemPreKeys,
    toPublicUpload,
    pqxdhInitiate,
    encrypt,
    receivePeerMessage,
    isOurInitiationPreferred,
    encodeInnerFrame,
    decodeInnerFrame,
    InvalidSerializedStateError,
    type PreKeyBundle,
    type Session,
    type InitialMessage,
    type ResponderKeys,
} from '../src/index.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

async function makeUser() {
    const identity = generateIdentity();
    const spk = generateSignedPreKey(identity, 1);
    const lrKem = await generateLastResortKemPreKey(identity, 1);
    const otks = generateOneTimePreKeys(2, 2);
    const kemOtks = await generateOneTimeKemPreKeys(identity, 2, 2);
    const upload = toPublicUpload(identity, spk, lrKem, otks, kemOtks);
    const bundle: PreKeyBundle = {
        identityKey: upload.identityKey,
        signedPreKey: upload.signedPreKey,
        kemPreKey: {...upload.oneTimeKemPreKeys[0], lastResort: false},
        oneTimePreKey: upload.oneTimePreKeys[0],
    };
    const resolveKeys = (msg: InitialMessage): ResponderKeys => {
        const kem = msg.kemPreKeyId === lrKem.id
            ? lrKem
            : kemOtks.find(k => k.id === msg.kemPreKeyId)!;
        const otk = msg.oneTimePreKeyId !== undefined
            ? otks.find(k => k.id === msg.oneTimePreKeyId)
            : undefined;
        return {signedPreKey: spk, kemPreKey: kem, oneTimePreKey: otk};
    };
    return {identity, bundle, resolveKeys};
}

describe('Crossed INITIAL PQXDH handshakes', () => {
    it('converges deterministically when both peers initiate simultaneously', async () => {
        const alice = await makeUser();
        const bob = await makeUser();

        // Both initiate before receiving the other's message
        const aliceInit = await pqxdhInitiate(alice.identity, bob.bundle, enc.encode('hi bob'));
        const bobInit = await pqxdhInitiate(bob.identity, alice.bundle, enc.encode('hi alice'));

        // Alice sends a second message before hearing back (still carrying InitialMessage)
        const aliceSecond = await encrypt(aliceInit.session, enc.encode('alice follow-up'));
        // Bob also sends a second message before hearing back
        const bobSecond = await encrypt(bobInit.session, enc.encode('bob follow-up'));

        let alicePrimary: Session | null = aliceSecond.session;
        let aliceSecondary: Session | null = null;
        let bobPrimary: Session | null = bobSecond.session;
        let bobSecondary: Session | null = null;

        // Alice receives Bob's two initial messages
        const aRecv1 = await receivePeerMessage(
            alice.identity, alicePrimary, aliceSecondary, bobInit.initialMessage, alice.resolveKeys
        );
        expect(dec.decode(aRecv1.plaintext)).toBe('hi alice');
        alicePrimary = aRecv1.primarySession;
        aliceSecondary = aRecv1.secondarySession;

        const aRecv2 = await receivePeerMessage(
            alice.identity, alicePrimary, aliceSecondary, bobSecond.message, alice.resolveKeys
        );
        expect(dec.decode(aRecv2.plaintext)).toBe('bob follow-up');
        alicePrimary = aRecv2.primarySession;
        aliceSecondary = aRecv2.secondarySession;

        // Bob receives Alice's two initial messages
        const bRecv1 = await receivePeerMessage(
            bob.identity, bobPrimary, bobSecondary, aliceInit.initialMessage, bob.resolveKeys
        );
        expect(dec.decode(bRecv1.plaintext)).toBe('hi bob');
        bobPrimary = bRecv1.primarySession;
        bobSecondary = bRecv1.secondarySession;

        const bRecv2 = await receivePeerMessage(
            bob.identity, bobPrimary, bobSecondary, aliceSecond.message, bob.resolveKeys
        );
        expect(dec.decode(bRecv2.plaintext)).toBe('alice follow-up');
        bobPrimary = bRecv2.primarySession;
        bobSecondary = bRecv2.secondarySession;

        // Both must agree on who initiated the primary session
        const alicePreferred = isOurInitiationPreferred(alice.identity.publicKey, bob.identity.publicKey);
        const bobPreferred = isOurInitiationPreferred(bob.identity.publicKey, alice.identity.publicKey);
        expect(alicePreferred).toBe(!bobPreferred);

        // Now exchange messages on the converged primary sessions in both directions
        if (alicePreferred) {
            const bReply = await encrypt(bobPrimary!, enc.encode('converged from bob'));
            bobPrimary = bReply.session;
            const aGot = await receivePeerMessage(
                alice.identity, alicePrimary, aliceSecondary, bReply.message, alice.resolveKeys
            );
            expect(dec.decode(aGot.plaintext)).toBe('converged from bob');
            alicePrimary = aGot.primarySession;

            const aReply = await encrypt(alicePrimary, enc.encode('converged from alice'));
            alicePrimary = aReply.session;
            const bGot = await receivePeerMessage(
                bob.identity, bobPrimary, bobSecondary, aReply.message, bob.resolveKeys
            );
            expect(dec.decode(bGot.plaintext)).toBe('converged from alice');
        } else {
            const aReply = await encrypt(alicePrimary!, enc.encode('converged from alice'));
            alicePrimary = aReply.session;
            const bGot = await receivePeerMessage(
                bob.identity, bobPrimary, bobSecondary, aReply.message, bob.resolveKeys
            );
            expect(dec.decode(bGot.plaintext)).toBe('converged from alice');
            bobPrimary = bGot.primarySession;

            const bReply = await encrypt(bobPrimary, enc.encode('converged from bob'));
            bobPrimary = bReply.session;
            const aGot = await receivePeerMessage(
                alice.identity, alicePrimary, aliceSecondary, bReply.message, alice.resolveKeys
            );
            expect(dec.decode(aGot.plaintext)).toBe('converged from bob');
        }
    });
});

describe('Inner typed message frames', () => {
    it('round-trips all frame variants', () => {
        const frames = [
            {t: 'dm' as const, text: 'hello'},
            {t: 'grp_msg' as const, gid: 'abc', gmk: 'def', msgId: 'm1', text: 'hi group', ts: 1700000000},
            {t: 'grp_invite' as const, gid: 'abc', gmk: 'def', name: 'Team', profileKey: 'pk'},
            {t: 'profile_key' as const, key: 'pk32'},
        ];
        for (const f of frames) {
            expect(decodeInnerFrame(encodeInnerFrame(f))).toEqual(f);
        }
    });

    it('treats legacy unframed text and arbitrary JSON as dm', () => {
        expect(decodeInnerFrame(enc.encode('plain legacy message'))).toEqual({t: 'dm', text: 'plain legacy message'});
        expect(decodeInnerFrame(enc.encode('{"hello":1}'))).toEqual({t: 'dm', text: '{"hello":1}'});
    });

    it('rejects malformed marked frames', () => {
        expect(() => decodeInnerFrame(enc.encode('{"_d5f":1,"t":"grp_msg","gid":123}')))
            .toThrow(InvalidSerializedStateError);
        expect(() => decodeInnerFrame(enc.encode('{"_d5f":1,"t":"unknown"}')))
            .toThrow(InvalidSerializedStateError);
    });
});
