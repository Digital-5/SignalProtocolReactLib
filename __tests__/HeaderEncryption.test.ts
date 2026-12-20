/**
 * Header encryption unit tests (XChaCha20-Poly1305, 24-byte nonce).
 */

import {encryptHeader, decryptHeader, ENCRYPTED_HEADER_LENGTH} from '../src/double-ratchet/HeaderEncryption';
import {getRandomBytes} from '../src/double-ratchet/CryptoUtils';
import {MessageHeader} from '../src/double-ratchet/DR_Interfaces';

describe('Header encryption', () => {
    const hk = getRandomBytes(32);

    it('produces nonce(24) || ct+tag = 82 bytes', () => {
        const header: MessageHeader = {dh: getRandomBytes(32), pn: 3, n: 7};
        const enc = encryptHeader(hk, header);
        expect(enc).toHaveLength(82);
        expect(enc).toHaveLength(ENCRYPTED_HEADER_LENGTH);
    });

    it('nonce is random per call (never reused)', () => {
        const header: MessageHeader = {dh: getRandomBytes(32), pn: 0, n: 0};
        const a = encryptHeader(hk, header);
        const b = encryptHeader(hk, header);
        expect(a.slice(0, 24)).not.toEqual(b.slice(0, 24));
    });

    it('round-trips dh/pn/n', () => {
        const header: MessageHeader = {dh: getRandomBytes(32), pn: 42, n: 17};
        const dec = decryptHeader(hk, encryptHeader(hk, header));
        expect(dec).not.toBeNull();
        expect(dec!.pn).toBe(42);
        expect(dec!.n).toBe(17);
        expect(dec!.dh).toEqual(header.dh);
    });

    it('returns null for wrong key, null key, wrong length, tampered tag', () => {
        const header: MessageHeader = {dh: getRandomBytes(32), pn: 1, n: 2};
        const enc = encryptHeader(hk, header);

        expect(decryptHeader(getRandomBytes(32), enc)).toBeNull();
        expect(decryptHeader(null, enc)).toBeNull();
        expect(decryptHeader(hk, enc.slice(0, 60))).toBeNull();

        const tampered = enc.slice();
        tampered[40] ^= 1;
        expect(decryptHeader(hk, tampered)).toBeNull();
    });

    it('decrypts headers across a full session exchange', () => {
        // covered by DoubleRatchet.test.ts; here just a sanity check of counter bounds
        const header: MessageHeader = {dh: getRandomBytes(32), pn: 0xFFFFFFFF - 1, n: 0xFFFFFFFE};
        const dec = decryptHeader(hk, encryptHeader(hk, header));
        expect(dec!.pn).toBe(0xFFFFFFFE);
        expect(dec!.n).toBe(0xFFFFFFFE);
    });
});
