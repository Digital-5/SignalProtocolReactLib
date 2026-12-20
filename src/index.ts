/**
 * Signal Protocol React Library
 * Spec-compliant (Double Ratchet Rev.4 HE variant, PQXDH Rev.3, XEdDSA Rev.1)
 * TypeScript implementation for React Native + Node.
 *
 * The consuming app must install `react-native-get-random-values` and import it
 * as the very first import in its entry file (it provides
 * globalThis.crypto.getRandomValues for @noble on React Native).
 */

export * from './errors.js';
export * from './types.js';
export {
    generateIdentity,
    generateSignedPreKey,
    generateLastResortKemPreKey,
    generateOneTimePreKeys,
    generateOneTimeKemPreKeys,
    toPublicUpload,
    pqxdhInitiate,
    pqxdhRespond,
    encrypt,
    decrypt,
    isInitialMessage,
    messageType,
    isOurInitiationPreferred,
    receivePeerMessage,
    createAuthToken,
    fingerprint,
    encodeEC,
    encodeKEM,
    ENCODE_EC_PREFIX,
    ENCODE_KEM_PREFIX,
    ENCODE_EC_LENGTH,
    ENCODE_KEM_LENGTH,
    MLKEM_PUBLIC_KEY_LENGTH,
    MLKEM_PRIVATE_KEY_LENGTH,
    MLKEM_CIPHERTEXT_LENGTH,
    SIGNATURE_LENGTH,
    CURVE_KEY_LENGTH,
    AD_LENGTH,
    AUTH_TOKEN_MAX_TTL_SECONDS,
} from './protocol.js';
export {
    serializeIdentity,
    deserializeIdentity,
    serializeSignedPreKey,
    deserializeSignedPreKey,
    serializeKemPreKey,
    deserializeKemPreKey,
    serializeOneTimePreKey,
    deserializeOneTimePreKey,
    serializeSession,
    deserializeSession,
    serializeMessage,
    deserializeMessage,
} from './serialization.js';
export {drHeAdapter} from './ratchet-adapter.js';
export type {RatchetSuite, RatchetAdapter} from './ratchet-adapter.js';
export {encodeInnerFrame, decodeInnerFrame} from './frames.js';
export type {InnerFrame} from './frames.js';
export type {ReceivePeerResult} from './protocol.js';
export {MAX_SKIP, MAX_SKIPPED_TOTAL} from './double-ratchet/DR_Ratchet_HE.js';
export {ENCRYPTED_HEADER_LENGTH} from './double-ratchet/HeaderEncryption.js';
export * from './groups/index.js';

// Legacy hex helpers (backward compatibility only)
export {
    StringKeyPair,
    generateX25519Keys,
    generateKyberKeyPair,
    encapsulateKyber,
    decapsulateKyber,
    signKey,
    signBytes,
    verifySignature,
    verifyBytes,
    stringDiffieHellman,
    stringHKDF,
} from './pqxdh/interfaces/CryptoInterface.js';
export {HexStringToUInt8Array, UInt8ArrayToHexString} from './pqxdh/algorithms/CryptoMath.js';
