/**
 * Public in-memory types of the protocol library.
 * All byte fields are Uint8Array; serialization to strings happens only
 * through the explicit serialization and deserialization functions.
 */

import type {DRState} from './double-ratchet/DR_Interfaces.js';
import type {RatchetSuite} from './ratchet-adapter.js';

/** X25519 identity key pair (used for DH and XEdDSA). Private key is clamped. */
export interface Identity {
    publicKey: Uint8Array;   // 32 bytes, Montgomery u
    privateKey: Uint8Array;  // 32 bytes, clamped scalar
}

/** Signed EC prekey (medium-term). */
export interface SignedPreKey {
    id: number;              // unsigned 32-bit
    publicKey: Uint8Array;   // 32 bytes
    privateKey: Uint8Array;  // 32 bytes
    signature: Uint8Array;   // 64 bytes, XEdDSA over EncodeEC(publicKey)
    createdAt: number;       // ms since epoch
}

/** ML-KEM-1024 prekey, last-resort or signed one-time. */
export interface KemPreKey {
    id: number;              // unsigned 32-bit, shares the IdKEM counter for both kinds
    publicKey: Uint8Array;   // 1568 bytes
    privateKey: Uint8Array;  // 3168 bytes
    signature: Uint8Array;   // 64 bytes, XEdDSA over EncodeKEM(publicKey)
    lastResort: boolean;
    createdAt: number;       // ms since epoch
}

/** One-time EC prekey. */
export interface OneTimePreKey {
    id: number;              // unsigned 32-bit
    publicKey: Uint8Array;   // 32 bytes
    privateKey: Uint8Array;  // 32 bytes
}

/** A Double-Ratchet message (encrypted header + body). */
export interface RatchetMessage {
    header: Uint8Array;      // 82 bytes: 24-byte nonce || 58-byte header ciphertext and tag
    ciphertext: Uint8Array;  // >= 28 bytes: 12-byte IV || ct || 16-byte tag
}

/** PQXDH fields the initiator attaches until the first reply is received. */
export interface PendingPreKey {
    identityKey: Uint8Array;    // 32 bytes, IKA public (raw u)
    ephemeralKey: Uint8Array;   // 32 bytes, EKA public
    kemCiphertext: Uint8Array;  // 1568 bytes
    signedPreKeyId: number;
    kemPreKeyId: number;
    oneTimePreKeyId?: number;
}

/** First message of a PQXDH session (Alice → Bob). */
export interface InitialMessage {
    version: 1;
    identityKey: Uint8Array;    // 32 bytes, IKA public
    ephemeralKey: Uint8Array;   // 32 bytes, EKA public
    kemCiphertext: Uint8Array;  // 1568 bytes
    signedPreKeyId: number;
    kemPreKeyId: number;
    oneTimePreKeyId?: number;
    message: RatchetMessage;
}

/** An established session with one peer device. */
export interface Session {
    version: 1;
    /** Ratchet algorithm suite (defaults to DR_HE_V1 when omitted). */
    suite?: RatchetSuite;
    /** Associated data: EncodeEC(IKA) || EncodeEC(IKB), 66 bytes. */
    ad: Uint8Array;
    /** Peer's identity public key (raw 32-byte u). */
    remoteIdentityKey: Uint8Array;
    /** Ratchet state (opaque; treat as internal). */
    state: DRState;
    /** PQXDH fields still to attach; null once a reply was received. */
    pendingPreKey: PendingPreKey | null;
}

/** Keys the responder passes to pqxdhRespond (app looks them up by id). */
export interface ResponderKeys {
    signedPreKey: SignedPreKey;
    kemPreKey: KemPreKey;
    oneTimePreKey?: OneTimePreKey;
}

// ---------------------------------------------------------------------------
// Wire DTOs (shared with the backend). Byte fields are standard padded base64.
// ---------------------------------------------------------------------------

export interface PublicKeyUpload {
    identityKey: string;  // b64(EncodeEC(IK)), 33 bytes decoded, prefix 0x05
    signedPreKey: {
        id: number;
        publicKey: string;  // b64(EncodeEC(SPK)), 33 bytes
        signature: string;  // b64(64-byte XEdDSA signature)
    };
    kemPreKey: {
        id: number;
        publicKey: string;  // b64(EncodeKEM(pk)), 1569 bytes, prefix 0x0A
        signature: string;
        lastResort: true;
    };
    oneTimePreKeys: { id: number; publicKey: string }[];
    oneTimeKemPreKeys: { id: number; publicKey: string; signature: string }[];
}

/** Exactly what GET /api/v1/keys/{userId}/{deviceId}/bundle returns. */
export interface PreKeyBundle {
    identityKey: string;
    signedPreKey: { id: number; publicKey: string; signature: string };
    kemPreKey: { id: number; publicKey: string; signature: string; lastResort: boolean };
    oneTimePreKey?: { id: number; publicKey: string } | null;
}

/** POST /api/v1/messages body. Content comes from serializeMessage. */
export interface SendEnvelope {
    recipientUserId: string;
    recipientDeviceId: number;
    type: 'INITIAL' | 'RATCHET';
    content: string;
}

/** A queued envelope returned by POST or GET /api/v1/messages. */
export interface Envelope extends SendEnvelope {
    id: number;
    senderUserId: string;
    senderDeviceId: number;
}
