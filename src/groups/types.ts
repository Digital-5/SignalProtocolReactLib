/**
 * Public in-memory types for the Signal Private Group System (32-byte split
 * ProfileKey variant, 7-attribute ProfileKeyCredential, 4-point commitment,
 * 3-point ProfileKeyCiphertext with independent masking scalars b_a, b_b).
 */

export type GroupRole = 'ADMIN' | 'MEMBER';

export interface IssuerPublicParams {
    readonly cw: Uint8Array; // 32 B Ristretto point
    readonly i: Uint8Array;  // 32 B Ristretto point
}

export interface ServerPublicParams {
    readonly version: 1;
    readonly auth: IssuerPublicParams;
    readonly profileKey: IssuerPublicParams;
}

/** Server secret params (used in tests and reference verification). */
export interface IssuerSecretKey {
    readonly w: bigint;
    readonly wPrime: bigint;
    readonly x0: bigint;
    readonly x1: bigint;
    readonly y: ReadonlyArray<bigint>; // length 4 (auth) or 7 (profileKey)
}

export interface ServerSecretParams {
    readonly version: 1;
    readonly auth: IssuerSecretKey;
    readonly profileKey: IssuerSecretKey;
}

export interface AuthCredential {
    readonly uid: string;           // RFC 4122 UUID
    readonly redemptionDay: number; // integer epoch day
    readonly t: Uint8Array;         // 32 B scalar
    readonly u: Uint8Array;         // 32 B point
    readonly v: Uint8Array;         // 32 B point
}

export interface AuthCredentialResponse {
    readonly redemptionDay: number;
    readonly t: Uint8Array;
    readonly u: Uint8Array;
    readonly v: Uint8Array;
    readonly proof: Uint8Array;     // π_I: 32 * 9 = 288 B
}

export interface ProfileKeyCommitment {
    readonly j1: Uint8Array; // 32 B
    readonly j2: Uint8Array; // 32 B
    readonly j3: Uint8Array; // 32 B
    readonly j4: Uint8Array; // 32 B
}

/** Ephemeral client state retained between request creation and response decryption. */
export interface ProfileKeyCredentialRequestContext {
    readonly uid: string;
    readonly profileKey: Uint8Array;      // 32 B
    readonly elgamalPrivateKey: Uint8Array; // 32 B scalar y
    readonly request: ProfileKeyCredentialRequest;
}

export interface ProfileKeyCredentialRequest {
    readonly publicKeyY: Uint8Array; // 32 B
    readonly d1: Uint8Array;
    readonly d2: Uint8Array;
    readonly e1: Uint8Array;
    readonly e2: Uint8Array;
    readonly f1: Uint8Array;
    readonly f2: Uint8Array;
    readonly k1: Uint8Array;
    readonly k2: Uint8Array;
    readonly proof: Uint8Array;      // π_B: 32 * 7 = 224 B
}

export interface ProfileKeyCredentialResponse {
    readonly s1: Uint8Array;
    readonly s2: Uint8Array;
    readonly t: Uint8Array;
    readonly u: Uint8Array;
    readonly proof: Uint8Array;      // π_BI: 32 * 13 = 416 B
}

export interface ProfileKeyCredential {
    readonly uid: string;
    readonly profileKey: Uint8Array; // 32 B
    readonly t: Uint8Array;
    readonly u: Uint8Array;
    readonly v: Uint8Array;
}

export interface GroupSecretParams {
    readonly masterKey: Uint8Array; // 32 B
    readonly a: bigint;
    readonly a0: bigint;
    readonly a1: bigint;
    readonly ba: bigint;
    readonly bb: bigint;
    readonly b0: bigint;
    readonly b1: bigint;
}

export interface UidCiphertext {
    readonly ea1: Uint8Array; // 32 B
    readonly ea2: Uint8Array; // 32 B
}

export interface ProfileKeyCiphertext {
    readonly eb1: Uint8Array; // 32 B
    readonly eb2: Uint8Array; // 32 B
    readonly eb3: Uint8Array; // 32 B
}

export interface AuthCredentialPresentation {
    readonly redemptionDay: number;
    readonly uidCiphertext: UidCiphertext;
    readonly cx0: Uint8Array;
    readonly cx1: Uint8Array;
    readonly cy1: Uint8Array;
    readonly cy2: Uint8Array;
    readonly cy3: Uint8Array;
    readonly cy4: Uint8Array;
    readonly cv: Uint8Array;
    readonly cy2Prime: Uint8Array;
    readonly proof: Uint8Array; // π_A: 32 * 13 = 416 B
}

export interface ProfileKeyCredentialPresentation {
    readonly uidCiphertext: UidCiphertext;
    readonly profileKeyCiphertext: ProfileKeyCiphertext;
    readonly cx0: Uint8Array;
    readonly cx1: Uint8Array;
    readonly cy1: Uint8Array;
    readonly cy2: Uint8Array;
    readonly cy3: Uint8Array;
    readonly cy4: Uint8Array;
    readonly cy5: Uint8Array;
    readonly cy6: Uint8Array;
    readonly cy7: Uint8Array;
    readonly cv: Uint8Array;
    readonly cy2Prime: Uint8Array;
    readonly cy6Prime: Uint8Array;
    readonly proof: Uint8Array; // π_P: 32 * 15 = 480 B
}

export interface DecryptedGroupMember {
    readonly uid: string;
    readonly role: GroupRole;
    readonly profileKey: Uint8Array | null; // null if invited
    readonly invited: boolean;
}
