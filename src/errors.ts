/**
 * Typed errors thrown by the public API.
 * Error messages never contain key material or decoded values.
 */

/** A signature (XEdDSA) failed verification. */
export class InvalidSignatureError extends Error {
    constructor(message = 'Signature verification failed') {
        super(message);
        this.name = 'InvalidSignatureError';
    }
}

/** A serialized object or wire field failed strict validation. */
export class InvalidSerializedStateError extends Error {
    constructor(message = 'Invalid serialized state') {
        super(message);
        this.name = 'InvalidSerializedStateError';
    }
}

/** Decrypting a header, message body or initial message failed. */
export class DecryptionFailedError extends Error {
    constructor(message = 'Decryption failed') {
        super(message);
        this.name = 'DecryptionFailedError';
    }
}

/** A received message would require skipping more than MAX_SKIP chain keys. */
export class TooManySkippedMessagesError extends Error {
    constructor(message = 'Too many skipped messages') {
        super(message);
        this.name = 'TooManySkippedMessagesError';
    }
}

/** The session cannot send yet (e.g. Bob before receiving the first message). */
export class SessionNotReadyError extends Error {
    constructor(message = 'Session cannot send yet') {
        super(message);
        this.name = 'SessionNotReadyError';
    }
}
