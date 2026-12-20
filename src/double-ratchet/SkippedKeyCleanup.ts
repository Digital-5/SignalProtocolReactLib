import {DRState, SkippedMessageKey} from './DR_Interfaces.js';

/**
 * Removes skipped message keys older than four weeks.
 * Kept from the previous implementation (time-based cleanup). Not part of the
 * public API; the app may call it opportunistically before persisting a session.
 */
export function cleanUnusedMessageKeys(state: DRState): DRState {
    const MAX_AGE = 1000 * 60 * 60 * 24 * 7 * 4; // 4 weeks in ms
    const now = Date.now();
    const newSkippedKeys = new Map<string, SkippedMessageKey>();
    for (const [keyId, skippedKey] of state.skippedMessageKeys.entries()) {
        if (now - skippedKey.timestamp <= MAX_AGE) {
            newSkippedKeys.set(keyId, skippedKey);
        }
    }
    return {
        ...state,
        skippedMessageKeys: newSkippedKeys
    };
}
