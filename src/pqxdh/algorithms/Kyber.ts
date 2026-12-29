import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";

/**
 * Generates a Kyber-1024 keypair.
 * @returns Promise with publicKey and privateKey as Uint8Array
 */
export async function generateKemKeypair(): Promise<{ publicKey: Uint8Array, privateKey: Uint8Array }> {
	const { publicKey, secretKey } = ml_kem1024.keygen();
	return { publicKey, privateKey: secretKey };
}

/**
 * Encapsulates a secret with the Public Key.
 * @param publicKey The public key of the recipient
 * @returns Promise with ciphertext and sharedSecret as Uint8Array
 */
export async function encapsulate(publicKey: Uint8Array): Promise<{ cipherText: Uint8Array, sharedSecret: Uint8Array }> {
	return ml_kem1024.encapsulate(publicKey);
}

/**
 * Decapsulates the secret with the Private Key.
 * @param cipherText The ciphertext to decapsulate
 * @param privateKey The private key of the recipient
 * @returns Promise with sharedSecret as Uint8Array
 */
export async function decapsulate(cipherText: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
	return ml_kem1024.decapsulate(cipherText, privateKey);
}
