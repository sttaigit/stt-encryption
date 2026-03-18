/**
 * STT.ai Zero-Knowledge Encryption
 *
 * Client-side encryption for transcripts. The encryption key is derived
 * from the user's password - STT.ai never sees or stores the key.
 *
 * This file is open-source (MIT license) so anyone can audit it.
 * https://github.com/stt-ai/stt-encryption
 *
 * How it works:
 * 1. User's password → PBKDF2 → 256-bit encryption key (never sent to server)
 * 2. Transcript text → AES-256-GCM encrypt with key → encrypted blob
 * 3. Encrypted blob stored on server (we can't read it)
 * 4. User views transcript → fetch encrypted blob → decrypt locally
 */

const STTEncryption = {

    /**
     * Derive an encryption key from the user's password.
     * Uses PBKDF2 with 100,000 iterations for brute-force resistance.
     * The salt is the user's email (unique per user).
     */
    async deriveKey(password, email) {
        const enc = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey(
            'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
        );
        return crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: enc.encode('stt.ai:' + email),
                iterations: 100000,
                hash: 'SHA-256',
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,  // not extractable - key never leaves the browser
            ['encrypt', 'decrypt']
        );
    },

    /**
     * Encrypt a transcript (or any text) with the user's key.
     * Returns a base64 string containing: IV (12 bytes) + ciphertext.
     */
    async encrypt(text, key) {
        const enc = new TextEncoder();
        const iv = crypto.getRandomValues(new Uint8Array(12));  // Random IV per encryption
        const ciphertext = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: iv },
            key,
            enc.encode(text)
        );
        // Prepend IV to ciphertext
        const combined = new Uint8Array(iv.length + ciphertext.byteLength);
        combined.set(iv, 0);
        combined.set(new Uint8Array(ciphertext), iv.length);
        return btoa(String.fromCharCode(...combined));
    },

    /**
     * Decrypt a transcript with the user's key.
     * Input is the base64 string from encrypt().
     */
    async decrypt(encryptedBase64, key) {
        const combined = Uint8Array.from(atob(encryptedBase64), c => c.charCodeAt(0));
        const iv = combined.slice(0, 12);
        const ciphertext = combined.slice(12);
        const plaintext = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: iv },
            key,
            ciphertext
        );
        return new TextDecoder().decode(plaintext);
    },

    /**
     * Encrypt a full transcript result (segments, speakers, text).
     * Serializes to JSON, encrypts, returns single encrypted blob.
     */
    async encryptTranscript(transcriptData, key) {
        const json = JSON.stringify(transcriptData);
        return this.encrypt(json, key);
    },

    /**
     * Decrypt a full transcript result.
     * Returns the original transcript object.
     */
    async decryptTranscript(encryptedBlob, key) {
        const json = await this.decrypt(encryptedBlob, key);
        return JSON.parse(json);
    },

    /**
     * Check if the browser supports the required crypto APIs.
     */
    isSupported() {
        return !!(window.crypto && window.crypto.subtle && window.crypto.getRandomValues);
    },

    /**
     * Store the derived key in sessionStorage (cleared when tab closes).
     * The key itself is a CryptoKey object - not exportable, not readable.
     * We store a flag that the key exists, the actual key stays in memory.
     */
    _keyCache: null,

    async getOrCreateKey(password, email) {
        if (this._keyCache) return this._keyCache;
        this._keyCache = await this.deriveKey(password, email);
        return this._keyCache;
    },

    clearKey() {
        this._keyCache = null;
    }
};

// Make available globally
window.STTEncryption = STTEncryption;
