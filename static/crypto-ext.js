
// ==========================================
// SECUREVAULT - CRYPTO EXTENSIONS
// HKDF + AES-CBC + CMAC + File Hash + RSA-OAEP
// ==========================================

Object.assign(SecureVaultCrypto, {

    // ======================================
    // HKDF KEY DERIVATION
    // ======================================

    async deriveKeysEx(secret, salt, keySize = 256, hash = "SHA-256") {
        if (![128, 192, 256].includes(keySize))
            throw new Error("Invalid AES key size");

        if (!["SHA-256", "SHA-384", "SHA-512"].includes(hash))
            throw new Error("Invalid hash");

        if (!(salt instanceof Uint8Array) || salt.length !== 16)
            throw new Error("Salt must contain exactly 16 bytes");

        if (typeof secret !== "string" || secret.length < 12)
            throw new Error("Pairing secret must contain at least 12 characters");

        const inputKey = await crypto.subtle.importKey(
            "raw",
            new TextEncoder().encode(secret),
            "HKDF",
            false,
            ["deriveBits"]
        );

        const keyLength = keySize / 8;

        const material = await crypto.subtle.deriveBits(
            {
                name: "HKDF",
                hash,
                salt,
                info: new TextEncoder().encode("SecureVault-v1")
            },
            inputKey,
            keyLength * 16
        );

        const bytes = new Uint8Array(material);

        return {
            encryptionKey: bytes.slice(0, keyLength),
            macKey: bytes.slice(keyLength)
        };
    },

    // ======================================
    // ENCRYPT FILE BYTES
    // ======================================

    async encryptBytes(bytes, encryptionKey, macKey) {
        const iv = crypto.getRandomValues(new Uint8Array(16));
        const key = await this.importAesKey(encryptionKey);

        const ciphertext = new Uint8Array(
            await crypto.subtle.encrypt(
                { name: "AES-CBC", iv },
                key,
                bytes
            )
        );

        const tag = await this.createTag(iv, ciphertext, macKey);

        return {
            iv: this.toHex(iv),
            ciphertext: this.toHex(ciphertext),
            tag: this.toHex(tag)
        };
    },

    // ======================================
    // DECRYPT FILE BYTES
    // ======================================

    async decryptBytes(data, encryptionKey, macKey) {
        const iv = this.fromHex(data.iv);
        const ciphertext = this.fromHex(data.ciphertext);
        const receivedTag = this.fromHex(data.tag);

        if (
            iv.length !== 16 ||
            ciphertext.length === 0 ||
            ciphertext.length % 16 !== 0 ||
            receivedTag.length !== 16
        ) {
            throw new Error("Invalid encrypted data");
        }

        const expectedTag = await this.createTag(
            iv,
            ciphertext,
            macKey
        );

        if (!this.tagsMatch(receivedTag, expectedTag)) {
            throw new Error("CMAC verification failed: data tampered!");
        }

        const key = await this.importAesKey(encryptionKey);

        return new Uint8Array(
            await crypto.subtle.decrypt(
                { name: "AES-CBC", iv },
                key,
                ciphertext
            )
        );
    },

    // ======================================
    // SHA-256 FILE HASH
    // ======================================

    async sha256Hex(bytes) {
        const digest = await crypto.subtle.digest(
            "SHA-256",
            bytes
        );

        return this.toHex(new Uint8Array(digest));
    },

    // ======================================
    // RSA-OAEP KEY GENERATION
    // ======================================

    async generateRSAKeyPair() {
        return await crypto.subtle.generateKey(
            {
                name: "RSA-OAEP",
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256"
            },
            true,
            ["encrypt", "decrypt"]
        );
    },

    // ======================================
    // EXPORT PUBLIC KEY
    // ======================================

    async exportRSAPublicKey(publicKey) {
        return await crypto.subtle.exportKey("jwk", publicKey);
    },

    // ======================================
    // IMPORT PUBLIC KEY
    // ======================================

    async importRSAPublicKey(jwk) {
        if (
            !jwk ||
            jwk.kty !== "RSA" ||
            typeof jwk.n !== "string" ||
            typeof jwk.e !== "string"
        ) {
            throw new Error("Invalid RSA public key");
        }

        return await crypto.subtle.importKey(
            "jwk",
            jwk,
            {
                name: "RSA-OAEP",
                hash: "SHA-256"
            },
            true,
            ["encrypt"]
        );
    },

    // ======================================
    // CANONICAL RSA PUBLIC-KEY FINGERPRINT
    // ======================================

    async rsaPublicKeyFingerprint(jwk) {
        if (
            !jwk ||
            jwk.kty !== "RSA" ||
            typeof jwk.n !== "string" ||
            typeof jwk.e !== "string"
        ) {
            throw new Error("Invalid RSA public key for fingerprint");
        }

        // Stable representation on both devices.
        // Only public RSA parameters are included.
        const canonicalKey = JSON.stringify({
            kty: "RSA",
            n: jwk.n,
            e: jwk.e
        });

        const encoded = new TextEncoder().encode(canonicalKey);

        const digest = await crypto.subtle.digest(
            "SHA-256",
            encoded
        );

        return this.toHex(new Uint8Array(digest));
    },

    // ======================================
    // RANDOM SESSION SECRET
    // ======================================

    generateSessionSecret() {
        return crypto.getRandomValues(new Uint8Array(32));
    },

    // ======================================
    // RSA ENCRYPT SESSION SECRET
    // ======================================

    async rsaEncryptSecret(secretBytes, publicKey) {
        const encrypted = await crypto.subtle.encrypt(
            { name: "RSA-OAEP" },
            publicKey,
            secretBytes
        );

        return this.toHex(new Uint8Array(encrypted));
    },

    // ======================================
    // RSA DECRYPT SESSION SECRET
    // ======================================

    async rsaDecryptSecret(encryptedHex, privateKey) {
        const encryptedBytes = this.fromHex(encryptedHex);

        const decrypted = await crypto.subtle.decrypt(
            { name: "RSA-OAEP" },
            privateKey,
            encryptedBytes
        );

        return new Uint8Array(decrypted);
    }

});

console.log("SecureVault cryptographic extensions loaded.");
console.log("RSA-OAEP and canonical SHA-256 fingerprint support ready.");
