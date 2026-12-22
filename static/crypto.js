// ==========================================
// SECUREVAULT - BROWSER CRYPTOGRAPHY
// RSA-OAEP + HKDF-SHA256 + AES-CBC + AES-CMAC
// ==========================================

const SecureVaultCrypto = {

    // Generate a random 16-byte salt
    generateSalt() {
        return crypto.getRandomValues(new Uint8Array(16));
    },

    // Generate a random 32-byte session secret
    generateSessionSecret() {
        return crypto.getRandomValues(new Uint8Array(32));
    },

    // Generate a random session identifier
    generateSessionId() {
        return this.toHex(crypto.getRandomValues(new Uint8Array(16)));
    },

    // Convert bytes to hexadecimal
    toHex(bytes) {
        return Array.from(bytes)
            .map(byte => byte.toString(16).padStart(2, "0"))
            .join("");
    },

    // Convert hexadecimal to bytes
    fromHex(hex) {
        if (
            typeof hex !== "string" ||
            hex.length % 2 !== 0 ||
            !/^[0-9a-f]*$/i.test(hex)
        ) {
            throw new Error("Invalid hexadecimal data");
        }

        return new Uint8Array(
            hex.match(/.{2}/g)?.map(byte => parseInt(byte, 16)) || []
        );
    },

    // ==========================================
    // RSA-OAEP KEY EXCHANGE
    // ==========================================

    // Generate a 2048-bit RSA-OAEP key pair.
    // The private key remains in browser memory.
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

    // Export the public key in JSON Web Key format.
    // Only the public key is sent to the other device.
    async exportRSAPublicKey(publicKey) {
        return await crypto.subtle.exportKey("jwk", publicKey);
    },

    // Import another device's RSA public key.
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
            false,
            ["encrypt"]
        );
    },

    // Encrypt the random session secret with the recipient's public key.
    async rsaEncryptSecret(secretBytes, publicKey) {
        if (!(secretBytes instanceof Uint8Array) || secretBytes.length !== 32) {
            throw new Error("Session secret must contain exactly 32 bytes");
        }

        const encrypted = await crypto.subtle.encrypt(
            { name: "RSA-OAEP" },
            publicKey,
            secretBytes
        );

        return this.toHex(new Uint8Array(encrypted));
    },

    // Decrypt the session secret using the recipient's private key.
    async rsaDecryptSecret(encryptedHex, privateKey) {
        const encryptedBytes = this.fromHex(encryptedHex);

        if (encryptedBytes.length !== 256) {
            throw new Error("Invalid RSA-2048 encrypted data");
        }

        const decrypted = await crypto.subtle.decrypt(
            { name: "RSA-OAEP" },
            privateKey,
            encryptedBytes
        );

        const secret = new Uint8Array(decrypted);

        if (secret.length !== 32) {
            throw new Error("Invalid decrypted session secret");
        }

        return secret;
    },

    // Calculate a SHA-256 fingerprint of an RSA public key.
    // Both devices should display the same fingerprint.
    async rsaPublicKeyFingerprint(jwk) {
        const canonicalKey = JSON.stringify({
            kty: jwk.kty,
            n: jwk.n,
            e: jwk.e
        });

        const digest = await crypto.subtle.digest(
            "SHA-256",
            new TextEncoder().encode(canonicalKey)
        );

        return this.toHex(new Uint8Array(digest));
    },

    // ==========================================
    // HKDF KEY DERIVATION
    // ==========================================

    // Derive separate encryption and MAC keys.
    async deriveKeys(secret, salt, keySize = 256) {

        if (![128, 192, 256].includes(keySize)) {
            throw new Error("Invalid AES key size");
        }

        if (!(salt instanceof Uint8Array) || salt.length !== 16) {
            throw new Error("Salt must contain exactly 16 bytes");
        }

        if (typeof secret !== "string" || secret.length < 12) {
            throw new Error("Session secret must contain at least 12 characters");
        }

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
                hash: "SHA-256",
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

    // Import an AES-CBC key
    async importAesKey(rawKey) {
        return crypto.subtle.importKey(
            "raw",
            rawKey,
            { name: "AES-CBC" },
            false,
            ["encrypt", "decrypt"]
        );
    },

    // AES block encryption using Web Crypto
    async aesBlockEncrypt(key, block) {

        const importedKey = await this.importAesKey(key);
        const zeroIV = new Uint8Array(16);

        const result = await crypto.subtle.encrypt(
            {
                name: "AES-CBC",
                iv: zeroIV
            },
            importedKey,
            block
        );

        return new Uint8Array(result).slice(0, 16);
    },

    // XOR two 16-byte blocks
    xor(a, b) {
        const result = new Uint8Array(16);

        for (let i = 0; i < 16; i++) {
            result[i] = a[i] ^ b[i];
        }

        return result;
    },

    // Multiply a block by x in the AES-CMAC field
    doubleBlock(block) {

        const result = new Uint8Array(16);
        let carry = 0;

        for (let i = 15; i >= 0; i--) {
            const current = block[i];

            result[i] = ((current << 1) & 0xff) | carry;
            carry = current >>> 7;
        }

        if (carry) {
            result[15] ^= 0x87;
        }

        return result;
    },

    // AES-CMAC authentication
    async calculateCMAC(message, macKey) {

        const zeroBlock = new Uint8Array(16);

        const L = await this.aesBlockEncrypt(macKey, zeroBlock);
        const K1 = this.doubleBlock(L);
        const K2 = this.doubleBlock(K1);

        const blockCount = Math.max(1, Math.ceil(message.length / 16));
        const complete = message.length > 0 && message.length % 16 === 0;

        let lastBlock = new Uint8Array(16);

        const lastOffset = (blockCount - 1) * 16;
        const remaining = message.length - lastOffset;

        lastBlock.set(message.slice(lastOffset));

        if (complete) {
            lastBlock = this.xor(lastBlock, K1);
        } else {
            lastBlock[remaining] = 0x80;
            lastBlock = this.xor(lastBlock, K2);
        }

        let X = zeroBlock;

        for (let i = 0; i < blockCount - 1; i++) {
            const block = message.slice(i * 16, i * 16 + 16);

            X = await this.aesBlockEncrypt(
                macKey,
                this.xor(X, block)
            );
        }

        return await this.aesBlockEncrypt(
            macKey,
            this.xor(X, lastBlock)
        );
    },

    // Create the authenticated message data
    async createTag(iv, ciphertext, macKey) {

        const prefix = new TextEncoder().encode("SecureVault-v1");

        const authenticatedData = new Uint8Array(
            prefix.length + iv.length + ciphertext.length
        );

        authenticatedData.set(prefix, 0);
        authenticatedData.set(iv, prefix.length);
        authenticatedData.set(ciphertext, prefix.length + iv.length);

        return this.calculateCMAC(authenticatedData, macKey);
    },

    // Generate a pairing confirmation proof
    async createPairingProof(macKey, sessionId, role) {

        if (!["initiator", "responder"].includes(role)) {
            throw new Error("Invalid pairing role");
        }

        const message = new TextEncoder().encode(
            "SecureVault-Pairing-v1|" + sessionId + "|" + role
        );

        return this.toHex(
            await this.calculateCMAC(message, macKey)
        );
    },

    // Verify the pairing confirmation proof
    async verifyPairingProof(macKey, sessionId, role, receivedProof) {

        const expectedProof = await this.createPairingProof(
            macKey,
            sessionId,
            role
        );

        const received = this.fromHex(receivedProof);
        const expected = this.fromHex(expectedProof);

        return this.tagsMatch(received, expected);
    },

    // Compare authentication tags
    tagsMatch(a, b) {

        if (a.length !== b.length) {
            return false;
        }

        let difference = 0;

        for (let i = 0; i < a.length; i++) {
            difference |= a[i] ^ b[i];
        }

        return difference === 0;
    },

    // Encrypt and authenticate a message
    async encrypt(message, encryptionKey, macKey) {

        const iv = crypto.getRandomValues(new Uint8Array(16));
        const key = await this.importAesKey(encryptionKey);
        const plaintext = new TextEncoder().encode(message);

        const encrypted = await crypto.subtle.encrypt(
            {
                name: "AES-CBC",
                iv
            },
            key,
            plaintext
        );

        const ciphertext = new Uint8Array(encrypted);
        const tag = await this.createTag(iv, ciphertext, macKey);

        return {
            iv: this.toHex(iv),
            ciphertext: this.toHex(ciphertext),
            tag: this.toHex(tag)
        };
    },

    // Verify CMAC BEFORE decrypting
    async decrypt(data, encryptionKey, macKey) {

        const iv = this.fromHex(data.iv);
        const ciphertext = this.fromHex(data.ciphertext);
        const receivedTag = this.fromHex(data.tag);

        if (
            iv.length !== 16 ||
            ciphertext.length === 0 ||
            ciphertext.length % 16 !== 0 ||
            receivedTag.length !== 16
        ) {
            throw new Error("Invalid encrypted message");
        }

        const expectedTag = await this.createTag(
            iv,
            ciphertext,
            macKey
        );

        if (!this.tagsMatch(receivedTag, expectedTag)) {
            throw new Error("CMAC verification failed: message tampered!");
        }

        const key = await this.importAesKey(encryptionKey);

        const plaintext = await crypto.subtle.decrypt(
            {
                name: "AES-CBC",
                iv
            },
            key,
            ciphertext
        );

        return new TextDecoder().decode(plaintext);
    }
};


// ==========================================
// DISPLAY CRYPTOGRAPHY TEST STATUS
// ==========================================

function displayCryptoTestStatus(success, message) {

    const cryptoBar = document.querySelector(".crypto-info");

    if (!cryptoBar) {
        console.error("Crypto information bar not found.");
        return;
    }

    const oldStatus = document.getElementById("cryptoTestStatus");

    if (oldStatus) {
        oldStatus.remove();
    }

    const statusElement = document.createElement("div");
    statusElement.id = "cryptoTestStatus";
    statusElement.className = "crypto-item";

    const indicator = document.createElement("span");
    indicator.textContent = "●";
    indicator.style.color = success ? "#0f7b57" : "#c4263f";

    const label = document.createElement("strong");
    label.textContent = message;
    label.style.color = success ? "#0f7b57" : "#c4263f";

    statusElement.appendChild(indicator);
    statusElement.appendChild(label);

    cryptoBar.appendChild(statusElement);
}


// ==========================================
// SECUREVAULT CRYPTOGRAPHY TESTS
// ==========================================

(async function testSecureVault() {

    try {

        // Test AES encryption and decryption
        const salt = SecureVaultCrypto.generateSalt();

        const keys = await SecureVaultCrypto.deriveKeys(
            "SecureVault-demo-secret",
            salt,
            256
        );

        const originalMessage = "Hello from SecureVault!";

        const encrypted = await SecureVaultCrypto.encrypt(
            originalMessage,
            keys.encryptionKey,
            keys.macKey
        );

        const decrypted = await SecureVaultCrypto.decrypt(
            encrypted,
            keys.encryptionKey,
            keys.macKey
        );

        if (decrypted !== originalMessage) {
            throw new Error("AES decryption result does not match!");
        }

        console.log("AES-256 encryption/decryption: PASSED");

        // Test CMAC tampering detection
        const modified = {
            ...encrypted,
            ciphertext: encrypted.ciphertext.slice(0, -2) +
                (encrypted.ciphertext.slice(-2) === "00" ? "01" : "00")
        };

        let tamperingDetected = false;

        try {
            await SecureVaultCrypto.decrypt(
                modified,
                keys.encryptionKey,
                keys.macKey
            );
        } catch (error) {
            if (error.message.includes("CMAC verification failed")) {
                tamperingDetected = true;
            } else {
                throw error;
            }
        }

        if (!tamperingDetected) {
            throw new Error("Tampering was not detected!");
        }

        console.log("AES-CMAC tampering detection: PASSED");

        // Test pairing proof
        const sessionId = SecureVaultCrypto.generateSessionId();

        const proof = await SecureVaultCrypto.createPairingProof(
            keys.macKey,
            sessionId,
            "initiator"
        );

        const proofValid = await SecureVaultCrypto.verifyPairingProof(
            keys.macKey,
            sessionId,
            "initiator",
            proof
        );

        if (!proofValid) {
            throw new Error("Pairing proof verification failed!");
        }

        console.log("AES-CMAC pairing proof: PASSED");

        // Test RSA-OAEP key exchange
        const rsaPair = await SecureVaultCrypto.generateRSAKeyPair();
        const publicJwk = await SecureVaultCrypto.exportRSAPublicKey(
            rsaPair.publicKey
        );

        const importedPublicKey = await SecureVaultCrypto.importRSAPublicKey(
            publicJwk
        );

        const originalSecret = SecureVaultCrypto.generateSessionSecret();

        const encryptedSecret = await SecureVaultCrypto.rsaEncryptSecret(
            originalSecret,
            importedPublicKey
        );

        const decryptedSecret = await SecureVaultCrypto.rsaDecryptSecret(
            encryptedSecret,
            rsaPair.privateKey
        );

        if (!SecureVaultCrypto.tagsMatch(originalSecret, decryptedSecret)) {
            throw new Error("RSA session secret does not match!");
        }

        console.log("RSA-OAEP 2048-bit key exchange: PASSED");

        // Test RSA public-key fingerprint
        const fingerprint1 = await SecureVaultCrypto.rsaPublicKeyFingerprint(
            publicJwk
        );

        const fingerprint2 = await SecureVaultCrypto.rsaPublicKeyFingerprint(
            await SecureVaultCrypto.exportRSAPublicKey(rsaPair.publicKey)
        );

        if (fingerprint1 !== fingerprint2) {
            throw new Error("RSA fingerprint verification failed!");
        }

        console.log("RSA public-key fingerprint: PASSED");

        displayCryptoTestStatus(true, "CRYPTO TESTS PASSED");

    } catch (error) {

        console.error("SecureVault crypto test:", error);

        displayCryptoTestStatus(false, "CRYPTO TEST FAILED");
    }

})();