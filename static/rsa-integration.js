
// ==========================================
// SECUREVAULT - RSA PAIRING INTEGRATION
// RSA-OAEP -> Random session secret -> HKDF
// Automatic fingerprint consistency check
// Existing AES-CBC + AES-CMAC remains unchanged.
// ==========================================

let rsaKeyPair = null;
let rsaSalt = null;
let rsaTimeout = null;
let rsaOwnFingerprint = null;
let rsaFingerprintVerified = false;
let rsaPendingPublicKey = null;

// ==========================================
// FINGERPRINT HELPERS
// ==========================================

function isValidFingerprint(hex) {
    return typeof hex === "string" &&
        /^[0-9a-f]{64}$/i.test(hex);
}

// ==========================================
// REMOVE OLD MANUALLY SHARED SECRETS
// ==========================================

convs.forEach(c => {
    c.secret = "";
});
saveConvs();

// Keep the existing conversation format compatible.
newConv = function (id) {
    const c = {
        id: id || SecureVaultCrypto.toHex(
            crypto.getRandomValues(new Uint8Array(16))
        ),
        name: "Chat " + (convs.length + 1),
        secret: "",
        log: [],
        updated: Date.now()
    };

    convs.unshift(c);
    saveConvs();
    return c;
};

// ==========================================
// UPDATE PAIRING INTERFACE
// ==========================================

pairingArea.querySelector("h3").textContent = "RSA secure pairing";

stepper.children[0].textContent = "RSA key exchange";
stepper.children[1].textContent = "Fingerprint verification";
stepper.children[2].textContent = "Secure session";

pairingSecret.closest(".field").hidden = true;
pairButton.textContent = "Start RSA session";

pairingArea.querySelector(".hint").textContent =
    "RSA exchanges a random session secret. Both devices automatically calculate and compare public-key fingerprints.";

acceptSecret.hidden = true;

document.getElementById("incomingText").textContent =
    "Another device wants to establish an RSA-secured session. Accept to continue.";

document.getElementById("cfgKeySize").disabled = false;

// ==========================================
// ADD RSA INFORMATION TO SECURITY INTERFACE
// ==========================================

const exchangeChip = document.createElement("div");
exchangeChip.className = "crypto-item";
exchangeChip.innerHTML = 'Key exchange <strong>RSA-OAEP</strong>';
document.querySelector(".crypto-info").prepend(exchangeChip);

const sessionCard = document.querySelector("#paneSecurity .card");
const rsaRow = document.createElement("div");
rsaRow.className = "kv";
rsaRow.innerHTML = '<span>Key exchange</span><b>RSA-OAEP 2048-bit</b>';
sessionCard.appendChild(rsaRow);

// ==========================================
// RESET PAIRING EXTENSION
// ==========================================

const originalResetPairing = resetPairing;

resetPairing = function (reason) {
    rsaKeyPair = null;
    rsaSalt = null;
    rsaOwnFingerprint = null;
    rsaFingerprintVerified = false;
    rsaPendingPublicKey = null;

    if (rsaTimeout) {
        clearTimeout(rsaTimeout);
        rsaTimeout = null;
    }

    originalResetPairing(reason);
};

// ==========================================
// SUCCESSFUL PAIRING INTERFACE
// ==========================================

const originalEnableEncryptedChat = enableEncryptedChat;

enableEncryptedChat = function () {
    originalEnableEncryptedChat();

    updateSecurityStatus(
        "✓ RSA-OAEP key exchange complete — AES-" +
        config.keySize + " + CMAC",
        "var(--ok)"
    );

    encryptionLabel.textContent =
        "RSA + AES-" + config.keySize;

    composerNoteText.textContent =
        "End-to-end encrypted · RSA-OAEP + AES-" +
        config.keySize + "-CBC + CMAC";
};

// ==========================================
// INITIATOR: SEND RSA-ENCRYPTED SECRET
// ==========================================

async function sendRSASessionSecret(publicKey) {

    updateSecurityStatus(
        "Fingerprint verification successful. Generating session secret..."
    );

    const secretBytes =
        SecureVaultCrypto.generateSessionSecret();

    const secretHex = SecureVaultCrypto.toHex(secretBytes);

    sessionKeys = await SecureVaultCrypto.deriveKeysEx(
        secretHex,
        rsaSalt,
        config.keySize,
        config.hash
    );

    const encryptedSecret =
        await SecureVaultCrypto.rsaEncryptSecret(
            secretBytes,
            publicKey
        );

    sendProtocolMessage({
        type: "rsa_session_secret",
        sessionId: sessionId,
        encryptedSecret: encryptedSecret
    });

    updateSecurityStatus(
        "RSA-encrypted session secret sent. Waiting for proof..."
    );

    addSystemMessage(
        "Both devices completed the automatic fingerprint consistency check.",
        "success"
    );

    addSystemMessage(
        "Random session secret encrypted with RSA-OAEP and sent."
    );
}

// ==========================================
// RESPONDER: GENERATE RSA KEY PAIR
// ==========================================

async function respondRSA(data) {

    try {
        const ks = Number(data.keySize || 256);
        const hh = data.hash || "SHA-256";

        if (
            ![128, 192, 256].includes(ks) ||
            !["SHA-256", "SHA-384", "SHA-512"].includes(hh)
        ) {
            throw new Error("Unsupported security configuration.");
        }

        config.keySize = ks;
        config.hash = hh;

        cfgKeySize.value = ks;
        cfgHash.value = hh;
        refreshConfigUI();

        sessionRole = "responder";
        sessionId = data.sessionId;
        rsaSalt = SecureVaultCrypto.fromHex(data.salt);

        updateSecurityStatus("Generating RSA key pair...");

        rsaKeyPair = await SecureVaultCrypto.generateRSAKeyPair();

        const publicJwk =
            await SecureVaultCrypto.exportRSAPublicKey(
                rsaKeyPair.publicKey
            );

        // Calculate fingerprint locally on the phone.
        rsaOwnFingerprint =
            await SecureVaultCrypto.rsaPublicKeyFingerprint(publicJwk);

        // Send ONLY the public key. The fingerprint is not
        // trusted from the network; the PC calculates it itself.
        sendProtocolMessage({
            type: "rsa_public_key",
            sessionId: sessionId,
            publicKey: publicJwk
        });

        addSystemMessage(
            "RSA public key generated and fingerprint calculated locally."
        );

        incomingCard.hidden = true;
        pendingInit = null;

        pairingSecret.disabled = true;
        cfgKeySize.disabled = true;
        cfgHash.disabled = true;
        pairButton.disabled = true;

        setPairingStep(2);

        updateSecurityStatus(
            "RSA public key sent. Waiting for automatic verification..."
        );

        const mySession = sessionId;

        rsaTimeout = setTimeout(() => {
            if (
                !paired &&
                sessionRole === "responder" &&
                sessionId === mySession
            ) {
                resetPairing("RSA pairing timed out. Try again.");
            }
        }, 30000);

    } catch (error) {
        resetPairing("RSA pairing failed: " + error.message);
    }
}

// ==========================================
// INITIATOR: START RSA PAIRING
// ==========================================

pairButton.addEventListener("click", async event => {
    event.preventDefault();
    event.stopImmediatePropagation();

    if (socket.readyState !== WebSocket.OPEN) {
        updateSecurityStatus(
            "Server connection unavailable.",
            "var(--bad)"
        );
        return;
    }

    if (sessionRole !== null || paired) {
        updateSecurityStatus("A pairing attempt is already active.");
        return;
    }

    try {
        sessionRole = "initiator";
        sessionId = SecureVaultCrypto.generateSessionId();
        rsaSalt = SecureVaultCrypto.generateSalt();

        rsaFingerprintVerified = false;
        rsaPendingPublicKey = null;

        updateSecurityStatus("Starting RSA-secured pairing...");

        sendProtocolMessage({
            type: "session_init",
            sessionId: sessionId,
            salt: SecureVaultCrypto.toHex(rsaSalt),
            keySize: config.keySize,
            hash: config.hash,
            convId: cur().id
        });

        pairingSecret.disabled = true;
        cfgKeySize.disabled = true;
        cfgHash.disabled = true;
        pairButton.disabled = true;

        setPairingStep(1);

        updateSecurityStatus(
            "Pairing request sent. Waiting for the other device..."
        );

        addSystemMessage("RSA pairing request sent.");

        const mySession = sessionId;

        rsaTimeout = setTimeout(() => {
            if (
                !paired &&
                sessionRole === "initiator" &&
                sessionId === mySession
            ) {
                resetPairing("RSA pairing timed out. Try again.");
            }
        }, 30000);

    } catch (error) {
        resetPairing("RSA pairing error: " + error.message);
    }

}, true);

// ==========================================
// RESPONDER: ACCEPT PAIRING REQUEST
// ==========================================

acceptButton.addEventListener("click", async event => {
    event.preventDefault();
    event.stopImmediatePropagation();

    if (!pendingInit || sessionRole !== null || paired) {
        return;
    }

    const data = pendingInit;

    let conversation = convs.find(c => c.id === data.convId);

    if (!conversation) {
        conversation = newConv(data.convId);
    }

    selectConversation(conversation.id);

    await respondRSA(data);

}, true);

// ==========================================
// WEBSOCKET PROTOCOL HANDLER
// ==========================================

socket.onmessage = async event => {

    let data;

    try {
        data = JSON.parse(event.data);
    } catch {
        addSystemMessage("Invalid server message received.", "error");
        return;
    }

    try {

        // ----------------------------------
        // INCOMING PAIRING REQUEST
        // ----------------------------------

        if (data.type === "session_init") {

            if (sessionRole !== null || paired) {
                return;
            }

            if (
                typeof data.sessionId !== "string" ||
                !/^[0-9a-f]{32}$/i.test(data.sessionId) ||
                typeof data.salt !== "string" ||
                !/^[0-9a-f]{32}$/i.test(data.salt) ||
                typeof data.convId !== "string" ||
                !/^[0-9a-f]{32}$/i.test(data.convId)
            ) {
                throw new Error("Invalid RSA pairing request.");
            }

            pendingInit = data;

            document.getElementById("incomingText").textContent =
                "Another device wants to establish an RSA-secured session.";

            incomingCard.hidden = false;
            setView("left");

            addSystemMessage(
                "RSA pairing request received. Accept it to continue."
            );

            return;
        }

        // ----------------------------------
        // INITIATOR RECEIVES RSA PUBLIC KEY
        // PC calculates fingerprint independently.
        // ----------------------------------

        if (data.type === "rsa_public_key") {

            if (
                sessionRole !== "initiator" ||
                data.sessionId !== sessionId
            ) {
                return;
            }

            if (!data.publicKey) {
                throw new Error("RSA public key is missing.");
            }

            const publicKey =
                await SecureVaultCrypto.importRSAPublicKey(
                    data.publicKey
                );

            const localFingerprint =
                await SecureVaultCrypto.rsaPublicKeyFingerprint(
                    data.publicKey
                );

            if (!isValidFingerprint(localFingerprint)) {
                throw new Error("Invalid locally calculated fingerprint.");
            }

            rsaPendingPublicKey = publicKey;

            addSystemMessage(
                "PC independently calculated the SHA-256 fingerprint."
            );

            updateSecurityStatus(
                "PC fingerprint calculated. Sending it to the phone for comparison..."
            );

            // Send the PC's independently calculated value.
            sendProtocolMessage({
                type: "rsa_fingerprint_check",
                sessionId: sessionId,
                fingerprint: localFingerprint
            });

            return;
        }

        // ----------------------------------
        // RESPONDER CHECKS PC FINGERPRINT
        // Phone compares it with its own fingerprint.
        // ----------------------------------

        if (data.type === "rsa_fingerprint_check") {

            if (
                sessionRole !== "responder" ||
                data.sessionId !== sessionId ||
                !rsaOwnFingerprint
            ) {
                return;
            }

            if (!isValidFingerprint(data.fingerprint)) {
                throw new Error("Invalid received fingerprint.");
            }

            const match =
                data.fingerprint.toLowerCase() ===
                rsaOwnFingerprint.toLowerCase();

            if (!match) {
                sendProtocolMessage({
                    type: "rsa_fingerprint_result",
                    sessionId: sessionId,
                    verified: false
                });

                throw new Error(
                    "Fingerprint mismatch. Pairing rejected."
                );
            }

            rsaFingerprintVerified = true;

            sendProtocolMessage({
                type: "rsa_fingerprint_result",
                sessionId: sessionId,
                verified: true
            });

            addSystemMessage(
                "Phone independently calculated the same fingerprint.",
                "success"
            );

            updateSecurityStatus(
                "Automatic fingerprint comparison successful."
            );

            return;
        }

        // ----------------------------------
        // INITIATOR RECEIVES PHONE RESULT
        // ----------------------------------

        if (data.type === "rsa_fingerprint_result") {

            if (
                sessionRole !== "initiator" ||
                data.sessionId !== sessionId
            ) {
                return;
            }

            if (data.verified !== true) {
                throw new Error(
                    "Phone rejected the fingerprint. Pairing aborted."
                );
            }

            if (!rsaPendingPublicKey) {
                throw new Error("Pending RSA public key is missing.");
            }

            const publicKey = rsaPendingPublicKey;
            rsaPendingPublicKey = null;

            rsaFingerprintVerified = true;

            addSystemMessage(
                "Both devices report matching fingerprints.",
                "success"
            );

            await sendRSASessionSecret(publicKey);

            return;
        }

        // ----------------------------------
        // RESPONDER DECRYPTS SESSION SECRET
        // ----------------------------------

        if (data.type === "rsa_session_secret") {

            if (
                sessionRole !== "responder" ||
                data.sessionId !== sessionId ||
                !rsaKeyPair ||
                !rsaFingerprintVerified
            ) {
                return;
            }

            updateSecurityStatus("Decrypting RSA session secret...");

            const secretBytes =
                await SecureVaultCrypto.rsaDecryptSecret(
                    data.encryptedSecret,
                    rsaKeyPair.privateKey
                );

            const secretHex = SecureVaultCrypto.toHex(secretBytes);

            sessionKeys = await SecureVaultCrypto.deriveKeysEx(
                secretHex,
                rsaSalt,
                config.keySize,
                config.hash
            );

            const proof = await SecureVaultCrypto.createPairingProof(
                sessionKeys.macKey,
                sessionId,
                "responder"
            );

            sendProtocolMessage({
                type: "pairing_proof",
                sessionId: sessionId,
                role: "responder",
                proof: proof
            });

            updateSecurityStatus(
                "Session secret decrypted. Waiting for initiator proof..."
            );

            addSystemMessage(
                "RSA session secret decrypted successfully."
            );

            return;
        }

        // ----------------------------------
        // VERIFY PAIRING PROOFS
        // ----------------------------------

        if (data.type === "pairing_proof") {

            if (
                data.sessionId !== sessionId ||
                !sessionKeys ||
                !rsaFingerprintVerified
            ) {
                return;
            }

            if (sessionRole === "initiator") {

                if (data.role !== "responder") {
                    throw new Error("Unexpected pairing role.");
                }

                const valid =
                    await SecureVaultCrypto.verifyPairingProof(
                        sessionKeys.macKey,
                        sessionId,
                        "responder",
                        data.proof
                    );

                if (!valid) {
                    throw new Error("Responder verification failed.");
                }

                const proof =
                    await SecureVaultCrypto.createPairingProof(
                        sessionKeys.macKey,
                        sessionId,
                        "initiator"
                    );

                sendProtocolMessage({
                    type: "pairing_proof",
                    sessionId: sessionId,
                    role: "initiator",
                    proof: proof
                });

                paired = true;
                enableEncryptedChat();

                if (rsaTimeout) {
                    clearTimeout(rsaTimeout);
                    rsaTimeout = null;
                }

                addSystemMessage(
                    "Responder cryptographic proof verified.",
                    "success"
                );

                addSystemMessage(
                    "RSA-secured session established.",
                    "success"
                );

                return;
            }

            if (sessionRole === "responder") {

                if (data.role !== "initiator") {
                    throw new Error("Unexpected pairing role.");
                }

                const valid =
                    await SecureVaultCrypto.verifyPairingProof(
                        sessionKeys.macKey,
                        sessionId,
                        "initiator",
                        data.proof
                    );

                if (!valid) {
                    throw new Error("Initiator verification failed.");
                }

                paired = true;
                enableEncryptedChat();

                if (rsaTimeout) {
                    clearTimeout(rsaTimeout);
                    rsaTimeout = null;
                }

                rsaKeyPair = null;
                rsaSalt = null;
                rsaOwnFingerprint = null;

                addSystemMessage(
                    "Initiator cryptographic proof verified.",
                    "success"
                );

                addSystemMessage(
                    "RSA-secured session established.",
                    "success"
                );

                return;
            }
        }

        // ----------------------------------
        // RECEIVE ENCRYPTED CHAT MESSAGES
        // ----------------------------------

        if (data.type === "encrypted_message") {

            if (
                !paired ||
                !sessionKeys ||
                data.sessionId !== sessionId
            ) {
                addSystemMessage(
                    "Rejected message: invalid session.",
                    "error"
                );
                return;
            }

            const plaintext = await SecureVaultCrypto.decrypt(
                data.encrypted,
                sessionKeys.encryptionKey,
                sessionKeys.macKey
            );

            const pid = recordPacket(
                "received",
                plaintext,
                data.encrypted,
                "Verified",
                true
            );

            addChatMessage(plaintext, "received", null, pid);

            logEntry({
                t: "msg",
                type: "received",
                text: plaintext
            });

            return;
        }

        // ----------------------------------
        // RECEIVE ENCRYPTED FILES
        // ----------------------------------

        if (await handleFileMessage(data)) {
            return;
        }

        addSystemMessage(
            "Unknown protocol message received.",
            "error"
        );

    } catch (error) {

        if (data.type === "encrypted_message") {

            const encrypted = data.encrypted;

            if (
                encrypted &&
                typeof encrypted.iv === "string" &&
                typeof encrypted.ciphertext === "string" &&
                typeof encrypted.tag === "string"
            ) {
                recordPacket(
                    "received",
                    null,
                    encrypted,
                    "Rejected",
                    false
                );
            }

            addSystemMessage(
                "MESSAGE REJECTED: Authentication failed. " +
                error.message,
                "error"
            );

            return;
        }

        rsaPendingPublicKey = null;

        resetPairing("Pairing failed: " + error.message);
    }
};

console.log("SecureVault automatic RSA fingerprint verification loaded.");
