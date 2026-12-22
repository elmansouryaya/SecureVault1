
from cryptography.exceptions import InvalidSignature
from app.crypto.engine import SecureVaultCrypto

secret = b"SecureVault-demo-secret-2026"
salt = b"SecureVault-test-salt"

for size in (128, 192, 256):

    # Derive separate encryption and authentication keys
    enc_key, mac_key = SecureVaultCrypto.derive_keys(
        secret, salt, size
    )

    original = "Hello from SecureVault!"

    # Encrypt and decrypt
    encrypted = SecureVaultCrypto.encrypt(
        original, enc_key, mac_key
    )

    decrypted = SecureVaultCrypto.decrypt(
        encrypted, enc_key, mac_key
    )

    assert decrypted == original
    print(f"AES-{size}: Encryption/decryption SUCCESS")

    # Change one byte of ciphertext to simulate an attack
    modified = encrypted.copy()
    ciphertext = bytearray.fromhex(modified["ciphertext"])
    ciphertext[0] ^= 1
    modified["ciphertext"] = ciphertext.hex()

    # CMAC must reject the modified message
    try:
        SecureVaultCrypto.decrypt(modified, enc_key, mac_key)
        raise AssertionError("Tampering was not detected!")
    except InvalidSignature:
        print(f"AES-{size}: Tampering detection SUCCESS")

print("\nALL CRYPTOGRAPHIC TESTS PASSED!")
