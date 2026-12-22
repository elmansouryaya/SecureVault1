
from app.crypto.engine import SecureVaultCrypto

secret = b"SecureVault-demo-secret-2026"
salt = b"SecureVault-test-salt"

for size in (128, 192, 256):
    enc_key, mac_key = SecureVaultCrypto.derive_keys(
        secret, salt, size
    )

    original = "Hello from SecureVault!"

    encrypted = SecureVaultCrypto.encrypt(
        original, enc_key, mac_key
    )

    decrypted = SecureVaultCrypto.decrypt(
        encrypted, enc_key, mac_key
    )

    assert decrypted == original
    print(f"AES-{size}: Encryption SUCCESS")

    modified = encrypted.copy()
    modified["tag"] = "00" + modified["tag"][2:]

    try:
        SecureVaultCrypto.decrypt(modified, enc_key, mac_key)
        raise AssertionError("Tampering was not detected!")
    except ValueError:
        print(f"AES-{size}: Tampering detection SUCCESS")

print("ALL CRYPTOGRAPHIC TESTS PASSED!")
