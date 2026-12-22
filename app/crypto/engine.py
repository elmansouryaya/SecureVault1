
import os

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class SecureVaultCrypto:

    VALID_KEY_SIZES = {
        128: 16,
        192: 24,
        256: 32,
    }

    @staticmethod
    def derive_keys(secret: bytes, salt: bytes, key_size: int):
        if key_size not in SecureVaultCrypto.VALID_KEY_SIZES:
            raise ValueError("Invalid AES key size")

        key_length = SecureVaultCrypto.VALID_KEY_SIZES[key_size]

        material = HKDF(
            algorithm=hashes.SHA256(),
            length=2 * key_length,
            salt=salt,
            info=b"SecureVault-v1",
        ).derive(secret)

        return material[:key_length], material[key_length:]

    @staticmethod
    def encrypt(message: str, encryption_key: bytes, mac_key: bytes):
        iv = os.urandom(16)

        padder = padding.PKCS7(128).padder()
        padded = padder.update(message.encode("utf-8"))
        padded += padder.finalize()

        cipher = Cipher(algorithms.AES(encryption_key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()

        cmac = CMAC(algorithms.AES(mac_key))
        cmac.update(b"SecureVault-v1" + iv + ciphertext)
        tag = cmac.finalize()

        return {
            "iv": iv.hex(),
            "ciphertext": ciphertext.hex(),
            "tag": tag.hex(),
        }

    @staticmethod
    def decrypt(data: dict, encryption_key: bytes, mac_key: bytes):
        iv = bytes.fromhex(data["iv"])
        ciphertext = bytes.fromhex(data["ciphertext"])
        received_tag = bytes.fromhex(data["tag"])

        if len(iv) != 16 or not ciphertext or len(ciphertext) % 16:
            raise ValueError("Invalid encrypted message")

        cmac = CMAC(algorithms.AES(mac_key))
        cmac.update(b"SecureVault-v1" + iv + ciphertext)
        cmac.verify(received_tag)

        cipher = Cipher(algorithms.AES(encryption_key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()

        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()

        return plaintext.decode("utf-8")
