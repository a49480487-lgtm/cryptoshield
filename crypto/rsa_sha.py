"""RSA + SHA-256 (simple version)."""

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _require_text(value, name):
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    return value


# 1) SHA-256: بصمة للبيانات
def sha256_hash(text):
    text = _require_text(text, "text")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check_integrity(text, expected_hash):
    text = _require_text(text, "text")
    expected_hash = _require_text(expected_hash, "expected_hash")
    # لو البيانات اتغيرت حتى حرف واحد، الـ Hash هيختلف
    return sha256_hash(text) == expected_hash.lower()


# 2) توليد مفاتيح RSA
def generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key


# 3) التشفير بالمفتاح العام وفك التشفير بالمفتاح الخاص
def _padding():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def rsa_encrypt(text, public_key):
    text = _require_text(text, "text")
    if public_key is None or not hasattr(public_key, "encrypt"):
        raise TypeError("public_key must be a valid RSA public key")
    return public_key.encrypt(text.encode("utf-8"), _padding())


def rsa_decrypt(cipher, private_key):
    if private_key is None or not hasattr(private_key, "decrypt"):
        raise TypeError("private_key must be a valid RSA private key")
    return private_key.decrypt(cipher, _padding()).decode("utf-8")


if __name__ == "__main__":
    private_key, public_key = generate_keys()

    message = "Hello RSA"
    cipher = rsa_encrypt(message, public_key)
    print("Original :", message)
    print("Encrypted:", cipher.hex()[:60], "...")
    print("Decrypted:", rsa_decrypt(cipher, private_key))

    h = sha256_hash(message)
    print("SHA-256  :", h)
    print("Same data    ->", check_integrity("Hello RSA", h))
    print("Changed data ->", check_integrity("Hello RSB", h))
