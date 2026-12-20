from io import BytesIO

import pytest
from cryptography.exceptions import InvalidTag

from crypto.aes_gcm import (
    aes_decrypt,
    aes_decrypt_file,
    aes_decrypt_password,
    aes_encrypt,
    aes_encrypt_file,
    aes_encrypt_password,
    generate_key,
)


def test_roundtrip():
    key = generate_key()
    assert aes_decrypt(aes_encrypt("Hello", key), key) == "Hello"


def test_nonce_is_different_each_time():
    key = generate_key()
    assert aes_encrypt("Hello", key) != aes_encrypt("Hello", key)


def test_wrong_key_fails():
    data = aes_encrypt("Hello", generate_key())
    with pytest.raises(InvalidTag):
        aes_decrypt(data, generate_key())


def test_password_encryption_roundtrip_and_random_salt():
    encrypted = aes_encrypt_password("Hello", "12345")

    assert aes_decrypt_password(encrypted, "12345") == "Hello"
    assert aes_encrypt_password("Hello", "12345") != encrypted


def test_password_encryption_rejects_wrong_password_and_tampering():
    encrypted = aes_encrypt_password("Hello", "12345")

    with pytest.raises(InvalidTag):
        aes_decrypt_password(encrypted, "wrong")

    changed = bytearray(encrypted)
    changed[-1] ^= 1
    with pytest.raises(InvalidTag):
        aes_decrypt_password(changed, "12345")


def test_password_encryption_rejects_empty_password():
    with pytest.raises(ValueError, match="password must not be empty"):
        aes_encrypt_password("Hello", "")


@pytest.mark.parametrize("content", [b"", b"small file", bytes(range(256)) * 600])
def test_password_file_encryption_roundtrip(content):
    encrypted = BytesIO()
    aes_encrypt_file(BytesIO(content), encrypted, "12345")

    decrypted = BytesIO()
    aes_decrypt_file(BytesIO(encrypted.getvalue()), decrypted, "12345")

    assert decrypted.getvalue() == content


def test_password_file_decryption_rejects_wrong_password():
    encrypted = BytesIO()
    aes_encrypt_file(BytesIO(b"file contents"), encrypted, "12345")

    with pytest.raises(InvalidTag):
        aes_decrypt_file(BytesIO(encrypted.getvalue()), BytesIO(), "wrong")
