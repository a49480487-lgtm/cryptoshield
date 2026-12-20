"""AES-GCM (simple version)."""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PASSWORD_FORMAT = b"CSH1"
SALT_LENGTH = 16
NONCE_LENGTH = 12
TAG_LENGTH = 16
PBKDF2_ITERATIONS = 600_000
CHUNK_SIZE = 64 * 1024


def _validate_password(password):
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not password:
        raise ValueError("password must not be empty")
    return password.encode("utf-8")


def _derive_key(password, salt):
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    ).derive(_validate_password(password))


def _validate_key(key):
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    key = bytes(key)
    if len(key) not in {16, 24, 32}:
        raise ValueError("AES key must be 16, 24, or 32 bytes long")
    return key


def _validate_text(text):
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    return text


def generate_key():
    # مفتاح سري 256 بت
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(text, key):
    text = _validate_text(text)
    key = _validate_key(key)
    nonce = os.urandom(12)  # Nonce جديد عشوائي في كل تشفير
    cipher = AESGCM(key).encrypt(nonce, text.encode("utf-8"), None)
    return nonce + cipher  # نحط الـ Nonce في أول الناتج


def aes_decrypt(data, key):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    key = _validate_key(key)
    data = bytes(data)
    if len(data) < 12:
        raise ValueError("data is too short to contain a nonce")
    nonce = data[:12]  # نطلع الـ Nonce من أول الناتج
    cipher = data[12:]
    # لو المفتاح غلط أو البيانات اتعدلت، هيطلع خطأ
    return AESGCM(key).decrypt(nonce, cipher, None).decode("utf-8")


def aes_encrypt_password(text, password):
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)
    ciphertext = AESGCM(_derive_key(password, salt)).encrypt(
        nonce, text.encode("utf-8"), PASSWORD_FORMAT
    )
    return PASSWORD_FORMAT + salt + nonce + ciphertext


def aes_decrypt_password(data, password):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    data = bytes(data)
    header_length = len(PASSWORD_FORMAT) + SALT_LENGTH + NONCE_LENGTH
    if len(data) < header_length + TAG_LENGTH or not data.startswith(PASSWORD_FORMAT):
        raise ValueError("data is not a valid password-encrypted AES payload")
    salt_start = len(PASSWORD_FORMAT)
    nonce_start = salt_start + SALT_LENGTH
    nonce_end = nonce_start + NONCE_LENGTH
    key = _derive_key(password, data[salt_start:nonce_start])
    plaintext = AESGCM(key).decrypt(
        data[nonce_start:nonce_end], data[nonce_end:], PASSWORD_FORMAT
    )
    return plaintext.decode("utf-8")


def aes_encrypt_file(source, destination, password):
    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)
    encryptor = Cipher(
        algorithms.AES(_derive_key(password, salt)), modes.GCM(nonce)
    ).encryptor()
    encryptor.authenticate_additional_data(PASSWORD_FORMAT)
    destination.write(PASSWORD_FORMAT + salt + nonce)
    while chunk := source.read(CHUNK_SIZE):
        destination.write(encryptor.update(chunk))
    destination.write(encryptor.finalize())
    destination.write(encryptor.tag)


def aes_decrypt_file(source, destination, password):
    header_length = len(PASSWORD_FORMAT) + SALT_LENGTH + NONCE_LENGTH
    header = source.read(header_length)
    if len(header) != header_length or not header.startswith(PASSWORD_FORMAT):
        raise ValueError("file is not a valid password-encrypted AES file")
    salt_start = len(PASSWORD_FORMAT)
    nonce_start = salt_start + SALT_LENGTH
    nonce_end = nonce_start + NONCE_LENGTH
    key = _derive_key(password, header[salt_start:nonce_start])
    decryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(header[nonce_start:nonce_end], min_tag_length=TAG_LENGTH),
    ).decryptor()
    decryptor.authenticate_additional_data(PASSWORD_FORMAT)
    ciphertext_tail = b""
    while True:
        chunk = source.read(CHUNK_SIZE)
        if not chunk:
            break
        combined = ciphertext_tail + chunk
        process_length = len(combined) - TAG_LENGTH
        if process_length > 0:
            destination.write(decryptor.update(combined[:process_length]))
            ciphertext_tail = combined[process_length:]
        else:
            ciphertext_tail = combined
    if len(ciphertext_tail) < TAG_LENGTH:
        raise ValueError("encrypted file is incomplete")
    destination.write(decryptor.finalize_with_tag(ciphertext_tail))


if __name__ == "__main__":
    key = generate_key()
    message = "Hello AES-GCM"
    data = aes_encrypt(message, key)
    print("Original :", message)
    print("Encrypted:", data.hex())
    print("Decrypted:", aes_decrypt(data, key))
