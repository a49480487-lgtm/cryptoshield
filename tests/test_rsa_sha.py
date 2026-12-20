from crypto.rsa_sha import (
    check_integrity,
    generate_keys,
    rsa_decrypt,
    rsa_encrypt,
    sha256_hash,
)


def test_sha256_known_value():
    assert sha256_hash("abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_integrity_detects_change():
    h = sha256_hash("hello")
    assert check_integrity("hello", h) is True
    assert check_integrity("hellp", h) is False


def test_rsa_roundtrip():
    private_key, public_key = generate_keys()
    cipher = rsa_encrypt("Hello RSA", public_key)
    assert rsa_decrypt(cipher, private_key) == "Hello RSA"
