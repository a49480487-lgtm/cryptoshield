import pytest

from crypto.caesar import caesar_bruteforce, caesar_decrypt, caesar_encrypt


def test_basic_lowercase():
    assert caesar_encrypt("abc", 3) == "def"


def test_wraparound():
    assert caesar_encrypt("xyz", 3) == "abc"
    assert caesar_decrypt("abc", 3) == "xyz"


def test_uppercase_preserved():
    assert caesar_encrypt("ABC", 1) == "BCD"
    assert caesar_encrypt("Hello", 3) == "Khoor"


def test_spaces_digits_punctuation_unchanged():
    assert caesar_encrypt("Hello, World! 123", 3) == "Khoor, Zruog! 123"


def test_non_english_characters_unchanged():
    assert caesar_encrypt("مرحبا abc", 3) == "مرحبا def"


def test_roundtrip_many_keys():
    msg = "The Quick Brown Fox, 2026!"
    for key in range(-30, 60):
        assert caesar_decrypt(caesar_encrypt(msg, key), key) == msg


def test_key_zero_and_26_are_identity():
    assert caesar_encrypt("Test", 0) == "Test"
    assert caesar_encrypt("Test", 26) == "Test"


def test_large_key_equals_reduced_key():
    assert caesar_encrypt("hello", 29) == caesar_encrypt("hello", 3)


def test_negative_key():
    assert caesar_encrypt("abc", -1) == "zab"


def test_empty_string():
    assert caesar_encrypt("", 5) == ""
    assert caesar_decrypt("", 5) == ""


def test_invalid_key_type():
    with pytest.raises(TypeError):
        caesar_encrypt("abc", "3")
    with pytest.raises(TypeError):
        caesar_encrypt("abc", 3.5)
    with pytest.raises(TypeError):
        caesar_encrypt("abc", True)


def test_invalid_text_type():
    with pytest.raises(TypeError):
        caesar_encrypt(123, 3)


def test_bruteforce_contains_original():
    enc = caesar_encrypt("attack at dawn", 7)
    results = dict(caesar_bruteforce(enc))
    assert len(results) == 26
    assert results[7] == "attack at dawn"
