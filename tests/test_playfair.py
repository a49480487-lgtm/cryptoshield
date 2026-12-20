import pytest

from crypto.playfair import build_matrix, playfair_decrypt, playfair_encrypt


def test_playfair_standard_example():
    assert playfair_encrypt("INSTRUMENTS", "MONARCHY") == "GATLMZCLRQXA"


def test_playfair_matrix_is_five_by_five_and_merges_j():
    matrix = build_matrix("JIGSAW")

    assert len(matrix) == 5
    assert all(len(row) == 5 for row in matrix)
    assert "J" not in "".join("".join(row) for row in matrix)
    assert "I" in "".join("".join(row) for row in matrix)


def test_playfair_repeated_letters_and_odd_text_use_fillers():
    encrypted = playfair_encrypt("BALLOON", "MONARCHY")

    assert len(encrypted) % 2 == 0
    assert playfair_decrypt(encrypted, "MONARCHY") == "BALXLOON"


def test_playfair_rejects_empty_key_and_odd_ciphertext():
    with pytest.raises(ValueError, match="key must contain"):
        playfair_encrypt("HELLO", "123")
    with pytest.raises(ValueError, match="even number"):
        playfair_decrypt("ABC", "MONARCHY")
