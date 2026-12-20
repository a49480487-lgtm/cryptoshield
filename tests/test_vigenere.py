import pytest

from crypto.vigenere import vigenere_decrypt, vigenere_encrypt, vigenere_process


def test_vigenere_standard_example():
    assert vigenere_encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"
    assert vigenere_decrypt("LXFOPVEFRNHR", "LEMON") == "ATTACKATDAWN"


def test_vigenere_preserves_case_and_punctuation():
    assert vigenere_encrypt("Attack, at dawn!", "LEMON") == "Lxfopv, ef rnhr!"
    assert vigenere_decrypt("Lxfopv, ef rnhr!", "LEMON") == "Attack, at dawn!"


def test_vigenere_steps_show_calculation_and_bound_long_output():
    result, steps = vigenere_process("ABC", "BC", "encrypt")

    assert result == "BDD"
    assert steps["operations"][1] == "1. A(0) + B(1) mod 26 → B(1)"


def test_vigenere_requires_an_alphabetic_key():
    with pytest.raises(ValueError, match="key must contain"):
        vigenere_encrypt("HELLO", "123")
