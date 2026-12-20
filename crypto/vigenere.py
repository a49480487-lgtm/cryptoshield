"""Vigenère cipher helpers for educational use."""

MAX_DETAIL_LETTERS = 200


def _normalize_key(key):
    if not isinstance(key, str):
        raise TypeError("key must be a string")
    normalized = "".join(
        character for character in key.upper()
        if "A" <= character <= "Z"
    )
    if not normalized:
        raise ValueError("key must contain at least one English letter")
    return normalized


def vigenere_process(text, key, action):
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if action not in {"encrypt", "decrypt"}:
        raise ValueError("action must be 'encrypt' or 'decrypt'")

    normalized_key = _normalize_key(key)
    direction = 1 if action == "encrypt" else -1
    result = []
    operations = [f"Repeat key: {normalized_key}"]
    letter_index = 0

    for character in text:
        upper_character = character.upper()
        if len(upper_character) == 1 and "A" <= upper_character <= "Z":
            key_character = normalized_key[letter_index % len(normalized_key)]
            base = ord("A") if character.isupper() else ord("a")
            text_value = ord(upper_character) - ord("A")
            key_value = ord(key_character) - ord("A")
            result_value = (text_value + direction * key_value) % 26
            transformed = chr(base + result_value)
            result.append(transformed)
            if letter_index < MAX_DETAIL_LETTERS:
                operator = "+" if direction > 0 else "-"
                operations.append(
                    f"{letter_index + 1}. {character}({text_value}) {operator} "
                    f"{key_character}({key_value}) mod 26 → "
                    f"{transformed}({result_value})"
                )
            letter_index += 1
        else:
            result.append(character)

    if letter_index > MAX_DETAIL_LETTERS:
        operations.append(
            f"Showing the first {MAX_DETAIL_LETTERS} letter steps; all letters were processed."
        )
    steps = {
        "title": f"Vigenère {action} steps",
        "operations": operations,
        "note": "Spaces and punctuation stay unchanged; the key advances on letters only.",
    }
    return "".join(result), steps


def vigenere_encrypt(text, key):
    return vigenere_process(text, key, "encrypt")[0]


def vigenere_decrypt(text, key):
    return vigenere_process(text, key, "decrypt")[0]
