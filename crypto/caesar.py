"""Caesar cipher: encrypt, decrypt and brute-force.

Only English letters (A-Z, a-z) are shifted. Spaces, digits,
punctuation and any other characters (including Arabic) are kept as is.
"""

ALPHABET_SIZE = 26


def _validate_key(key):
    if isinstance(key, bool) or not isinstance(key, int):
        raise TypeError("key must be an integer")


def _shift_text(text, shift):
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    result = []
    for ch in text:
        if "a" <= ch <= "z":
            base = ord("a")
            result.append(chr((ord(ch) - base + shift) % ALPHABET_SIZE + base))
        elif "A" <= ch <= "Z":
            base = ord("A")
            result.append(chr((ord(ch) - base + shift) % ALPHABET_SIZE + base))
        else:
            result.append(ch)
    return "".join(result)


def caesar_encrypt(plaintext, key):
    """Shift every English letter forward by `key` positions."""
    _validate_key(key)
    return _shift_text(plaintext, key)


def caesar_decrypt(ciphertext, key):
    """Reverse caesar_encrypt using the same key."""
    _validate_key(key)
    return _shift_text(ciphertext, -key)


def caesar_bruteforce(ciphertext):
    """Try all 26 keys. Returns a list of (key, text) tuples."""
    return [(k, caesar_decrypt(ciphertext, k)) for k in range(ALPHABET_SIZE)]


if __name__ == "__main__":
    message = "Hello, World! 123"
    key = 3
    enc = caesar_encrypt(message, key)
    dec = caesar_decrypt(enc, key)
    print(f"Original : {message}")
    print(f"Encrypted: {enc}")
    print(f"Decrypted: {dec}")
