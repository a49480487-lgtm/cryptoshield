"""Runs test scenarios + performance measurements and saves a report table."""

import os
import time

from cryptography.exceptions import InvalidTag

from ai.phishing_model import MODEL_PATH, load_model, predict, train
from crypto.aes_gcm import aes_decrypt, aes_encrypt, generate_key
from crypto.caesar import caesar_decrypt, caesar_encrypt
from crypto.rsa_sha import (
    check_integrity,
    generate_keys,
    rsa_decrypt,
    rsa_encrypt,
    sha256_hash,
)

os.chdir(os.path.dirname(os.path.abspath(__file__)))
rows = []


def raises(exc, fn):
    try:
        fn()
    except exc:
        return True
    except Exception:
        return False
    return False


def scenario(algo, name, expected, fn):
    try:
        ok = bool(fn())
    except Exception:
        ok = False
    rows.append((algo, name, expected, "PASS" if ok else "FAIL"))


def avg_ms(fn, n):
    start = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - start) / n * 1000


# ---------------- Caesar ----------------
scenario("Caesar", "Encrypt then decrypt with the same key", "Original text",
         lambda: caesar_decrypt(caesar_encrypt("Hello, World! 123", 3), 3) == "Hello, World! 123")
scenario("Caesar", "Decrypt with a wrong key", "Text is NOT the original",
         lambda: caesar_decrypt(caesar_encrypt("Hello", 3), 5) != "Hello")
scenario("Caesar", "Spaces, digits and symbols", "Unchanged",
         lambda: caesar_encrypt("a 1 !", 3) == "d 1 !")
scenario("Caesar", "Key is not a number", "TypeError",
         lambda: raises(TypeError, lambda: caesar_encrypt("abc", "x")))

# ---------------- AES-GCM ----------------
key = generate_key()
scenario("AES-GCM", "Encrypt then decrypt", "Original text",
         lambda: aes_decrypt(aes_encrypt("Hello", key), key) == "Hello")
scenario("AES-GCM", "Same message encrypted twice", "Different outputs (new nonce)",
         lambda: aes_encrypt("Hello", key) != aes_encrypt("Hello", key))
scenario("AES-GCM", "Decrypt with a wrong key", "Error (InvalidTag)",
         lambda: raises(InvalidTag, lambda: aes_decrypt(aes_encrypt("Hello", key), generate_key())))


def modified_data():
    data = bytearray(aes_encrypt("Hello", key))
    data[-1] ^= 1
    return raises(InvalidTag, lambda: aes_decrypt(bytes(data), key))


scenario("AES-GCM", "Ciphertext modified by 1 bit", "Error (tampering detected)", modified_data)

# ---------------- RSA ----------------
priv, pub = generate_keys()
other_priv, _ = generate_keys()
scenario("RSA", "Encrypt then decrypt", "Original text",
         lambda: rsa_decrypt(rsa_encrypt("Hello RSA", pub), priv) == "Hello RSA")
scenario("RSA", "Decrypt with a wrong private key", "Error",
         lambda: raises(ValueError, lambda: rsa_decrypt(rsa_encrypt("Hello", pub), other_priv)))
scenario("RSA", "Message too long (500 chars)", "Error",
         lambda: raises(ValueError, lambda: rsa_encrypt("a" * 500, pub)))

# ---------------- SHA-256 ----------------
h = sha256_hash("hello")
scenario("SHA-256", "Known test value for 'abc'", "ba7816bf...15ad",
         lambda: sha256_hash("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
scenario("SHA-256", "Same data verified", "True", lambda: check_integrity("hello", h) is True)
scenario("SHA-256", "Data modified by 1 letter", "False (change detected)",
         lambda: check_integrity("hellp", h) is False)

# ---------------- AI (local fallback model) ----------------
model = load_model() if os.path.exists(MODEL_PATH) else train()
scenario("AI (local)", "Phishing message", "Phishing",
         lambda: predict("Urgent! Verify your password and bank details now", model)[0] == "Phishing")
scenario("AI (local)", "Normal message", "Safe",
         lambda: predict("The meeting is moved to tomorrow afternoon", model)[0] == "Safe")

# ---------------- Performance ----------------
# warm-up so the first measurement does not include start-up cost
for _ in range(200):
    aes_encrypt("a" * 1000, key)
    sha256_hash("a" * 1000)
    caesar_encrypt("a" * 1000, 3)

perf = []
perf.append(("Caesar encrypt (1000 chars)", avg_ms(lambda: caesar_encrypt("a" * 1000, 3), 1000)))
perf.append(("AES-GCM encrypt (1000 chars)", avg_ms(lambda: aes_encrypt("a" * 1000, key), 1000)))
aes_ct = aes_encrypt("a" * 1000, key)
perf.append(("AES-GCM decrypt (1000 chars)", avg_ms(lambda: aes_decrypt(aes_ct, key), 1000)))
perf.append(("SHA-256 hash (1000 chars)", avg_ms(lambda: sha256_hash("a" * 1000), 1000)))
perf.append(("RSA-2048 key generation", avg_ms(generate_keys, 5)))
ct = rsa_encrypt("Hello RSA", pub)
perf.append(("RSA encrypt (short text)", avg_ms(lambda: rsa_encrypt("Hello RSA", pub), 100)))
perf.append(("RSA decrypt (short text)", avg_ms(lambda: rsa_decrypt(ct, priv), 100)))
perf.append(("Local model prediction", avg_ms(lambda: predict("Verify your password now", model), 100)))

# ---------------- Output ----------------
passed = sum(1 for r in rows if r[3] == "PASS")
lines = ["# Test results", "", "## Scenarios", "",
         "| Algorithm | Scenario | Expected | Result |", "|---|---|---|---|"]
lines += [f"| {a} | {n} | {e} | {r} |" for a, n, e, r in rows]
lines += ["", f"Total: {passed}/{len(rows)} passed", "",
          "## Performance (average time per operation)", "",
          "| Operation | Time (ms) |", "|---|---|"]
lines += [f"| {n} | {t:.3f} |" for n, t in perf]

text = "\n".join(lines)
print(text)
os.makedirs("docs", exist_ok=True)
with open("docs/test_results.md", "w", encoding="utf-8") as f:
    f.write(text + "\n")
print("\nSaved to docs/test_results.md")