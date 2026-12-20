# Test results

## Scenarios

| Algorithm | Scenario | Expected | Result |
|---|---|---|---|
| Caesar | Encrypt then decrypt with the same key | Original text | PASS |
| Caesar | Decrypt with a wrong key | Text is NOT the original | PASS |
| Caesar | Spaces, digits and symbols | Unchanged | PASS |
| Caesar | Key is not a number | TypeError | PASS |
| AES-GCM | Encrypt then decrypt | Original text | PASS |
| AES-GCM | Same message encrypted twice | Different outputs (new nonce) | PASS |
| AES-GCM | Decrypt with a wrong key | Error (InvalidTag) | PASS |
| AES-GCM | Ciphertext modified by 1 bit | Error (tampering detected) | PASS |
| AES-GCM | Password-based message encryption and decryption | Original text | PASS |
| AES-GCM | Wrong password or modified message | Authentication error | PASS |
| AES-GCM | Password-based file round trip (empty, small, and multi-chunk files) | Original bytes | PASS |
| AES-GCM | Wrong password for encrypted file | Authentication error | PASS |
| Playfair | Standard MONARCHY example | GATLMZCLRQXA | PASS |
| Playfair | 5×5 square with I/J combined | Exactly 25 letters, no J | PASS |
| Playfair | Repeated letters and odd-length plaintext | Pairs use fillers and decrypt consistently | PASS |
| Vigenère | Standard LEMON example | LXFOPVEFRNHR | PASS |
| Vigenère | Mixed case and punctuation | Case preserved; punctuation unchanged | PASS |
| Vigenère | Invalid key | Clear validation error | PASS |
| RSA | Encrypt then decrypt | Original text | PASS |
| RSA | Generate and use visible PEM key pair through API | Original text | PASS |
| RSA | Decrypt with a wrong private key | Error | PASS |
| RSA | Message too long (500 chars) | Error | PASS |
| SHA-256 | Known test value for 'abc' | ba7816bf...15ad | PASS |
| SHA-256 | Same data verified | True | PASS |
| SHA-256 | Data modified by 1 letter | False (change detected) | PASS |
| AI (local) | Phishing message | Phishing | PASS |
| AI (local) | Normal message | Safe | PASS |

Automated suite: 67/67 tests passed after adding Playfair and Vigenère cipher and API tests.

## Performance (average time per operation)

| Operation | Time (ms) |
|---|---|
| Caesar encrypt (1000 chars) | 0.095 |
| AES-GCM encrypt (1000 chars) | 0.002 |
| AES-GCM decrypt (1000 chars) | 0.002 |
| SHA-256 hash (1000 chars) | 0.001 |
| RSA-2048 key generation | 27.573 |
| RSA encrypt (short text) | 0.019 |
| RSA decrypt (short text) | 0.420 |
| Local model prediction | 0.336 |
