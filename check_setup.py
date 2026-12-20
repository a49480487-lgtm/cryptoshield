import subprocess
import sys


def check(name, fn):
    try:
        result = fn()
        print(f"[OK]   {name}: {result}")
        return True
    except Exception as e:
        print(f"[FAIL] {name}: {e}")
        return False


def check_optional(name, fn, unavailable_message):
    try:
        result = fn()
        print(f"[OK]   {name}: {result}")
        return True
    except FileNotFoundError:
        print(f"[SKIP] {name}: {unavailable_message}")
        return True
    except Exception as e:
        print(f"[FAIL] {name}: {e}")
        return False


def python_version():
    v = sys.version_info
    if v < (3, 10):
        raise RuntimeError("Python 3.10+ required")
    return f"{v.major}.{v.minor}.{v.micro}"


def java_version():
    out = subprocess.run(["java", "-version"], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError("Java not installed or not in PATH")
    return (out.stderr or out.stdout).splitlines()[0]


def crypto_test():
    import os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aes = AESGCM(key)
    ct = aes.encrypt(nonce, b"hello", None)
    assert aes.decrypt(nonce, ct, None) == b"hello"
    return "AES-GCM encrypt/decrypt works"


def sklearn_test():
    import sklearn
    import pandas
    return f"scikit-learn {sklearn.__version__}, pandas {pandas.__version__}"


def flask_test():
    import importlib.metadata as md
    import flask  # noqa: F401
    return f"flask {md.version('flask')}"


def tkinter_test():
    import tkinter
    return f"tkinter {tkinter.TkVersion}"


if __name__ == "__main__":
    print("=== Environment Check ===")
    results = [
        check("Python", python_version),
        check_optional("Java", java_version, "install Java only if using Java components"),
        check("cryptography", crypto_test),
        check("scikit-learn / pandas", sklearn_test),
        check("Flask", flask_test),
        check("Tkinter", tkinter_test),
    ]
    print("=========================")
    if all(results):
        print("ALL OK - ready for step 2")
    else:
        print("Some checks failed - fix them before continuing")
