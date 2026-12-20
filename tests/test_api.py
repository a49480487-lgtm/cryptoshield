import sqlite3
import struct
import zlib
from io import BytesIO

import pytest

import main
from main import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setitem(app.config, "USER_DATABASE", str(tmp_path / "accounts.sqlite3"))
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-session-secret")
    test_client = app.test_client()
    response = test_client.post(
        "/api/auth/register",
        json={"name": "Test User", "email": "test@example.com", "password": "test-password"},
    )
    assert response.status_code == 201
    return test_client


def test_auth_register_login_logout_and_hash_password(client):
    client.post("/api/auth/logout")
    response = client.post(
        "/api/auth/register",
        json={"name": "Rania", "email": " RANIA@example.com ", "password": "secure-password"},
    )

    assert response.status_code == 201
    assert response.get_json()["user"] == {"name": "Rania", "email": "rania@example.com"}
    with sqlite3.connect(app.config["USER_DATABASE"]) as connection:
        password_hash = connection.execute(
            "SELECT password_hash FROM users WHERE email = ?",
            ("rania@example.com",),
        ).fetchone()[0]
    assert password_hash != "secure-password"

    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").get_json() == {"authenticated": False}
    assert client.get("/api/history").status_code == 401

    login_response = client.post(
        "/api/auth/login",
        json={"email": "RANIA@example.com", "password": "secure-password"},
    )
    assert login_response.status_code == 200
    assert login_response.get_json()["user"]["name"] == "Rania"


def test_auth_rejects_duplicate_email_and_weak_password(client):
    duplicate = client.post(
        "/api/auth/register",
        json={"name": "Someone Else", "email": "TEST@example.com", "password": "another-password"},
    )
    weak_password = client.post(
        "/api/auth/register",
        json={"name": "New User", "email": "new@example.com", "password": "short"},
    )

    assert duplicate.status_code == 409
    assert weak_password.status_code == 400


def test_refreshing_home_preserves_login(client):
    response = client.get("/")

    assert response.status_code == 200
    assert client.get("/api/auth/me").get_json()["authenticated"] is True
    assert client.get("/api/history").status_code == 200


def test_server_restart_invalidates_login_session(client, monkeypatch):
    monkeypatch.setattr(main, "SERVER_INSTANCE_ID", "new-server-instance")

    assert client.get("/api/auth/me").get_json() == {"authenticated": False}
    assert client.get("/api/history").status_code == 401


def test_profile_picture_upload_is_private_and_returns_image(client):
    def png_chunk(chunk_type, data):
        payload = chunk_type + data
        return (
            struct.pack(">I", len(data))
            + payload
            + struct.pack(">I", zlib.crc32(payload) & 0xFFFFFFFF)
        )

    image = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
        + png_chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00\xff"))
        + png_chunk(b"IEND", b"")
    )
    response = client.post(
        "/api/auth/avatar",
        data={"avatar": (BytesIO(image), "profile.png")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    assert client.get("/api/auth/me").get_json()["user"]["avatar_url"] == "/api/auth/avatar"
    image_response = client.get("/api/auth/avatar")
    assert image_response.status_code == 200
    assert image_response.mimetype == "image/png"
    assert image_response.data == image

    other_client = app.test_client()
    registration = other_client.post(
        "/api/auth/register",
        json={"name": "Other User", "email": "other@example.com", "password": "another-password"},
    )
    assert registration.status_code == 201
    assert other_client.get("/api/auth/avatar").status_code == 404


def test_profile_picture_rejects_unrecognized_content(client):
    response = client.post(
        "/api/auth/avatar",
        data={"avatar": (BytesIO(b"not an image"), "profile.png")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "Use a PNG, JPEG, or WebP image."


def test_history_is_private_to_each_account_and_clear_is_scoped(client):
    client.post(
        "/api/crypto",
        json={"algo": "caesar", "action": "encrypt", "text": "abc", "key": 3},
    )
    other_client = app.test_client()
    registration = other_client.post(
        "/api/auth/register",
        json={"name": "Other User", "email": "other@example.com", "password": "another-password"},
    )
    assert registration.status_code == 201
    other_client.post(
        "/api/crypto",
        json={"algo": "caesar", "action": "encrypt", "text": "xyz", "key": 3},
    )
    assert len(client.get("/api/history").get_json()) == 1
    assert len(other_client.get("/api/history").get_json()) == 1

    response = client.delete("/api/history")

    assert response.status_code == 200
    assert response.get_json() == {"cleared": True}
    assert client.get("/api/history").get_json() == []
    assert len(other_client.get("/api/history").get_json()) == 1


def test_history_persists_after_sign_out_and_new_login(client):
    operation = client.post(
        "/api/crypto",
        json={"algo": "caesar", "action": "encrypt", "text": "abc", "key": 3},
    )
    assert operation.status_code == 200
    client.post("/api/auth/logout")

    new_client = app.test_client()
    login = new_client.post(
        "/api/auth/login",
        json={"email": "test@example.com", "password": "test-password"},
    )

    assert login.status_code == 200
    history = new_client.get("/api/history").get_json()
    assert len(history) == 1
    assert history[0]["algo"] == "caesar"
    assert history[0]["action"] == "encrypt"
    assert history[0]["status"] == "Success"


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        {"action": "encrypt", "text": "abc"},
        {"algo": "unknown", "action": "encrypt", "text": "abc"},
        {"algo": "caesar", "action": "unknown", "text": "abc"},
        {"algo": "caesar", "action": "encrypt", "text": 123},
        {"algo": "caesar", "action": "encrypt", "text": "abc", "key": True},
        {"algo": "caesar", "action": "encrypt", "text": "abc", "key": 3.5},
        {"algo": "caesar", "action": "encrypt", "text": "abc", "key": "not a key"},
    ],
)
def test_crypto_rejects_invalid_requests(client, payload):
    response = client.post("/api/crypto", json=payload)

    assert response.status_code == 400
    assert "error" in response.get_json()


def test_crypto_caesar_roundtrip(client):
    encrypted = client.post(
        "/api/crypto",
        json={"algo": "caesar", "action": "encrypt", "text": "abc", "key": 3},
    )
    decrypted = client.post(
        "/api/crypto",
        json={
            "algo": "caesar",
            "action": "decrypt",
            "text": encrypted.get_json()["result"],
            "key": 3,
        },
    )

    assert encrypted.status_code == 200
    assert decrypted.status_code == 200
    assert decrypted.get_json()["result"] == "abc"


def test_crypto_playfair_returns_matrix_steps_and_roundtrips(client):
    encrypted = client.post(
        "/api/crypto",
        json={
            "algo": "playfair",
            "action": "encrypt",
            "text": "INSTRUMENTS",
            "key": "MONARCHY",
        },
    )

    assert encrypted.status_code == 200
    assert encrypted.get_json()["result"] == "GATLMZCLRQXA"
    assert len(encrypted.get_json()["steps"]["matrix"]) == 5

    decrypted = client.post(
        "/api/crypto",
        json={
            "algo": "playfair",
            "action": "decrypt",
            "text": encrypted.get_json()["result"],
            "key": "MONARCHY",
        },
    )

    assert decrypted.status_code == 200
    assert decrypted.get_json()["result"] == "INSTRUMENTSX"


def test_crypto_vigenere_returns_letter_steps_and_roundtrips(client):
    encrypted = client.post(
        "/api/crypto",
        json={
            "algo": "vigenere",
            "action": "encrypt",
            "text": "ATTACKATDAWN",
            "key": "LEMON",
        },
    )

    assert encrypted.status_code == 200
    assert encrypted.get_json()["result"] == "LXFOPVEFRNHR"
    assert encrypted.get_json()["steps"]["operations"][1].startswith("1. A(0)")

    decrypted = client.post(
        "/api/crypto",
        json={
            "algo": "vigenere",
            "action": "decrypt",
            "text": encrypted.get_json()["result"],
            "key": "LEMON",
        },
    )

    assert decrypted.status_code == 200
    assert decrypted.get_json()["result"] == "ATTACKATDAWN"


def test_crypto_aes_password_roundtrip(client):
    encrypted = client.post(
        "/api/crypto",
        json={"algo": "aes", "action": "encrypt", "text": "secret", "key": "12345"},
    )
    decrypted = client.post(
        "/api/crypto",
        json={
            "algo": "aes",
            "action": "decrypt",
            "text": encrypted.get_json()["result"],
            "key": "12345",
        },
    )

    assert encrypted.status_code == 200
    assert decrypted.status_code == 200
    assert decrypted.get_json()["result"] == "secret"


def test_crypto_aes_rejects_wrong_password(client):
    encrypted = client.post(
        "/api/crypto",
        json={"algo": "aes", "action": "encrypt", "text": "secret", "key": "12345"},
    )
    response = client.post(
        "/api/crypto",
        json={
            "algo": "aes",
            "action": "decrypt",
            "text": encrypted.get_json()["result"],
            "key": "wrong",
        },
    )

    assert response.status_code == 400
    assert "password is incorrect" in response.get_json()["error"]


def test_crypto_aes_requires_password(client):
    response = client.post(
        "/api/crypto",
        json={"algo": "aes", "action": "encrypt", "text": "secret"},
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "Enter an AES password."


def test_rsa_key_generation_and_roundtrip(client):
    keys = client.post("/api/rsa/keys").get_json()
    encrypted = client.post(
        "/api/crypto",
        json={
            "algo": "rsa",
            "action": "encrypt",
            "text": "short message",
            "public_key": keys["public_key"],
        },
    )
    decrypted = client.post(
        "/api/crypto",
        json={
            "algo": "rsa",
            "action": "decrypt",
            "text": encrypted.get_json()["result"],
            "private_key": keys["private_key"],
        },
    )

    assert encrypted.status_code == 200
    assert decrypted.status_code == 200
    assert decrypted.get_json()["result"] == "short message"


def test_file_encryption_roundtrip(client):
    encrypted = client.post(
        "/api/crypto/file",
        data={
            "action": "encrypt",
            "password": "12345",
            "file": (BytesIO(b"file contents"), "notes.txt"),
        },
        content_type="multipart/form-data",
    )
    decrypted = client.post(
        "/api/crypto/file",
        data={
            "action": "decrypt",
            "password": "12345",
            "file": (BytesIO(encrypted.data), "notes.txt.cshield"),
        },
        content_type="multipart/form-data",
    )

    assert encrypted.status_code == 200
    assert encrypted.headers["Content-Disposition"].endswith('filename=notes.txt.cshield')
    assert decrypted.status_code == 200
    assert decrypted.data == b"file contents"
    assert decrypted.headers["Content-Disposition"].endswith('filename=notes.txt')
    encrypted.close()
    decrypted.close()


def test_file_decryption_rejects_wrong_password(client):
    encrypted = client.post(
        "/api/crypto/file",
        data={
            "action": "encrypt",
            "password": "12345",
            "file": (BytesIO(b"file contents"), "notes.txt"),
        },
        content_type="multipart/form-data",
    )
    response = client.post(
        "/api/crypto/file",
        data={
            "action": "decrypt",
            "password": "wrong",
            "file": (BytesIO(encrypted.data), "notes.txt.cshield"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "password is incorrect" in response.get_json()["error"]
    encrypted.close()
    response.close()


def test_file_decryption_rejects_tampering(client):
    encrypted = client.post(
        "/api/crypto/file",
        data={
            "action": "encrypt",
            "password": "12345",
            "file": (BytesIO(b"file contents"), "notes.txt"),
        },
        content_type="multipart/form-data",
    )
    corrupted = bytearray(encrypted.data)
    corrupted[-1] ^= 1
    response = client.post(
        "/api/crypto/file",
        data={
            "action": "decrypt",
            "password": "12345",
            "file": (BytesIO(corrupted), "notes.txt.cshield"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "file was changed" in response.get_json()["error"]
    encrypted.close()
    response.close()


@pytest.mark.parametrize("payload", [None, [], {"text": 123}])
def test_analyze_rejects_invalid_requests(client, payload):
    response = client.post("/api/analyze", json=payload)

    assert response.status_code == 400
    assert "error" in response.get_json()


def test_analyze_rejects_empty_text(client):
    response = client.post("/api/analyze", json={"text": "   "})

    assert response.status_code == 400
    assert response.get_json()["error"] == "Enter a message first."


def test_analyze_uses_local_model_when_gemini_is_unavailable(client, monkeypatch):
    from main import GeminiError
    import main

    def fail_gemini(text):
        raise GeminiError("API key unavailable")

    monkeypatch.setattr(main, "analyze_with_gemini", fail_gemini)
    response = client.post(
        "/api/analyze",
        json={"text": "Your account is suspended. Verify your password now"},
    )

    assert response.status_code == 200
    assert response.get_json()["label"] == "Phishing"
    assert response.get_json()["source"] == "Local model"
    assert response.get_json()["risk_level"] in {"Low", "Medium", "High", "Critical"}


def test_analyze_returns_link_reputation_and_risk(client, monkeypatch):
    monkeypatch.setattr(
        main,
        "analyze_with_gemini",
        lambda text: {
            "label": "Phishing",
            "probability": 92,
            "indicators": ["Suspicious link"],
            "reason": "The message asks for account verification.",
        },
    )
    response = client.post(
        "/api/analyze",
        json={"text": "Verify now: http://192.168.1.10/account/login"},
    )

    assert response.status_code == 200
    data = response.get_json()
    assert data["risk_level"] == "Critical"
    assert data["url_reputation"][0]["status"] == "Suspicious"
    assert data["url_reputation"][0]["source"] == "Local heuristic"


def test_history_export_is_account_scoped_and_csv(client):
    client.post(
        "/api/crypto",
        json={"algo": "caesar", "action": "encrypt", "text": "abc", "key": 3},
    )
    response = client.get("/api/history/export")

    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert b"Time,Algorithm,Action,Status" in response.data
    assert b"caesar,encrypt,Success" in response.data
