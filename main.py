"""CryptoShield - simple Flask web app."""

import os
import re
import secrets
import sqlite3
import tempfile
import io
import csv
from urllib.parse import urlparse
from collections import Counter
from datetime import datetime

from cryptography.exceptions import InvalidTag
import requests
from cryptography.hazmat.primitives import serialization
from flask import Flask, Response, jsonify, render_template, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from ai.phishing_model import MODEL_PATH, load_model, predict as local_predict, train
from ai.gemini_analyzer import GeminiError, analyze_with_gemini
from crypto.aes_gcm import (
    aes_decrypt_password,
    aes_decrypt_file,
    aes_encrypt_password,
    aes_encrypt_file,
)
from crypto.caesar import caesar_decrypt, caesar_encrypt
from crypto.playfair import playfair_process
from crypto.rsa_sha import (
    check_integrity,
    generate_keys,
    rsa_decrypt,
    rsa_encrypt,
    sha256_hash,
)
from crypto.vigenere import vigenere_process

os.chdir(os.path.dirname(os.path.abspath(__file__)))
app = Flask(__name__)


def load_or_create_secret_key():
    secret_key = os.environ.get("FLASK_SECRET_KEY")
    if secret_key:
        if len(secret_key) < 32:
            raise RuntimeError("FLASK_SECRET_KEY must contain at least 32 characters.")
        return secret_key

    os.makedirs(app.instance_path, exist_ok=True)
    secret_path = os.path.join(app.instance_path, "session_secret")
    try:
        with open(secret_path, "x", encoding="ascii") as secret_file:
            secret_file.write(secrets.token_hex(32))
    except FileExistsError:
        pass

    with open(secret_path, "r", encoding="ascii") as secret_file:
        secret_key = secret_file.read().strip()
    if len(secret_key) < 32:
        raise RuntimeError("The Flask session secret is missing or invalid.")
    return secret_key


app.config.update(
    SECRET_KEY=load_or_create_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_COOKIE_SECURE", "").lower() in {"1", "true"},
    PERMANENT_SESSION_LIFETIME=3600,
    USER_DATABASE=os.path.join(app.instance_path, "cryptoshield.sqlite3"),
)
SERVER_INSTANCE_ID = secrets.token_hex(32)

# مفاتيح الخادم تبقى للتوافق مع عملاء API القدامى؛ الواجهة تولد مفاتيحها الخاصة.
rsa_private, rsa_public = generate_keys()
local_model = load_model() if os.path.exists(MODEL_PATH) else train()
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_AVATAR_BYTES = 2 * 1024 * 1024
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
URL_PATTERN = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)


def connect_user_db():
    database_path = app.config["USER_DATABASE"]
    os.makedirs(os.path.dirname(os.path.abspath(database_path)), exist_ok=True)
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            avatar_data BLOB,
            avatar_mime TEXT
        )
        """
    )
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(users)")}
    if "avatar_data" not in columns:
        connection.execute("ALTER TABLE users ADD COLUMN avatar_data BLOB")
    if "avatar_mime" not in columns:
        connection.execute("ALTER TABLE users ADD COLUMN avatar_mime TEXT")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS operation_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            time TEXT NOT NULL,
            algo TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL
        )
        """
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_operation_history_user_id_id "
        "ON operation_history(user_id, id)"
    )
    connection.commit()
    return connection


def detect_avatar_mime(data):
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def log(algo, action, status):
    connection = connect_user_db()
    try:
        connection.execute(
            """
            INSERT INTO operation_history (user_id, time, algo, action, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                session["user_id"],
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                algo,
                action,
                status,
            ),
        )
        connection.commit()
    finally:
        connection.close()


def find_indicators(text):
    lowered = text.lower()
    indicators = []
    if re.search(r"\b(urgent|immediately|now|today|final warning|24 hours|suspended)\b", lowered):
        indicators.append("Urgency or threat")
    if "http" in lowered or "www." in lowered or "click" in lowered:
        indicators.append("Suspicious link")
    if re.search(r"\b(password|pin|card|bank|credit|passport|verify|account)\b", lowered):
        indicators.append("Request for account information")
    return indicators


def get_risk_level(probability, label):
    if label == "Phishing" and probability >= 80:
        return "Critical"
    if probability >= 60:
        return "High"
    if probability >= 35:
        return "Medium"
    return "Low"


def extract_urls(text):
    urls = []
    for match in URL_PATTERN.findall(text):
        url = match.rstrip(".,;!?")
        if url not in urls:
            urls.append(url)
    return urls[:10]


def check_url_reputation(url):
    api_key = (os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY") or "").strip()
    if not api_key:
        parsed = urlparse(url)
        suspicious = (
            parsed.scheme != "https"
            or "@" in parsed.netloc
            or re.search(r"\d{1,3}(?:\.\d{1,3}){3}", parsed.hostname or "")
            or any(part in (parsed.hostname or "").lower() for part in (
                "login", "verify", "secure", "account", "suspended", "wallet"
            ))
        )
        return {
            "url": url,
            "status": "Suspicious" if suspicious else "Not flagged",
            "source": "Local heuristic",
        }

    try:
        response = requests.post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            params={"key": api_key},
            json={
                "client": {"clientId": "cryptoshield", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            },
            timeout=10,
        )
        response.raise_for_status()
        matches = response.json().get("matches", [])
        return {
            "url": url,
            "status": "Malicious" if matches else "Clean",
            "source": "Google Safe Browsing",
        }
    except requests.RequestException:
        return {"url": url, "status": "Unknown", "source": "Google Safe Browsing"}


@app.get("/")
def home():
    return render_template("index.html")


@app.before_request
def require_login_for_api():
    if (
        "user_id" in session
        and session.get("server_instance_id") != SERVER_INSTANCE_ID
    ):
        session.clear()

    public_auth_routes = {
        "/api/auth/login",
        "/api/auth/register",
        "/api/auth/me",
    }
    if (
        request.path.startswith("/api/")
        and request.path not in public_auth_routes
        and "user_id" not in session
    ):
        return jsonify(error="Please log in to continue."), 401


@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Request body must be a JSON object."), 400

    name = data.get("name")
    email = data.get("email")
    password = data.get("password")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
        return jsonify(error="Enter a name between 1 and 80 characters."), 400
    if (
        not isinstance(email, str)
        or len(email.strip()) > 254
        or not EMAIL_PATTERN.fullmatch(email.strip())
    ):
        return jsonify(error="Enter a valid email address."), 400
    if not isinstance(password, str) or not 8 <= len(password) <= 128:
        return jsonify(error="Password must be between 8 and 128 characters."), 400

    name = name.strip()
    email = email.strip().lower()
    connection = connect_user_db()
    try:
        cursor = connection.execute(
            "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
            (name, email, generate_password_hash(password)),
        )
        connection.commit()
        user_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        connection.rollback()
        return jsonify(error="An account with this email already exists."), 409
    finally:
        connection.close()

    session.clear()
    session.update(
        user_id=user_id,
        user_name=name,
        user_email=email,
        has_avatar=False,
        server_instance_id=SERVER_INSTANCE_ID,
    )
    return jsonify(
        authenticated=True,
        user={"name": name, "email": email},
    ), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Request body must be a JSON object."), 400

    email = data.get("email")
    password = data.get("password")
    if (
        not isinstance(email, str)
        or not EMAIL_PATTERN.fullmatch(email.strip())
        or not isinstance(password, str)
        or not password
        or len(password) > 128
    ):
        return jsonify(error="Enter a valid email address and password."), 400

    connection = connect_user_db()
    try:
        user = connection.execute(
            "SELECT id, name, email, password_hash, avatar_mime FROM users WHERE email = ?",
            (email.strip().lower(),),
        ).fetchone()
    finally:
        connection.close()

    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify(error="Email or password is incorrect."), 401

    session.clear()
    session.update(
        user_id=user["id"],
        user_name=user["name"],
        user_email=user["email"],
        has_avatar=bool(user["avatar_mime"]),
        server_instance_id=SERVER_INSTANCE_ID,
    )
    return jsonify(
        authenticated=True,
        user={
            "name": user["name"],
            "email": user["email"],
            "avatar_url": "/api/auth/avatar" if user["avatar_mime"] else None,
        },
    )


@app.get("/api/auth/me")
def current_user():
    if "user_id" not in session:
        return jsonify(authenticated=False)
    return jsonify(
        authenticated=True,
        user={
            "name": session["user_name"],
            "email": session["user_email"],
            "avatar_url": "/api/auth/avatar" if session.get("has_avatar") else None,
        },
    )


@app.post("/api/auth/logout")
def logout():
    session.clear()
    return jsonify(authenticated=False)


@app.route("/api/auth/avatar", methods=["GET", "POST"])
def profile_avatar():
    user_id = session["user_id"]
    if request.method == "GET":
        connection = connect_user_db()
        try:
            user = connection.execute(
                "SELECT avatar_data, avatar_mime FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        finally:
            connection.close()
        if user is None or user["avatar_data"] is None:
            return jsonify(error="No profile picture has been uploaded."), 404
        return Response(
            user["avatar_data"],
            mimetype=user["avatar_mime"],
            headers={"Cache-Control": "private, no-store"},
        )

    if request.content_length and request.content_length > MAX_AVATAR_BYTES + 64 * 1024:
        return jsonify(error="Profile pictures must be 2 MB or smaller."), 413
    uploaded = request.files.get("avatar")
    if uploaded is None:
        return jsonify(error="Choose a profile picture first."), 400
    image_data = uploaded.stream.read(MAX_AVATAR_BYTES + 1)
    if len(image_data) > MAX_AVATAR_BYTES:
        return jsonify(error="Profile pictures must be 2 MB or smaller."), 413
    mime_type = detect_avatar_mime(image_data)
    if mime_type is None:
        return jsonify(error="Use a PNG, JPEG, or WebP image."), 400

    connection = connect_user_db()
    try:
        connection.execute(
            "UPDATE users SET avatar_data = ?, avatar_mime = ? WHERE id = ?",
            (image_data, mime_type, user_id),
        )
        connection.commit()
    finally:
        connection.close()
    session["has_avatar"] = True
    return jsonify(avatar_url="/api/auth/avatar")


@app.post("/api/rsa/keys")
def create_rsa_keys():
    private_key, public_key = generate_keys()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    log("RSA", "generate keys", "Success")
    return jsonify(public_key=public_pem, private_key=private_pem)


@app.post("/api/crypto")
def crypto():
    d = request.get_json(silent=True)
    if not isinstance(d, dict):
        return jsonify(error="Request body must be a JSON object."), 400

    algo, action = d.get("algo"), d.get("action")
    if algo not in {"caesar", "aes", "playfair", "rsa", "sha", "vigenere"}:
        return jsonify(error="Choose a supported algorithm."), 400
    if action not in {"encrypt", "decrypt"}:
        return jsonify(error="Action must be 'encrypt' or 'decrypt'."), 400

    text = d.get("text", "")
    if not isinstance(text, str):
        return jsonify(error="Text must be a string."), 400
    if algo == "sha" and not isinstance(d.get("expected", ""), str):
        return jsonify(error="Expected hash must be a string."), 400
    if algo in {"playfair", "vigenere"} and not isinstance(d.get("key"), str):
        return jsonify(error="Enter a keyword containing English letters."), 400
    for key_name in ("public_key", "private_key"):
        if key_name in d and not isinstance(d[key_name], str):
            return jsonify(error=f"{key_name.replace('_', ' ').capitalize()} must be a PEM string."), 400
    if algo == "caesar":
        raw_key = d.get("key", 0)
        if raw_key is None or raw_key == "":
            raw_key = 0
        if isinstance(raw_key, bool) or not isinstance(raw_key, (int, str)):
            return jsonify(error="Caesar key must be an integer."), 400
        try:
            key = int(raw_key)
        except ValueError:
            return jsonify(error="Caesar key must be an integer."), 400

    steps = None
    try:
        if algo == "caesar":
            result = caesar_encrypt(text, key) if action == "encrypt" else caesar_decrypt(text, key)
        elif algo == "aes":
            password = d.get("key", "")
            if not isinstance(password, str) or not password:
                return jsonify(error="Enter an AES password."), 400
            if action == "encrypt":
                result = aes_encrypt_password(text, password).hex()
            else:
                result = aes_decrypt_password(bytes.fromhex(text.strip()), password)
        elif algo == "playfair":
            result, steps = playfair_process(text, d["key"], action)
        elif algo == "rsa":
            if action == "encrypt":
                public_key = (
                    serialization.load_pem_public_key(d["public_key"].encode("ascii"))
                    if d.get("public_key")
                    else rsa_public
                )
                result = rsa_encrypt(text, public_key).hex()
            else:
                private_key = (
                    serialization.load_pem_private_key(
                        d["private_key"].encode("ascii"), password=None
                    )
                    if d.get("private_key")
                    else rsa_private
                )
                result = rsa_decrypt(bytes.fromhex(text.strip()), private_key)
        elif algo == "sha":
            if action == "encrypt":
                result = sha256_hash(text)
            else:
                ok = check_integrity(text, d.get("expected", "").strip().lower())
                result = "Match: the data is intact" if ok else "No match: the data was changed"
        elif algo == "vigenere":
            result, steps = vigenere_process(text, d["key"], action)
        else:
            raise ValueError("unknown algorithm")
    except InvalidTag:
        log(algo, action, "Failed")
        return jsonify(error="AES authentication failed. The password is incorrect or the data was changed."), 400
    except Exception as error:
        log(algo, action, "Failed")
        message = str(error) or "The input or key is invalid."
        rsa_note = " (RSA accepts short text only)." if algo == "rsa" else ""
        return jsonify(error=f"Operation failed: {message}{rsa_note}"), 400
    log(algo, action, "Success")
    response = {"result": result}
    if steps is not None:
        response["steps"] = steps
    return jsonify(response)


@app.post("/api/crypto/file")
def crypto_file():
    action = request.form.get("action")
    password = request.form.get("password", "")
    uploaded = request.files.get("file")
    if action not in {"encrypt", "decrypt"}:
        return jsonify(error="Action must be 'encrypt' or 'decrypt'."), 400
    if not password:
        return jsonify(error="Enter an AES password."), 400
    if uploaded is None or not uploaded.filename:
        return jsonify(error="Choose a file first."), 400
    if request.content_length and request.content_length > MAX_UPLOAD_BYTES + 1024 * 1024:
        return jsonify(error="Files must be 25 MB or smaller."), 413

    original_name = secure_filename(uploaded.filename) or "file"
    if action == "encrypt":
        download_name = original_name + ".cshield"
    elif original_name.endswith(".cshield"):
        download_name = original_name[:-len(".cshield")] or "decrypted-file"
    else:
        download_name = original_name + ".decrypted"

    temporary = tempfile.NamedTemporaryFile(prefix="cryptoshield-", suffix=".tmp", delete=False)
    temporary_path = temporary.name
    try:
        with temporary:
            if action == "encrypt":
                aes_encrypt_file(uploaded.stream, temporary, password)
            else:
                aes_decrypt_file(uploaded.stream, temporary, password)
        response = send_file(temporary_path, as_attachment=True, download_name=download_name)
        file_stream = response.response

        def cleanup_download():
            try:
                yield from file_stream
            finally:
                close = getattr(file_stream, "close", None)
                if close:
                    close()
                remove_download()

        def remove_download():
            try:
                os.remove(temporary_path)
            except FileNotFoundError:
                pass

        response.response = cleanup_download()
        response.call_on_close(remove_download)
    except InvalidTag:
        os.remove(temporary_path)
        log("AES file", action, "Failed")
        return jsonify(error="AES authentication failed. The password is incorrect or the file was changed."), 400
    except Exception as error:
        if os.path.exists(temporary_path):
            os.remove(temporary_path)
        log("AES file", action, "Failed")
        message = str(error) or "The file could not be processed."
        return jsonify(error=f"File operation failed: {message}"), 400

    log("AES file", action, "Success")
    return response


@app.post("/api/analyze")
def analyze():
    d = request.get_json(silent=True)
    if not isinstance(d, dict):
        return jsonify(error="Request body must be a JSON object."), 400

    text = d.get("text", "")
    if not isinstance(text, str):
        return jsonify(error="Text must be a string."), 400
    text = text.strip()
    if not text:
        return jsonify(error="Enter a message first."), 400

    try:
        res = analyze_with_gemini(text)
        source = "Gemini"
    except GeminiError as e:
        print("Gemini error:", e)
        label, probability = local_predict(text, local_model)
        res = {
            "label": label,
            "probability": round(probability * 100, 1),
            "indicators": find_indicators(text),
            "reason": "Gemini is unavailable; this result is from the local demo model.",
        }
        source = "Local model"

    urls = extract_urls(text)
    url_reputation = [check_url_reputation(url) for url in urls]
    risk_level = get_risk_level(res["probability"], res["label"])
    log("AI Analyzer", "analyze", res["label"])
    return jsonify(
        label=res["label"],
        probability=res["probability"],
        risk_level=risk_level,
        indicators=res["indicators"],
        reason=res["reason"],
        source=source,
        urls=urls,
        url_reputation=url_reputation,
    )


@app.get("/api/history")
def get_history():
    connection = connect_user_db()
    try:
        rows = connection.execute(
            """
            SELECT time, algo, action, status
            FROM operation_history
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (session["user_id"],),
        ).fetchall()
        return jsonify([dict(row) for row in rows])
    finally:
        connection.close()


@app.delete("/api/history")
def clear_history():
    connection = connect_user_db()
    try:
        connection.execute(
            "DELETE FROM operation_history WHERE user_id = ?",
            (session["user_id"],),
        )
        connection.commit()
        return jsonify(cleared=True)
    finally:
        connection.close()


@app.get("/api/stats")
def stats():
    connection = connect_user_db()
    try:
        user_history = connection.execute(
            "SELECT algo, status FROM operation_history WHERE user_id = ?",
            (session["user_id"],),
        ).fetchall()
    finally:
        connection.close()
    counts = Counter(item["algo"] for item in user_history)
    analyzed = sum(1 for item in user_history if item["algo"] == "AI Analyzer")
    phishing = sum(
        1 for item in user_history
        if item.get("algo") == "AI Analyzer" and item.get("status") == "Phishing"
    )
    return jsonify(
        total=len(user_history),
        analyzed=analyzed,
        counts=counts,
        phishing=phishing,
    )


@app.get("/api/history/export")
def export_history():
    connection = connect_user_db()
    try:
        rows = connection.execute(
            """
            SELECT time, algo, action, status
            FROM operation_history
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (session["user_id"],),
        ).fetchall()
    finally:
        connection.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Time", "Algorithm", "Action", "Status"])
    for row in rows:
        writer.writerow([row["time"], row["algo"], row["action"], row["status"]])

    return Response(
        "\ufeff" + output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=cryptoshield-report.csv",
            "Cache-Control": "no-store",
        },
    )


if __name__ == "__main__":
    print("Open http://127.0.0.1:5000 in your browser")
    app.run(debug=False)