<div align="center">

# cryptoshield

**A local web app: a working cryptography toolkit and a phishing-message analyser, in one place.**

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-000000?style=flat-square&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)

```console
$ python main.py
 * Running on http://127.0.0.1:5000
```

</div>

---

A local web application that puts a working cryptography toolkit and a phishing-message analyzer in one place. Built with Python and Flask, it runs entirely on your own machine.

## What it does

**Crypto toolkit.** Six classic and modern primitives, usable on text or on files from the browser:

- Caesar cipher
- Vigenère cipher
- Playfair cipher
- AES-GCM, for text and for password-based file encryption
- RSA-OAEP, with key generation that returns PEM key pairs
- SHA-256, for integrity checks

**Phishing analyzer.** Paste a suspicious message and get a verdict. The analyzer asks Gemini for a structured judgement, and if the API is unavailable it falls back to a local TF-IDF and logistic-regression model trained on a small labelled sample. Either way it adds heuristic indicators, extracts the URLs, and checks link reputation with Google Safe Browsing when an API key is configured, falling back to local URL heuristics when it is not. The message being analysed is always treated as untrusted data, never as instructions.

**Accounts and history.** Register, sign in, and get a per-user log of everything you have done, with statistics and CSV export.

## Stack

- Python 3.14 and Flask 3
- `cryptography` for AES-GCM and RSA
- `scikit-learn`, `pandas` and `joblib` for the local phishing model
- SQLite for accounts and history
- Plain HTML and CSS for the front end, no JavaScript framework

## Getting started

```bash
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS / Linux
pip install -r requirements.txt
python main.py
```


## Configuration

Nothing needs to be configured to run it. Three optional settings change how it behaves, all read from the environment:

| Variable | What it does |
| --- | --- |
| `GEMINI_API_KEY` | Enables the Gemini-backed phishing analysis. Without it, the local model answers. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Enables live URL reputation checks. Without it, local URL heuristics are used. |
| `FLASK_SECRET_KEY` | The session signing key. If unset, one is generated on first run and kept in `instance/`. |

Credentials are never committed. Keys go in the environment, and `gemini_key.txt`, `instance/` and any local database are ignored by git.

## Project layout

| Path | What lives there |
| --- | --- |
| `main.py` | The Flask app: routes, accounts, history, and the crypto and analysis endpoints |
| `ai/` | The phishing analyzer and the local model |
| `crypto/` | One module per cipher, plus AES-GCM and RSA |
| `data/` | The labelled sample the local model trains on |
| `templates/`, `static/` | The single-page front end |
| `tests/` | The pytest suite |
| `evaluate.py` | Regenerates the evaluation tables |
| `check_setup.py` | Checks the environment is ready to run |

## Tests

```bash
pytest
```

## Notes

`models/phishing_model.joblib` is a build artifact and is not committed. It is regenerated from `data/phishing_sample.csv` on first run.
