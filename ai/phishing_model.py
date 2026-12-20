"""Phishing detection model: TF-IDF + Logistic Regression (simple version)."""

from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

DATA_PATH = "data/phishing_sample.csv"
MODEL_PATH = "models/phishing_model.joblib"


def train(data_path=DATA_PATH, model_path=MODEL_PATH):
    # 1) تحميل الـ Dataset
    df = pd.read_csv(data_path)
    if "text" not in df.columns or "label" not in df.columns:
        raise ValueError("Training data must contain 'text' and 'label' columns")

    # 2) تقسيم: 80% تدريب و 20% اختبار
    X_train, X_test, y_train, y_test = train_test_split(
        df["text"], df["label"],
        test_size=0.2, random_state=42, stratify=df["label"],
    )

    # 3) النموذج: TF-IDF ثم Logistic Regression
    model = make_pipeline(
        TfidfVectorizer(lowercase=True, stop_words="english"),
        LogisticRegression(C=10, max_iter=1000),
    )
    model.fit(X_train, y_train)

    # 4) التقييم
    predictions = model.predict(X_test)
    print("Accuracy:", accuracy_score(y_test, predictions))
    print(classification_report(y_test, predictions, target_names=["Safe", "Phishing"]))

    # 5) حفظ النموذج
    output_path = Path(model_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output_path)
    print("Model saved to", model_path)
    return model


def load_model(model_path=MODEL_PATH):
    return joblib.load(model_path)


def predict(text, model):
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    text = text.strip()
    if not text:
        raise ValueError("text cannot be empty")
    # يرجع (النتيجة، نسبة احتمال التصيد)
    prob = model.predict_proba([text])[0][1]
    label = "Phishing" if prob >= 0.5 else "Safe"
    return label, float(prob)


if __name__ == "__main__":
    model = train()

    tests = [
        "Your account is locked. Click here to verify your password",
        "Hi, the meeting is at 3 PM tomorrow",
    ]
    print()
    for t in tests:
        label, prob = predict(t, model)
        print(f"{label} ({prob:.2f}) -> {t}")
