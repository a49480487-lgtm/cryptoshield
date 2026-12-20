import os

from ai.phishing_model import predict, train


def test_train_and_predict(tmp_path):
    model_file = str(tmp_path / "model.joblib")
    model = train(model_path=model_file)
    assert os.path.exists(model_file)

    label, prob = predict("Urgent! Verify your password and bank details now", model)
    assert label == "Phishing"

    label, prob = predict("The meeting is moved to tomorrow afternoon", model)
    assert label == "Safe"
