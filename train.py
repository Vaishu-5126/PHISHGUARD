"""Train the phishing classifier.

Usage:  python train.py data/Phishing_Email.csv
The CSV needs the columns "Email Text" and "Email Type".
"""
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline


def train(csv_path, model_path="model/phishing.joblib", min_df=2):
    data = pd.read_csv(csv_path)[["Email Text", "Email Type"]].dropna()
    # Remove repeated emails so the same text cannot be in both train and test.
    data = data.drop_duplicates("Email Text")
    text = data["Email Text"].astype(str).str.slice(0, 20000)
    label = (data["Email Type"] == "Phishing Email").astype(int)

    x_train, x_test, y_train, y_test = train_test_split(
        text, label, test_size=0.2, stratify=label, random_state=42
    )
    model = make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), min_df=min_df, max_features=50000, sublinear_tf=True),
        LogisticRegression(max_iter=1000, class_weight="balanced"),
    )
    model.fit(x_train, y_train)

    predicted = model.predict(x_test)
    print(f"Emails used: {len(data)}  (tested on {len(x_test)} unseen)")
    print(classification_report(y_test, predicted, target_names=["safe", "phishing"], zero_division=0))
    print("Confusion matrix [[safe->safe, safe->phishing], [phishing->safe, phishing->phishing]]")
    print(confusion_matrix(y_test, predicted))

    Path(model_path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    print("Saved", model_path)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    train(sys.argv[1])
