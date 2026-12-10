"""
PHISHNET AI — Reference Python ML Training Pipeline (Scikit-learn)
Trains TF-IDF + Logistic Regression and Random Forest classifiers with zero data leakage.
"""

from pathlib import Path
import pickle
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix


def train_text_pipeline(texts: list[str], labels: list[int], model_name: str, out_dir: Path) -> dict:
    # Split BEFORE fitting vectorizer to eliminate data leakage
    X_train_raw, X_test_raw, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )

    vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", max_features=1500)
    X_train = vectorizer.fit_transform(X_train_raw)
    X_test = vectorizer.transform(X_test_raw)

    clf = LogisticRegression(max_iter=1000, C=1.0, class_weight="balanced")
    clf.fit(X_train, y_train)

    preds = clf.predict(X_test)
    metrics = {
        "model": model_name,
        "accuracy": round(float(accuracy_score(y_test, preds)) * 100, 2),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)) * 100, 2),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)) * 100, 2),
        "f1": round(float(f1_score(y_test, preds, zero_division=0)) * 100, 2),
        "confusion_matrix": confusion_matrix(y_test, preds).tolist(),
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / f"{model_name}.pkl", "wb") as f:
        pickle.dump({"vectorizer": vectorizer, "classifier": clf, "metrics": metrics}, f)

    return metrics
