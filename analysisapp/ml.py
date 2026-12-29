"""Phishing ML model training, evaluation, and explainable URL feature attribution."""
from functools import lru_cache
import numpy as np
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from .dataset import FEATURE_LABELS, FEATURE_NAMES, build_training_matrix


def _build_candidates() -> dict:
    return {
        "Majority baseline": DummyClassifier(strategy="most_frequent"),
        "Logistic regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=1000, random_state=42),
        ),
        "Random forest": RandomForestClassifier(
            n_estimators=120,
            max_depth=10,
            min_samples_leaf=4,
            random_state=42,
            n_jobs=1,
        ),
        "Gradient boosting": GradientBoostingClassifier(
            n_estimators=100,
            max_depth=3,
            random_state=42,
        ),
    }


def _evaluate(model, X, y_true) -> dict:
    pred = model.predict(X)
    proba = model.predict_proba(X)
    classes = list(model.classes_)
    pos_idx = classes.index(1) if 1 in classes else 0
    y_prob = proba[:, pos_idx] if 1 in classes else np.zeros(len(y_true))
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    roc_auc = round(float(roc_auc_score(y_true, y_prob)), 3) if len(set(y_true)) > 1 else 0.5
    return {
        "accuracy": round(float(accuracy_score(y_true, pred)), 3),
        "precision": round(float(precision_score(y_true, pred, zero_division=0)), 3),
        "recall": round(float(recall_score(y_true, pred, zero_division=0)), 3),
        "f1": round(float(f1_score(y_true, pred, zero_division=0)), 3),
        "roc_auc": roc_auc,
        "brier": round(float(brier_score_loss(y_true, y_prob)), 4),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


@lru_cache(maxsize=1)
def study():
    X, y = build_training_matrix()
    n = len(X)
    # Dataset is already domain-unique (1 URL per domain) and shuffled reproducibly
    train_end = int(n * 0.6)
    val_end = int(n * 0.8)
    X_train, y_train = X[:train_end], y[:train_end]
    X_val, y_val = X[train_end:val_end], y[train_end:val_end]
    X_test, y_test = X[val_end:], y[val_end:]

    candidates = _build_candidates()
    scores = []
    for name, model in candidates.items():
        model.fit(X_train, y_train)
        val_m = _evaluate(model, X_val, y_val)
        test_m = _evaluate(model, X_test, y_test)
        scores.append(
            {
                "name": name,
                "validation_f1": val_m["f1"],
                "validation_roc_auc": val_m["roc_auc"],
                **test_m,
            }
        )

    winner = max(scores, key=lambda s: (s["validation_f1"], s["validation_roc_auc"]))["name"]
    final_model = _build_candidates()[winner].fit(X_train + X_val, y_train + y_val)
    explainer_lr = make_pipeline(
        StandardScaler(),
        LogisticRegression(max_iter=1000, random_state=42),
    ).fit(X_train + X_val, y_train + y_val)

    counts = {
        "train": len(y_train),
        "validation": len(y_val),
        "test": len(y_test),
        "total": n,
    }
    return final_model, winner, scores, counts, explainer_lr


def predict(features: list[int]) -> dict:
    model, winner, _, _, explainer_lr = study()
    classes = list(model.classes_)
    pos_idx = classes.index(1)
    prob = float(model.predict_proba([features])[0][pos_idx])
    score = max(0, min(100, round(prob * 100)))
    label = 1 if prob >= 0.5 else 0

    scaler = explainer_lr.named_steps["standardscaler"]
    lr = explainer_lr.named_steps["logisticregression"]
    z = scaler.transform([features])[0]
    contribs = z * lr.coef_[0]

    factors = []
    for idx, fname in enumerate(FEATURE_NAMES):
        c = float(contribs[idx])
        factors.append(
            {
                "feature": fname,
                "label": FEATURE_LABELS.get(fname, fname),
                "value": features[idx],
                "contribution": round(c, 3),
                "direction": "increases risk" if c >= 0 else "reduces risk",
            }
        )
    factors.sort(key=lambda item: abs(item["contribution"]), reverse=True)

    return {
        "score": score,
        "probability": round(prob, 4),
        "label": label,
        "model": winner,
        "top_factors": factors[:6],
    }
