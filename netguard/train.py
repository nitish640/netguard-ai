"""Train the two-stage detector and save metrics.

Stage 1: RandomForest classifier  -> names known attack types.
Stage 2: IsolationForest on normal traffic only -> flags unknown / zero-day anomalies.
"""
import json
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from .features import FEATURES, LABELS
from .generate_data import generate

OUT = Path("models")


def main():
    OUT.mkdir(exist_ok=True)
    data = generate(n_per_class=4000, seed=42)
    X, y = data[FEATURES], data["label"]
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=0)

    clf = RandomForestClassifier(
        n_estimators=200, max_depth=14, class_weight="balanced",
        n_jobs=-1, random_state=0).fit(X_tr, y_tr)
    pred = clf.predict(X_te)

    report = classification_report(y_te, pred, output_dict=True, digits=4)
    print(classification_report(y_te, pred, digits=4))

    # Anomaly stage trained on benign traffic only.
    iso = IsolationForest(n_estimators=200, contamination=0.01, random_state=0)
    iso.fit(X_tr[y_tr == "normal"])
    is_anom = iso.predict(X_te) == -1
    true_attack = (y_te != "normal").to_numpy()
    detect_rate = float((is_anom & true_attack).sum() / true_attack.sum())
    fp_rate = float((is_anom & ~true_attack).sum() / (~true_attack).sum())
    print(f"IsolationForest (label-free): attack detection {detect_rate:.3f}, "
          f"false-positive rate {fp_rate:.3f}")

    # Confusion matrix figure
    cm = confusion_matrix(y_te, pred, labels=LABELS)
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(LABELS)), LABELS, rotation=35, ha="right")
    ax.set_yticks(range(len(LABELS)), LABELS)
    for i in range(len(LABELS)):
        for j in range(len(LABELS)):
            ax.text(j, i, cm[i, j], ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title("NetGuard-AI confusion matrix")
    fig.tight_layout()
    fig.savefig(OUT / "confusion_matrix.png", dpi=140)

    # Feature importance figure
    imp = clf.feature_importances_
    order = np.argsort(imp)
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.barh(np.array(FEATURES)[order], imp[order], color="#2a6df4")
    ax.set_title("Feature importance")
    fig.tight_layout()
    fig.savefig(OUT / "feature_importance.png", dpi=140)

    joblib.dump(clf, OUT / "classifier.joblib")
    joblib.dump(iso, OUT / "anomaly.joblib")
    metrics = {
        "accuracy": report["accuracy"],
        "per_class_f1": {k: report[k]["f1-score"] for k in LABELS},
        "isolation_forest": {"attack_detection": detect_rate, "false_positive_rate": fp_rate},
        "feature_importance": dict(zip(FEATURES, map(float, imp))),
    }
    (OUT / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print("Saved models and metrics to", OUT.resolve())


if __name__ == "__main__":
    main()
