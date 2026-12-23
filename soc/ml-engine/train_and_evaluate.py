#!/usr/bin/env python3
"""Train and compare unsupervised detectors on synthetic 5-second window features.

The normal distribution is parameterized from mirrored SPAN traffic observed on the
four-sensor lab baseline (~4.3 packets/s including TCP ACKs and Node-RED replies,
mean inter-arrival ~240 ms). Holdout anomalies model three failure modes: low-rate
false sensor readings, repeated MQTT authentication rejects, and packet floods.
"""

import os

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

FEATURE_NAMES = [
    "pkt_rate",
    "iat_mean_ms",
    "iat_std_ms",
    "payload_mean_bytes",
    "unique_src_ips",
    "auth_reject_count",
    "max_sensor_zscore",
]


def generate_smartcare_dataset(seed: int = 42):
    rng = np.random.default_rng(seed)

    n_train = 1800
    n_test_norm = 500

    def sample_normal(n: int) -> np.ndarray:
        return np.column_stack([
            rng.normal(4.3, 0.95, n).clip(1.5, 8.5),
            rng.normal(240.0, 65.0, n).clip(95.0, 600.0),
            rng.normal(260.0, 75.0, n).clip(60.0, 520.0),
            rng.normal(88.0, 20.0, n).clip(40.0, 175.0),
            rng.integers(2, 5, n).astype(float),
            np.zeros(n),
            np.abs(rng.normal(0.85, 0.55, n)).clip(0.0, 2.8),
        ])

    x_train = sample_normal(n_train)
    x_test_norm = sample_normal(n_test_norm)

    # Low-rate false data injection: normal rate/IAT, abnormal physical reading Z-score.
    n_spoof = 90
    x_spoof = np.column_stack([
        rng.normal(4.6, 0.9, n_spoof).clip(2.0, 8.5),
        rng.normal(225.0, 60.0, n_spoof).clip(95.0, 500.0),
        rng.normal(265.0, 70.0, n_spoof).clip(70.0, 500.0),
        rng.normal(92.0, 20.0, n_spoof).clip(45.0, 180.0),
        rng.integers(4, 6, n_spoof).astype(float),
        np.zeros(n_spoof),
        rng.uniform(5.2, 18.0, n_spoof),
    ])

    # Repeated CONNACK rejects accompanied by elevated short-packet rate.
    n_auth = 80
    x_auth = np.column_stack([
        rng.uniform(12.0, 45.0, n_auth),
        rng.uniform(20.0, 90.0, n_auth),
        rng.uniform(25.0, 130.0, n_auth),
        rng.normal(42.0, 12.0, n_auth).clip(20.0, 80.0),
        rng.integers(4, 7, n_auth).astype(float),
        rng.integers(5, 45, n_auth).astype(float),
        rng.uniform(0.5, 2.2, n_auth),
    ])

    # High-rate publish flood.
    n_dos = 80
    x_dos = np.column_stack([
        rng.uniform(35.0, 350.0, n_dos),
        rng.uniform(1.5, 28.0, n_dos),
        rng.uniform(2.0, 35.0, n_dos),
        rng.uniform(50.0, 512.0, n_dos),
        rng.integers(4, 7, n_dos).astype(float),
        np.zeros(n_dos),
        rng.uniform(0.8, 3.0, n_dos),
    ])

    x_test = np.vstack([x_test_norm, x_spoof, x_auth, x_dos])
    y_test = np.concatenate([
        np.zeros(n_test_norm, dtype=int),
        np.ones(n_spoof + n_auth + n_dos, dtype=int),
    ])
    return x_train, x_test, y_test


def main() -> None:
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "artifacts")
    os.makedirs(out_dir, exist_ok=True)

    x_train, x_test, y_test = generate_smartcare_dataset()

    scaler = StandardScaler()
    x_train_s = scaler.fit_transform(x_train)
    x_test_s = scaler.transform(x_test)

    models = {
        "Isolation Forest": IsolationForest(
            n_estimators=200, contamination=0.02, random_state=42
        ),
        "One-Class SVM": OneClassSVM(kernel="rbf", nu=0.03, gamma="scale"),
        "Local Outlier Factor": LocalOutlierFactor(
            n_neighbors=25, contamination=0.02, novelty=True
        ),
    }

    report_lines = [
        "Unsupervised Window-Feature Evaluation (Synthetic Baseline Holdout)",
        f"Training windows (normal only): {len(x_train)}",
        f"Test windows: {len(x_test)} (normal={int(sum(y_test == 0))}, anomalous={int(sum(y_test == 1))})",
        f"Features (7): {', '.join(FEATURE_NAMES)}",
        "-" * 70,
    ]

    plt.figure(figsize=(8, 6))
    best_iforest = None
    if_preds = None
    if_scores = None

    for name, model in models.items():
        model.fit(x_train_s)
        raw_preds = model.predict(x_test_s)
        y_pred = (raw_preds == -1).astype(int)
        anomaly_scores = -model.decision_function(x_test_s)

        auc = roc_auc_score(y_test, anomaly_scores)
        prec = precision_score(y_test, y_pred)
        rec = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)

        fpr, tpr, _ = roc_curve(y_test, anomaly_scores)
        plt.plot(fpr, tpr, linewidth=2, label=f"{name} (AUC={auc:.4f}, F1={f1:.4f})")

        report_lines.append(f"\nModel: {name}")
        report_lines.append(
            f"Precision={prec:.4f} | Recall={rec:.4f} | F1={f1:.4f} | ROC-AUC={auc:.4f}"
        )
        report_lines.append(
            classification_report(y_test, y_pred, target_names=["Normal", "Anomaly"])
        )

        if name == "Isolation Forest":
            best_iforest = model
            if_preds = y_pred
            if_scores = anomaly_scores

    plt.plot([0, 1], [0, 1], "k--", alpha=0.5)
    plt.title("ROC Comparison on Synthetic 5s Window Holdout")
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.legend(loc="lower right")
    plt.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(out_dir, "roc_comparison.png"), dpi=180)
    plt.close()

    cm = confusion_matrix(y_test, if_preds)
    fig, ax = plt.subplots(figsize=(6, 5))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Pred Normal", "Pred Anomaly"])
    ax.set_yticklabels(["True Normal", "True Anomaly"])
    ax.set_title("Isolation Forest Confusion Matrix")
    for i in range(2):
        for j in range(2):
            ax.text(
                j,
                i,
                str(cm[i, j]),
                ha="center",
                va="center",
                fontsize=16,
                fontweight="bold",
                color="white" if cm[i, j] > cm.max() / 2 else "black",
            )
    fig.colorbar(im, ax=ax)
    plt.tight_layout()
    plt.savefig(os.path.join(out_dir, "confusion_matrix.png"), dpi=180)
    plt.close()

    plt.figure(figsize=(8, 5))
    plt.hist(if_scores[y_test == 0], bins=35, alpha=0.75, label="Normal windows", color="#22c55e")
    plt.hist(if_scores[y_test == 1], bins=35, alpha=0.75, label="Anomalous windows", color="#ef4444")
    plt.axvline(0.0, color="#0f172a", linestyle="--", linewidth=2, label="Decision boundary")
    plt.title("Isolation Forest Score Distribution")
    plt.xlabel("Anomaly score (-decision_function)")
    plt.ylabel("5s windows")
    plt.legend()
    plt.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(out_dir, "score_distribution.png"), dpi=180)
    plt.close()

    joblib.dump(best_iforest, os.path.join(out_dir, "isolation_forest.joblib"))
    joblib.dump(scaler, os.path.join(out_dir, "scaler.joblib"))

    report_text = "\n".join(report_lines)
    with open(os.path.join(out_dir, "evaluation_metrics.txt"), "w", encoding="utf-8") as f:
        f.write(report_text)

    print(report_text)
    print(f"Saved model artifacts and plots to {out_dir}")


if __name__ == "__main__":
    main()
