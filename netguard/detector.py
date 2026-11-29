"""Real-time detector: reads a stream of flows, classifies each, writes alerts.

Sources:
  --source sim   : replays simulated traffic with injected attack bursts (default)
  --source live  : sniffs the network with Scapy (needs scapy + root); see sniffer.py
"""
import argparse
import json
import time
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .features import EXPLANATION, FEATURES, SEVERITY
from .generate_data import generate

ALERTS = Path("alerts.jsonl")
MODELS = Path("models")


def load_models():
    return joblib.load(MODELS / "classifier.joblib"), joblib.load(MODELS / "anomaly.joblib")


def classify(clf, iso, flow: pd.DataFrame):
    """Return list of (label, confidence, anomalous) for each row."""
    proba = clf.predict_proba(flow[FEATURES])
    labels = clf.classes_[proba.argmax(axis=1)]
    conf = proba.max(axis=1)
    anomalous = iso.predict(flow[FEATURES]) == -1
    return list(zip(labels, conf, anomalous))


def make_alert(label, conf, anomalous, row):
    # Unknown behaviour: classifier says normal but the anomaly model disagrees.
    if label == "normal" and anomalous:
        return {"type": "unknown_anomaly", "severity": "medium", "confidence": 0.0,
                "why": "Traffic does not match known attacks but is statistically abnormal."}
    if label == "normal":
        return None
    return {"type": label, "severity": SEVERITY[label], "confidence": round(float(conf), 3),
            "why": EXPLANATION[label]}


def sim_stream(seed=7, attack_every=25):
    """Mostly normal flows with periodic attack bursts."""
    rng = np.random.default_rng(seed)
    pool = generate(n_per_class=1500, seed=seed)
    normal = pool[pool.label == "normal"].reset_index(drop=True)
    attacks = pool[pool.label != "normal"].reset_index(drop=True)
    i = 0
    while True:
        i += 1
        if i % attack_every == 0:
            burst = attacks.sample(rng.integers(3, 8), random_state=int(rng.integers(1e6)))
            for _, r in burst.iterrows():
                yield r
        else:
            yield normal.iloc[rng.integers(len(normal))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["sim", "live"], default="sim")
    ap.add_argument("--flows", type=int, default=300, help="flows to process (sim)")
    ap.add_argument("--delay", type=float, default=0.05)
    args = ap.parse_args()

    clf, iso = load_models()
    ALERTS.write_text("")

    if args.source == "live":
        from .sniffer import live_flows
        stream = live_flows()
    else:
        stream = sim_stream()

    seen = alerts = correct = known = 0
    for n, row in enumerate(stream, 1):
        if args.source == "sim" and n > args.flows:
            break
        flow = pd.DataFrame([row[FEATURES]])
        label, conf, anom = classify(clf, iso, flow)[0]
        alert = make_alert(label, conf, anom, row)
        seen += 1
        if "label" in row:
            known += 1
            correct += int((label == row["label"]) or (label == "normal" and row["label"] == "normal"))
        if alert:
            alerts += 1
            alert.update({
                "time": datetime.now().strftime("%H:%M:%S"),
                "src": row.get("src_ip", f"10.0.{np.random.randint(0,255)}.{np.random.randint(1,255)}"),
                "dst_port": int(row["dst_port"]),
                "truth": row.get("label", "n/a"),
            })
            with ALERTS.open("a") as f:
                f.write(json.dumps(alert) + "\n")
            print(f"[{alert['time']}] {alert['severity'].upper():8} {alert['type']:16} "
                  f"conf={alert['confidence']:.2f} port={alert['dst_port']}")
        time.sleep(args.delay)

    print(f"\nProcessed {seen} flows, raised {alerts} alerts."
          + (f" Stream accuracy {correct/known:.3f}" if known else ""))


if __name__ == "__main__":
    main()
