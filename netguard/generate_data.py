"""Synthetic network-flow generator.

Statistical profiles are modelled on the behaviour of the attack families in
public IDS datasets (NSL-KDD / CIC-IDS2017). Swap in the real CSVs later by
mapping their columns to features.FEATURES.
"""
import numpy as np
import pandas as pd

from .features import FEATURES, LABELS

COMMON_PORTS = [80, 443, 53, 22, 25, 8080, 3306, 21]


def _normal(rng, n):
    packets = rng.integers(4, 200, n)
    avg = rng.normal(550, 200, n).clip(60, 1400)
    src = packets * avg * rng.uniform(0.2, 0.6, n)
    return pd.DataFrame({
        "duration": rng.exponential(3.0, n).clip(0.05, 60),
        "src_bytes": src,
        "dst_bytes": src * rng.uniform(0.8, 6.0, n),
        "packets": packets,
        "avg_pkt_size": avg,
        "syn_ratio": rng.uniform(0.0, 0.08, n),
        "unique_dst_ports": rng.integers(1, 4, n),
        "conn_rate": rng.exponential(1.5, n).clip(0.05, 10),
        "auth_attempts": rng.choice([0, 0, 0, 1, 1, 2], n),
        "dst_port": rng.choice(COMMON_PORTS, n, p=[.3, .4, .1, .05, .03, .05, .04, .03]),
    })


def _port_scan(rng, n):
    return pd.DataFrame({
        "duration": rng.uniform(0.001, 0.4, n),
        "src_bytes": rng.integers(40, 120, n),
        "dst_bytes": rng.integers(0, 60, n),
        "packets": rng.integers(1, 4, n),
        "avg_pkt_size": rng.normal(48, 8, n).clip(40, 90),
        "syn_ratio": rng.uniform(0.7, 1.0, n),
        "unique_dst_ports": rng.integers(25, 1000, n),
        "conn_rate": rng.uniform(15, 150, n),
        "auth_attempts": 0,
        "dst_port": rng.integers(1, 65535, n),
    })


def _syn_flood(rng, n):
    return pd.DataFrame({
        "duration": rng.uniform(0.0, 0.05, n),
        "src_bytes": rng.integers(40, 80, n),
        "dst_bytes": 0,
        "packets": rng.integers(1, 3, n),
        "avg_pkt_size": rng.normal(44, 4, n).clip(40, 60),
        "syn_ratio": rng.uniform(0.95, 1.0, n),
        "unique_dst_ports": rng.integers(1, 3, n),
        "conn_rate": rng.uniform(300, 5000, n),
        "auth_attempts": 0,
        "dst_port": rng.choice([80, 443, 8080], n),
    })


def _brute_force(rng, n):
    packets = rng.integers(10, 60, n)
    return pd.DataFrame({
        "duration": rng.uniform(0.5, 6, n),
        "src_bytes": packets * rng.uniform(80, 160, n),
        "dst_bytes": packets * rng.uniform(60, 140, n),
        "packets": packets,
        "avg_pkt_size": rng.normal(110, 25, n).clip(60, 200),
        "syn_ratio": rng.uniform(0.05, 0.2, n),
        "unique_dst_ports": 1,
        "conn_rate": rng.uniform(4, 30, n),
        "auth_attempts": rng.integers(8, 60, n),
        "dst_port": rng.choice([22, 21, 3389, 3306], n),
    })


def _exfil(rng, n):
    packets = rng.integers(400, 4000, n)
    avg = rng.normal(1300, 80, n).clip(900, 1500)
    src = packets * avg
    return pd.DataFrame({
        "duration": rng.uniform(20, 300, n),
        "src_bytes": src,
        "dst_bytes": src * rng.uniform(0.001, 0.03, n),
        "packets": packets,
        "avg_pkt_size": avg,
        "syn_ratio": rng.uniform(0.0, 0.02, n),
        "unique_dst_ports": 1,
        "conn_rate": rng.uniform(0.05, 0.5, n),
        "auth_attempts": 0,
        "dst_port": rng.choice([443, 53, 8443, 4444], n),
    })


_GENERATORS = {
    "normal": _normal, "port_scan": _port_scan, "dos_syn_flood": _syn_flood,
    "brute_force": _brute_force, "exfiltration": _exfil,
}


def generate(n_per_class=4000, seed=42, weights=None, label_noise=0.2):
    """Return a shuffled DataFrame of flows with a `label` column.

    weights: optional dict of class -> multiplier (e.g. normal heavy, attacks rare).
    label_noise: fraction of attack flows made to look benign-ish (overlap = realism).
    """
    rng = np.random.default_rng(seed)
    weights = weights or {}
    frames = []
    for label in LABELS:
        n = int(n_per_class * weights.get(label, 1.0))
        df = _GENERATORS[label](rng, n)
        df["label"] = label
        frames.append(df)
    data = pd.concat(frames, ignore_index=True)

    data[FEATURES] = data[FEATURES].astype(float)

    # Overlap: a share of attack flows are "low and slow" / evasive. Each such flow is
    # blended toward a random benign flow, so classes genuinely overlap in feature space.
    normal_rows = data.loc[data["label"] == "normal", FEATURES].to_numpy()
    attack_idx = data.index[data["label"] != "normal"].to_numpy()
    evasive = rng.choice(attack_idx, int(len(attack_idx) * label_noise), replace=False)
    alpha = rng.uniform(0.35, 0.95, (len(evasive), 1))   # how benign-looking
    cont = [f for f in FEATURES if f != "dst_port"]      # ports are categorical: never blend/noise
    cols = data.columns.get_indexer(cont)
    benign = normal_rows[rng.integers(0, len(normal_rows), len(evasive))][:, [FEATURES.index(f) for f in cont]]
    mixed = (1 - alpha) * data.iloc[evasive, cols].to_numpy() + alpha * benign
    data.iloc[evasive, cols] = mixed

    # Measurement noise on every flow (sensors are never exact).
    noise = rng.normal(1.0, 0.08, (len(data), len(cont)))
    data[cont] = data[cont].to_numpy() * noise
    for c in ("packets", "unique_dst_ports", "auth_attempts"):
        data[c] = data[c].round().clip(lower=0)
    data["syn_ratio"] = data["syn_ratio"].clip(0, 1)
    return data.sample(frac=1, random_state=seed).reset_index(drop=True)


if __name__ == "__main__":
    df = generate()
    df.to_csv("flows.csv", index=False)
    print(df["label"].value_counts())
