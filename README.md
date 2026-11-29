# NetGuard-AI: Real-Time Network Intrusion Detection with Machine Learning

A two-stage intrusion detection system that classifies network flows, names the attack, rates its severity and shows everything on a live dashboard.

**Covers:** AI/ML, networking, security, and a data pipeline (flows -> features -> model -> alerts -> dashboard).

## How it works

```
 packets / flows ──> feature extraction ──> Stage 1: RandomForest ──> known attack + confidence
 (sniffer.py or                                                    └> alerts.jsonl ──> Flask dashboard
  simulator)                           └──> Stage 2: IsolationForest ──> unknown / zero-day anomaly
```

- **Stage 1 (supervised):** RandomForest names five classes: normal, port scan, SYN-flood DoS, brute force, data exfiltration.
- **Stage 2 (unsupervised):** IsolationForest trained on normal traffic only. It flags behaviour that matches no known attack.
- **Live capture:** `sniffer.py` uses Scapy to build per-flow features (SYN ratio, connection rate, unique ports per source, auth attempts) from real packets.
- **Dashboard:** alert feed, severity counters, attack-type breakdown, with an explanation on hover for every alert.

## Quick start

```bash
pip install -r requirements.txt
python -m netguard.train                       # trains models, writes models/ (metrics + plots)
python -m netguard.detector --flows 300        # simulated traffic with attack bursts
python -m netguard.dashboard                   # open http://localhost:5000 (run alongside the detector)
sudo python -m netguard.detector --source live # real capture, only on networks you own
```

## Results (read this honestly)

On held-out synthetic data (25% split): about 99.7% accuracy, macro F1 about 0.997. The label-free IsolationForest catches about 90% of attacks at about 1% false positives.

**These numbers are on synthetic data, not real traffic.** The generator models attack behaviour and includes evasive "low and slow" flows that overlap with normal traffic, but real networks are messier. Treat these as a pipeline demo, not a benchmark.

## Roadmap (what makes this a real research-grade project)

- [ ] Train and evaluate on **NSL-KDD** and **CIC-IDS2017**; report per-class recall and a cross-dataset test
- [ ] Compare against baselines (logistic regression, XGBoost) and report false-positive rate per hour
- [ ] Add SHAP explanations per alert
- [ ] Dockerize the stack and add Prometheus/Grafana monitoring
- [ ] Add alert delivery (Slack/email) and an auto-block hook (iptables) in dry-run mode

## Project layout

```
netguard/
  features.py       feature list, labels, severities
  generate_data.py  synthetic flow generator
  train.py          trains both stages, saves metrics and plots
  detector.py       real-time classification and alerting
  sniffer.py        Scapy live capture -> flow features
  dashboard.py      Flask live dashboard
models/             classifier, anomaly model, confusion matrix, feature importance
```

## Ethics

Only capture traffic on networks you own or are explicitly authorised to monitor.
