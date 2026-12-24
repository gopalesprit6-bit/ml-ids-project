# ML-Based Network Intrusion Detection System

I am **Gopal Kumar** (UID 25BCY70077, class 25BCY-3 A), a B.E. (Hons) CSE -
Cybersecurity student at Chandigarh University. I built this project on my
own for my Semester 4 project (January-June 2027), under the guidance of
my faculty supervisor, **Younis Ahmad Mir**.

## Why I built this

A traditional intrusion detection system works like a guard with a photo
album of known thieves: it only catches attacks whose signature it has
already seen. A new attack walks straight past. I wanted to build a guard
that learns behaviour instead, so I trained machine learning models on
labelled network flows and checked four things that matter to me:

1. **Which model actually works best** when I compare four of them fairly?
2. **Can my model catch an attack type it has never seen?** I hid one
   whole attack family during training and tested on it. When the
   classifier failed that test, I added a second guard - an anomaly
   detector trained only on normal traffic - and measured it again.
3. **Can every alert explain itself?** I used SHAP so each alert carries
   the features that pushed my model to raise it.
4. **How light can the model get?** I measured quality and speed as I
   cut the feature set down.

## What I found

I used the CICIDS2017 dataset (Canadian Institute for Cybersecurity,
University of New Brunswick). After cleaning, I had 2,520,798
flows and 70 features. Because BENIGN traffic alone was
over two million rows, I capped the biggest classes so training fits on my
laptop and the model does not just learn "everything is benign". My final
pool was 503,288 flows, split into
377,466 for training and 125,822 held-out
flows for testing. I grouped the 14 attack labels into 7 families plus
BENIGN, because labels like Heartbleed (11 rows in the whole dataset) are
too small to learn as their own class.

| Model | Accuracy | Macro F1 | Attack recall | False alarms | Speed (flows/sec) |
|---|---|---|---|---|---|
| XGBoost | 99.76% | 0.9092 | 99.95% | 0.14% | 27,667 |
| Random Forest | 99.70% | 0.8794 | 99.84% | 0.15% | 47,191 |
| Decision Tree | 99.66% | 0.8972 | 99.87% | 0.20% | 5,489,736 |
| Logistic Regression | 96.22% | 0.6613 | 96.59% | 3.51% | 1,727,839 |

XGBoost won on macro F1, so it is the model in my final system. I care
about macro F1 and attack recall more than plain accuracy, because a
guard who sleeps through attacks but is right about normal traffic still
looks "accurate" on paper.

**Unseen attacks - my most honest result, and my remedy.** When I hid
the whole Bot family from training, my classifier flagged 0.0% of the
held-out Bot flows as attacks - it called every one of them benign.
When I hid PortScan, it flagged only 0.5%. A closed-set classifier must
choose one of its trained classes, and a new attack often looks closer
to benign than to any known attack.

So I added a second guard that asks a different question: does this
flow look like normal traffic at all? I compared Isolation Forest,
One-Class SVM and Local Outlier Factor, each trained **only on benign
flows**, with the alert threshold set on held-out benign traffic to
allow roughly 1% false alarms. I never tuned the threshold on the
attacks. One-Class SVM did best of the three. With both guards together,
held-out Bot detection rose from 0.0% to **2.1%** and held-out PortScan
from 0.5% to **1.5%**, while my benign false-alarm rate rose from 0.14%
to **1.04%** and known-attack recall stayed at 99.95%.

I will not dress that up: my anomaly guard helps, but it does not solve
unseen attacks on this dataset. Bot traffic in CICIDS2017 looks very
much like normal traffic flow by flow, so at a 1% false-alarm budget
most of it still passes. Loosening the budget catches more PortScan
(9.5% at a 10% budget) but floods the analyst with false alarms; the
full trade-off is in `results/anomaly_tradeoff.csv`.

Then I went looking for something better, with one rule: only keep a
change that measurably helps at the same false-alarm cost, without
touching my stage-1 results. Other anomaly detectors (Isolation
Forest, kNN distance, ECOD, PCA reconstruction, Gaussian mixtures,
robust covariance), feature subsets dropping shortcut features such
as Destination Port, and a binary benign-vs-known-attacks classifier
all failed to beat my guard. What worked was my own classifier's
uncertainty: even when it says BENIGN, the entropy of its class
probabilities is higher on a new attack than on real normal traffic,
because the flow fits no class cleanly. Measured honestly -
calibration benign flows excluded from training, thresholds set on
held-out benign traffic only - entropy alone at a ~1% budget flagged
**10.9%** of held-out Bot and **3.1%** of held-out PortScan, against
2.1% and 1.5% for the anomaly guard system. Running both scores
together catches **12.9%** of Bot and **3.7%** of PortScan at roughly
2% false alarms. My system now raises a suspicious alert from either
score, and I report both operating points instead of hiding the cost.
Details: `docs/UNSEEN_ATTACKS.md`, `results/unseen_improvement.json`,
reproduced by `python src/unseen_improvement.py`.

The honest lesson stands: per-flow features alone are not enough for
truly new attacks - even now, most held-out Bot traffic passes.
Behaviour over time (many flows from one host, regular beacon
intervals) is where I would look next. Hiding any of this would have
made my project look better and taught me nothing.

**Lightweight model.** With all 70 features my macro F1
was 0.9092. With only 15 features it was
0.8303, and with 10
features 0.8215. The
full trade-off is in `results/lightweight.csv` and
`results/plots/lightweight_tradeoff.png`.

**Explainable alerts.** My strongest SHAP features were
Destination Port, min_seg_size_forward, Init_Win_bytes_forward, Init_Win_bytes_backward, Flow IAT Min. Every alert in my
dashboard shows its top reasons with values.

## Honest limits

I am not claiming a new detection paradigm - machine learning for
intrusion detection is an established area. My contribution is the
evaluation and explanation layer on top: unseen-attack testing,
explainable alerts, and a measured lightweight trade-off, in one working
system I built end to end. Web Attack flows are still my weakest class
(they look close to normal browsing), and my results are on one public
dataset, not on live university traffic. I only test live capture on my
own isolated setup.

## Live mode - my always-on desktop IDS

Dataset flows proved my model, but a real IDS has to watch live
traffic and stay on. So I built a desktop app that works like
1.1.1.1 WARP: run it, press **Connect**, and it keeps watching my own
machine's traffic until I press **Disconnect**. Every finished flow
appears live in the table - time, source, destination, protocol,
packets, bytes, and my model's verdict. Known attacks turn red,
suspicious flows turn orange, and clicking a row shows the reasons.
All flows are saved to `logs/` (SQLite + daily CSV) while connected,
and there is a "Start with Windows" toggle.

```bash
python live_ids.py        # or double-click Run_Live_IDS.bat on Windows
```

On first Connect, my second guard learns this machine's own normal
traffic by itself. The shipped anomaly guard learned "normal" from
the CICIDS2017 lab, and my laptop's ordinary traffic looked
suspicious to it - every machine has its own normal. So learning mode
turns on automatically: stage-1 known-attack alerts work from the
first second, stage-2 "suspicious" alerts stay muted while the app
shows "Learning your normal traffic: X/2000 flows", and flows my
classifier calls BENIGN become the learning examples. Flows it calls
an attack are never collected, so a known attack cannot teach the
guard that it is normal. After 2,000 benign flows (or 6 connected
hours with at least 500 flows, whichever comes first) the guard
retrains on this machine's normal traffic, saves itself to
`models/anomaly_local.joblib` (kept out of Git - it is this machine's
baseline, not shared code), and full protection switches on
automatically. Later Connects load that baseline by themselves, and
the "Relearn normal traffic" button wipes it and starts again.
Partial progress survives Disconnect. One honest limitation: learning
trusts stage 1, so a genuinely new attack that stage 1 calls BENIGN
during the learning window could poison the baseline - excluding
stage-1 attacks stops known attacks doing that, not new ones.

On Windows it asks for administrator rights once (packet capture
needs them) and uses raw sockets on my own interface - no extra
driver install. It watches IPv6 as well as IPv4: I parse the IPv6
header and its extension headers and judge IPv6 flows with the same
70 features and both guards, because many networks now run IPv6 and
an IPv4-only IDS would be blind to that traffic. I only ever capture my own machine's traffic, and
only metadata: headers, sizes, timings. Encrypted content is never
visible, which is exactly how a real IDS sees the network too.

Honest limits of live mode: I recompute the 70 CICFlowMeter features
from packet headers myself. Most are exact arithmetic on the packets
I saw; Active/Idle times use a 1-second activity gap (close to
CICFlowMeter, not identical), and subflow counts report the whole
flow as one subflow. Details are in `docs/LIVE_CAPTURE.md`. A flow is
judged when it closes or goes idle, so a verdict comes seconds after
a connection ends, not mid-packet - that is how flow-based detection
works everywhere.

## How to run my project

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows; on Linux: source .venv/bin/activate
pip install -r requirements.txt
python src/download_data.py    # fetches CICIDS2017, verifies checksum
python src/train.py            # trains and compares my four models
python src/experiments.py      # lightweight, unseen-attack, SHAP
python src/anomaly.py          # my anomaly guard + two-stage test
streamlit run app.py           # my dashboard
python -m pytest tests/ -q     # my tests
```

On my Windows laptop I run `setup_pc.ps1` once; it checks Python, Git and
VS Code, installs what is missing, and sets up the environment.

## My project structure

```text
live_ids.py             my always-on desktop IDS (Connect/Disconnect)
Run_Live_IDS.bat        double-click launcher for the live app
app.py                  my Streamlit dashboard (alerts with reasons)
src/live_capture.py     live capture engine + two-guard prediction + logs
src/learning_mode.py    stage 2 learns this machine's normal traffic
src/flow_features.py    packets -> flows -> my 70 training features
src/data.py             loading, cleaning, family grouping
src/download_data.py    dataset download with checksum verification
src/train.py            training and fair comparison of four models
src/experiments.py      lightweight, unseen-attack and SHAP experiments
src/anomaly.py          my benign-only anomaly guard (stage 2)
src/open_set.py         classifier-entropy score for unseen attacks
src/unseen_improvement.py  my unseen-attack improvement experiment
src/predict.py          two-stage classify + explain alerts
models/                 my trained models
results/                tables, plots and measured results
docs/                   data source and live-capture notes
tests/                  my tests
paper/                  my research paper draft
```

## Data and credit

Dataset: CICIDS2017, Canadian Institute for Cybersecurity, University of
New Brunswick - https://www.unb.ca/cic/datasets/ids-2017.html
Details and checksum are in `docs/DATA_SOURCE.md`. The raw CSVs are not in
this repository because they are about 850 MB; `src/download_data.py`
fetches the same data.

Libraries I used: scikit-learn, XGBoost, SHAP, pandas, Streamlit. The
algorithms and libraries are ready-made building blocks, like bricks and
cement. The pipeline, experiment design, integration, analysis and this
write-up are my own work.
