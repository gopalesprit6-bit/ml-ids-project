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
   whole attack family during training and tested on it.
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

**Unseen attacks - my most honest result.** When I hid the whole Bot
family from training, my model flagged
0.0% of the held-out Bot flows
as attacks - it called every one of them benign. When I hid PortScan, it
flagged only 0.5% of
PortScan flows. So my closed-set classifier, which must choose one of the
classes it was trained on, does **not** generalise to a completely new
attack family; the new traffic looks closer to benign than to any known
attack. I report this plainly because it is the most useful thing I
learned: catching truly new attacks needs an open-set or anomaly layer on
top, which I discuss in my paper as the next step. Hiding this result
would have made my project look better and taught me nothing.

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

## How to run my project

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows; on Linux: source .venv/bin/activate
pip install -r requirements.txt
python src/download_data.py    # fetches CICIDS2017, verifies checksum
python src/train.py            # trains and compares my four models
python src/experiments.py      # lightweight, unseen-attack, SHAP
streamlit run app.py           # my dashboard
python -m pytest tests/ -q     # my tests
```

On my Windows laptop I run `setup_pc.ps1` once; it checks Python, Git and
VS Code, installs what is missing, and sets up the environment.

## My project structure

```text
app.py                  my Streamlit dashboard (alerts with reasons)
src/data.py             loading, cleaning, family grouping
src/download_data.py    dataset download with checksum verification
src/train.py            training and fair comparison of four models
src/experiments.py      lightweight, unseen-attack and SHAP experiments
src/predict.py          classify flows and explain alerts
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
