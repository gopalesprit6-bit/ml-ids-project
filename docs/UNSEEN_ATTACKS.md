# Unseen attacks - what they are and what I measured

## What is an unseen attack?

An unseen attack is attack traffic my system was never trained on.
In the real world these arrive constantly, because attackers do not
reuse the exact same tools forever:

- **Zero-day exploits** - attacks on a vulnerability nobody has
  patched or even published yet. There is no signature because the
  attack itself is new.
- **New malware command-and-control (C2)** - a fresh botnet family
  whose infected machines contact a new server, often over
  ordinary-looking ports (80/443) with small, regular beacon flows.
  This is what the Bot family in my dataset imitates.
- **New scanning patterns** - reconnaissance that probes ports or
  services in a rhythm my training scans did not use: slower,
  randomised, or spread across many sources so each flow looks
  harmless alone.
- **Polymorphic malware** - the same payload re-packed again and
  again so its bytes change every time, even though its behaviour
  (beaconing, exfiltration, scanning) stays similar.
- **AI-generated variants** - in the AI era, attackers can generate
  many slightly different versions of phishing, malware and traffic
  patterns cheaply, and can probe a detector to find the variant
  that slips past it. The volume of "almost the same but new"
  attacks goes up, so a detector that only memorises yesterday's
  attacks falls behind faster than before.

That is why I test unseen attacks directly instead of only
reporting accuracy on attacks my model already knows: I hide one
whole attack family during training, then ask whether my system
flags it anyway.

## Why a classifier alone fails this test

My XGBoost classifier must pick one of the classes it was trained
on. A new attack that looks closer to BENIGN than to any known
attack gets called benign, confidently. Measured on my held-out
protocol: hiding Bot gave 0.0% flagged, hiding PortScan gave 0.5%.

## What I added, in order

1. **Anomaly guard (stage 2).** A One-Class SVM trained only on
   benign flows asks "does this look like normal traffic at all?"
   At a ~1% false-alarm budget this raised held-out Bot to 2.1%
   and PortScan to 1.5%. It helps, but Bot flows in CICIDS2017
   mimic normal flows closely, so most still pass.
2. **Open-set score from my own classifier.** Even when my
   classifier says BENIGN, its probability for BENIGN is often
   lower on a new attack than on real normal traffic. I measured
   using `1 - P(BENIGN)` (and entropy) as a suspicious score,
   thresholded on held-out benign traffic only - never tuned on
   the held-out attacks. The measured numbers are in
   `results/unseen_improvement.json` and the README.

## What I tried that did not beat the current detector

I compared Isolation Forest, kNN distance, ECOD, PCA
reconstruction, Gaussian mixtures and robust covariance
(EllipticEnvelope), and feature subsets that drop shortcut
features such as Destination Port and initial window sizes. None
beat One-Class SVM on held-out Bot + PortScan at the same
false-alarm budget, so I kept the detector I had. Dropping
Destination Port alone changed Bot 2.05% -> 2.26% but lowered
PortScan, so I did not keep that either. The full comparison is
in `results/unseen_improvement.json`.

## Limitations

- Even with both improvements, most held-out Bot traffic still
  passes at a 1% false-alarm budget. Per-flow features have a
  ceiling: a single beacon flow can genuinely look like a normal
  web request. Behaviour over time - many flows from one host,
  regular beacon intervals, one host touching many ports - is
  where I would look next.
- My numbers are on CICIDS2017, one public lab dataset. A real
  zero-day on a real network may look different again.
- Raising the false-alarm budget always catches more and floods
  the analyst more. I report the trade-off instead of picking a
  flattering point on it.
