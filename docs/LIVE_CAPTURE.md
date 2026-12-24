# Live capture - my always-on IDS

A dataset proves a model, but an IDS that only runs when I feed it a
CSV is not really guarding anything. So I built a live mode that
works like 1.1.1.1 WARP: I run the app, press **Connect**, and it
stays on, watching my own machine's traffic and showing every flow
live, until I press **Disconnect**.

I only ever capture my own laptop's network interface. I do not
capture traffic on the university network or anyone else's network,
and I do not generate attack traffic against any system I do not own.

## How I run it

1. Double-click `Run_Live_IDS.bat` (or run `python live_ids.py`).
2. Windows asks for administrator rights - I press Yes. Packet
   capture needs them; there is no extra driver to install, because
   I use a Windows raw socket (SIO_RCVALL) on my own interface. On
   Linux I use an AF_PACKET socket, which needs root.
3. I press **Connect**. Flows start appearing in the table as they
   finish: time, source, destination, protocol, packets, bytes, and
   my verdict. Red rows are known attacks named by my classifier,
   orange rows are suspicious flows flagged by my anomaly guard.
   Clicking a row shows the reasons (SHAP for stage 1, distance from
   normal for stage 2).
4. Everything is saved while connected: `logs/live_flows.db`
   (SQLite) and `logs/live_flows_YYYY-MM-DD.csv`.
5. "Start with Windows" makes it open at every login. **Disconnect**
   stops capture completely; closing the window does too.

## How a live verdict is produced

Packets are grouped into flows (source/destination IP and port plus
protocol, both directions). When a flow closes (FIN/RST), goes idle
for 15 seconds, or runs for 60 seconds, I compute the same 70
features my model was trained on and run both guards: the XGBoost
classifier first, then the benign-only anomaly guard.

So a verdict arrives seconds after a connection ends or goes quiet,
not in the middle of a packet. That is not a flaw of my app - it is
how flow-based detection works everywhere, because features like
"flow duration" and "bytes per second" only exist once a flow has
some history. The suspicious packet cannot be un-sent, but the
connection it belongs to gets flagged while it still matters, and
the next one from the same source is already known.

## What is exact and what is approximated

My model was trained on CICFlowMeter features. In live mode I
recompute them from packet headers myself (`src/flow_features.py`):

- **Exact:** packet counts and lengths per direction, flow duration,
  bytes/packets per second, inter-arrival times, TCP flag counts,
  header lengths, initial window sizes, data-packet counts, minimum
  segment size, packet-length statistics, down/up ratio, averages.
- **Approximated:** Active/Idle times - CICFlowMeter uses its own
  activity threshold; I split active periods at gaps over 1 second,
  so these are close, not identical. Subflow counts report the whole
  flow as one subflow. `Fwd Header Length.1` is a duplicated column
  in the training CSV, so I fill it with the same value.

## Honest limits

- I see metadata only: headers, sizes, timings. HTTPS and other
  encrypted content is invisible to me - and to every real IDS.
- Live traffic on my laptop is not CICIDS2017. My measured accuracy
  numbers come from the dataset; live mode can raise false alarms on
  unusual-but-harmless traffic, which is why every alert shows its
  reasons and the anomaly score.
- My unseen-attack result still stands: a completely new attack
  family mostly passes both guards (Bot 2.1%, PortScan 1.5% caught
  with the anomaly guard at a 1% false-alarm budget). Live mode does
  not change that; it makes the system always-on, not all-knowing.
- IPv4 only for now. IPv6 flows are not judged yet.

## The older CSV path

I can still export a pcap through CICFlowMeter and upload the flow
CSV to my Streamlit dashboard (`streamlit run app.py`). That path
uses the exact tool that produced my training data, so it stays as
my cross-check for the live feature computation.
