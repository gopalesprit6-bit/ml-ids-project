# Live capture on my own test network

I only ever capture traffic on my own laptop and my own isolated test
setup. I do not capture traffic on the university network or anyone
else's network, and I do not generate attack traffic against any system
I do not own.

## How I do it

1. I start a capture in Wireshark on my own machine (or a small test
   setup of my own devices), do normal browsing/downloads, and stop the
   capture. This gives me a `.pcap` file of my own traffic.
2. I open the pcap in CICFlowMeter and export flows to CSV. That gives
   the same flow features my model was trained on.
3. I start my dashboard with `streamlit run app.py`, choose
   "Upload a flow CSV", and upload the exported file.
4. The dashboard classifies every flow and shows alerts with the SHAP
   reasons behind them.

## Why CSV upload instead of direct socket capture

My model was trained on CICFlowMeter flow features. Reading raw packets
directly in Python would mean re-implementing CICFlowMeter's flow
statistics myself, and any small difference would silently change what
the features mean. Exporting flows with the same tool that produced my
training data keeps the live path honest and identical to training.

## Tools I need for this part

- Wireshark (free): https://www.wireshark.org/download.html
- CICFlowMeter (free, from the Canadian Institute for Cybersecurity):
  https://www.unb.ca/cic/research/applications.html
