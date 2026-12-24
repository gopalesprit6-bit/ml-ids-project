#!/usr/bin/env bash
# My live IDS on Linux/macOS - live capture needs sudo.
cd "$(dirname "$0")"
if [ -x ".venv/bin/python" ]; then
  exec sudo .venv/bin/python live_ids.py
else
  exec sudo python3 live_ids.py
fi
