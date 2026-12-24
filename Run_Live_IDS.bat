@echo off
rem My live IDS - double-click, press Connect, it watches my own traffic.
cd /d "%~dp0"
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" live_ids.py
) else (
    start "" pythonw live_ids.py
)
