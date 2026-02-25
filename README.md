EchoGuard 2.0 (Offline)
=======================

A privacy-first desktop app that scans microphone audio, transcribes on-device (Vosk), detects scam/ransom indicators via heuristic analysis, stores logs locally in SQLite, supports weekly/monthly reports, and lets you Block & Report numbers. No cloud calls or contact scraping.

Contents
- Features
- Requirements
- Install
- Vosk Model Download
- Run
- Usage
- Troubleshooting
- Optional: Create a Windows EXE
- Next Steps / Extensibility

Features
- On-device speech-to-text using Vosk (no API keys).
- Heuristic scam/ransom detector (keyword + stress proxies) with Low/Medium/High risk levels.
- Local SQLite storage (echoguard_private.db).
- Weekly and monthly report buttons.
- Block & Report numbers locally.
- Privacy options: On-device only, optional 24-hour auto-delete.

Requirements
- Windows 10/11.
- Python 3.12 recommended (3.13 may have limited wheels for some packages).
- Microphone with permission enabled for desktop apps.
- Python packages: customtkinter, vosk, sounddevice.
- Vosk English model files.

Install
1) Install Python 3.12 (recommended)
   - https://www.python.org/downloads/
   - Check “Add Python to PATH” during install.

2) Install packages in a terminal opened in this folder:
   - python -m pip install --upgrade pip
   - python -m pip install customtkinter vosk sounddevice

Vosk Model Download
- Download the small English model (about ~50MB):
  - https://alphacephei.com/vosk/models
  - File: vosk-model-small-en-us-0.15.zip
- Extract to:
  c:\Users\krishna saini\OneDrive\Desktop\EchoGuard\models\vosk-model-small-en-us-0.15
- Final path should contain files like: am\, conf\, graph\, etc.

Run
- From a terminal in this folder:
  - python echoguard.py
- The UI should show “Model: Ready (Vosk)” if the model path is correct.

Usage
- Click “Start Scan” and speak for ~8 seconds. Transcript and risk analysis will appear.
- Identity status shows: SAFE, SUSPECT, or THREAT.
- Weekly Report / Monthly Report buttons print summary counts from the local DB.
- Block & Report: enter a phone number to add to local blocklist and create a reported entry with current context.
- Auto-Delete 24h: deletes logs older than 24 hours (applies when enabled and on app start/toggle).

Troubleshooting
- Model not found in UI:
  - Ensure the model path is exactly:
    c:\Users\krishna saini\OneDrive\Desktop\EchoGuard\models\vosk-model-small-en-us-0.15
- sounddevice install fails on Python 3.13:
  - Install Python 3.12 and run installs again using that interpreter.
- Microphone errors:
  - Windows Settings > Privacy & security > Microphone > Allow desktop apps.
  - Select the correct default input device in Windows Sound Settings.
- No transcript:
  - Speak clearly, near the microphone. Background noise can reduce recognition quality.

Optional: Create a Windows EXE
- Install PyInstaller (works best on Python 3.12):
  - python -m pip install pyinstaller
- From this folder run:
  - pyinstaller --noconsole --onefile --add-data "models/vosk-model-small-en-us-0.15;models/vosk-model-small-en-us-0.15" echoguard.py
- The EXE will appear in dist/echoguard.exe. Ensure models are bundled or present at the same relative path.

Next Steps / Extensibility
- Export to CSV: add buttons to export call_logs and blocklist for regulator reporting.
- UI table for browsing/deleting logs.
- Offline spam list enrichment via CSV.
- SIP/telephony integration for real call audio routing and (future) STIR/SHAKEN metadata.

Security & Privacy
- All processing is local. No cloud uploads, no API keys.
- Database: echoguard_private.db in this folder.
- Optional 24h auto-delete to reduce data retention.
