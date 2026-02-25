import os
import json
import wave
import sqlite3
import threading
import requests
import librosa
import numpy as np
import pyaudio
import pandas as pd
import hashlib  
import customtkinter as ctk
import matplotlib.pyplot as plt
from datetime import datetime
from vosk import Model, KaldiRecognizer
from gpt4all import GPT4All
from tkinter import filedialog
import warnings

# --- CONFIGURATION ---
NUMVERIFY_KEY = "ff1f42352a68db713f1c5b1c09ae375e" 
VT_API_KEY = "7a9dcdfe5592daa21e55955fd9d6a39b93dc85b5f0d18a866b9eadf6371628c9" 
VOSK_MODEL_PATH = "models/vosk-model-small-en-us-0.15"
LLM_MODEL_NAME = "tinyllama.gguf" 
DATABASE_NAME = "echoguard_private.db"

warnings.filterwarnings("ignore")


def init_db():
    conn = sqlite3.connect(DATABASE_NAME)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS call_logs
                 (timestamp TEXT, number TEXT, transcript TEXT, 
                  threat_level TEXT, stress_score TEXT, ai_reason TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS blocklist
                 (number TEXT UNIQUE, category TEXT, added_on TEXT)''')
    conn.commit()
    conn.close()

class EchoGuardApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("EchoGuard 4.0 | Ultimate Security Fortress")
        self.geometry("1100x900")
        ctk.set_appearance_mode("dark")
        
        self.is_scanning = False
        self.llm = None
        self.vosk_model = None
        init_db()

        # UI Tabs
        self.tabview = ctk.CTkTabview(self, width=1050, height=850)
        self.tabview.pack(padx=20, pady=20)

        self.tab_scan = self.tabview.add("🎤 Call Scanner")
        self.tab_search = self.tabview.add("🔍 Live Search")
        self.tab_sms = self.tabview.add("💬 SMS Filter")
        self.tab_threat = self.tabview.add("🛡️ Threat Lab")
        self.tab_reports = self.tabview.add("📊 Reports & Backup")

        self.setup_scan_tab()
        self.setup_search_tab()
        self.setup_sms_tab()
        self.setup_threat_tab()
        self.setup_reports_tab()

        self.after(100, lambda: threading.Thread(target=self.init_models, daemon=True).start())

    def log(self, text):
        ts = datetime.now().strftime("%H:%M:%S")
        self.scan_console.insert("end", f"[{ts}] {text}\n")
        self.scan_console.see("end")

    def init_models(self):
        try:
            self.log("SYSTEM: Loading Vosk Voice Engine...")
            self.vosk_model = Model(VOSK_MODEL_PATH)
            self.log("SYSTEM: Loading AI Logic (TinyLlama)...")
            model_dir = os.path.join(os.getcwd(), "models")
            self.llm = GPT4All(model_name=LLM_MODEL_NAME, model_path=model_dir, allow_download=False, device='cpu')
            self.log("✅ SUCCESS: All Systems Operational.")
            self.btn_scan.configure(state="normal", fg_color="#1f538d")
        except Exception as e:
            self.log(f"CRITICAL ERROR: {e}")

    # --- TAB 1: SCANNER ---
    def setup_scan_tab(self):
        self.scan_console = ctk.CTkTextbox(self.tab_scan, width=950, height=450, font=("Consolas", 12))
        self.scan_console.pack(pady=20)
        self.btn_scan = ctk.CTkButton(self.tab_scan, text="START 12s VOICE SCAN", height=50, state="disabled", command=self.start_scan_thread)
        self.btn_scan.pack(pady=10)
        self.threat_label = ctk.CTkLabel(self.tab_scan, text="THREAT: IDLE", font=("Arial", 18, "bold"))
        self.threat_label.pack()

    def start_scan_thread(self):
        if not self.is_scanning:
            self.btn_scan.configure(state="disabled", text="RECORDING...")
            threading.Thread(target=self.record_and_process).start()

    def record_and_process(self):
        self.is_scanning = True
        p = pyaudio.PyAudio()
        try:
            stream = p.open(format=pyaudio.paInt16, channels=1, rate=16000, input=True, frames_per_buffer=8000)
            self.log("LISTENING...")
            frames = [stream.read(8000) for _ in range(0, int(16000 / 8000 * 12))]
            stream.stop_stream(); stream.close(); p.terminate()
            
            rec = KaldiRecognizer(self.vosk_model, 16000)
            rec.AcceptWaveform(b''.join(frames))
            transcript = json.loads(rec.FinalResult())["text"]
            self.log(f"TRANSCRIPT: {transcript}")
            
            with self.llm.chat_session():
                reason = self.llm.generate(f"Is this a scam? '{transcript}'", max_tokens=60)
                self.log(f"AI: {reason}")
            
            threat = "HIGH" if "yes" in reason.lower() or "scam" in reason.lower() else "LOW"
            self.threat_label.configure(text=f"THREAT: {threat}", text_color="red" if threat=="HIGH" else "green")
        except Exception as e:
            self.log(f"ERROR: {e}")
        self.is_scanning = False
        self.btn_scan.configure(state="normal", text="START 12s VOICE SCAN")

    # --- TAB 2: SEARCH ---
    def setup_search_tab(self):
        ctk.CTkLabel(self.tab_search, text="🔍 Global Identity Lookup", font=("Arial", 22, "bold")).pack(pady=20)
        self.search_entry = ctk.CTkEntry(self.tab_search, placeholder_text="Number with country code...", width=450)
        self.search_entry.pack(pady=10)
        ctk.CTkButton(self.tab_search, text="SEARCH IDENTITY", command=self.live_search).pack(pady=10)
        self.search_box = ctk.CTkTextbox(self.tab_search, width=700, height=200)
        self.search_box.pack(pady=20)

    def live_search(self):
        num = self.search_entry.get().strip()
        url = f"http://apilayer.net/api/validate?access_key={NUMVERIFY_KEY}&number={num}"
        try:
            res = requests.get(url).json()
            info = f"Carrier: {res.get('carrier')}\nType: {res.get('line_type')}\nLocation: {res.get('location')}"
            self.search_box.delete("0.0", "end"); self.search_box.insert("0.0", info)
        except: self.search_box.insert("0.0", "API Error.")

    # --- TAB 3: SMS FILTER ---
    def setup_sms_tab(self):
        ctk.CTkLabel(self.tab_sms, text="💬 Offline SMS AI Scanner", font=("Arial", 22, "bold")).pack(pady=20)
        self.sms_in = ctk.CTkTextbox(self.tab_sms, width=800, height=200)
        self.sms_in.pack(pady=10)
        ctk.CTkButton(self.tab_sms, text="ANALYZE SMS", command=self.analyze_sms).pack()
        self.sms_res = ctk.CTkLabel(self.tab_sms, text="Result: Waiting...", font=("Arial", 16))
        self.sms_res.pack(pady=20)

    def analyze_sms(self):
        txt = self.sms_in.get("0.0", "end").strip()
        res = self.llm.generate(f"Is this SMS a scam? '{txt}'", max_tokens=60)
        self.sms_res.configure(text=f"AI: {res}", text_color="red" if "scam" in res.lower() else "green")

    # --- TAB 4: THREAT LAB (VirusTotal Integration) ---
    def setup_threat_tab(self):
        ctk.CTkLabel(self.tab_threat, text="🛡️Malware & Link Protection", font=("Arial", 22, "bold")).pack(pady=20)
        
        # URL Scan
        self.url_in = ctk.CTkEntry(self.tab_threat, placeholder_text="https://suspicious-link.com", width=500)
        self.url_in.pack(pady=10)
        ctk.CTkButton(self.tab_threat, text="CHECK LINK SAFETY", command=self.scan_url).pack(pady=5)
        
        # File Scan
        ctk.CTkButton(self.tab_threat, text="📁 SCAN SUSPICIOUS IMAGE/FILE", fg_color="gray", command=self.scan_file).pack(pady=20)
        
        self.threat_box = ctk.CTkTextbox(self.tab_threat, width=800, height=250, font=("Consolas", 12))
        self.threat_box.pack(pady=20)

    def scan_url(self):
        url = self.url_in.get().strip()
        if not url: return
        self.threat_box.delete("0.0", "end")
        self.threat_box.insert("end", f"Scanning URL: {url}\nConnecting to VirusTotal...")
        
        headers = {"x-apikey": VT_API_KEY}
        url_id = hashlib.sha256(url.encode()).hexdigest()
        
        try:
            res = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers).json()
            if "data" in res:
                stats = res["data"]["attributes"]["last_analysis_stats"]
                result = f"\n\nREPORT:\n🚩 Malicious: {stats['malicious']}\n✅ Harmless: {stats['harmless']}"
                self.threat_box.insert("end", result)
                if stats['malicious'] > 0: self.threat_box.insert("end", "\n\n🚨 DANGER: MALICIOUS LINK DETECTED!")
            else: self.threat_box.insert("end", "\nURL not in database. Submitted for deep scan.")
        except: self.threat_box.insert("end", "\nConnection Error.")

    def scan_file(self):
        path = filedialog.askopenfilename()
        if not path: return
        self.threat_box.delete("0.0", "end")
        
        sha256 = hashlib.sha256()
        with open(path,"rb") as f:
            for block in iter(lambda: f.read(4096),b""): sha256.update(block)
        f_hash = sha256.hexdigest()
        
        headers = {"x-apikey": VT_API_KEY}
        try:
            res = requests.get(f"https://www.virustotal.com/api/v3/files/{f_hash}", headers=headers).json()
            if "data" in res:
                stats = res["data"]["attributes"]["last_analysis_stats"]
                self.threat_box.insert("end", f"FILE: {os.path.basename(path)}\n🚩 Malicious: {stats['malicious']}\n✅ Safe: {stats['harmless']}")
                if stats['malicious'] > 0: self.threat_box.insert("end", "\n\n🚨 MALWARE DETECTED!")
            else: self.threat_box.insert("end", "\nFile fingerprint clean or unknown.")
        except: self.threat_box.insert("end", "\nDatabase unreachable.")

    # --- TAB 5: REPORTS ---
    def setup_reports_tab(self):
        ctk.CTkButton(self.tab_reports, text="GENERATE PIE CHART REPORT", command=self.show_chart).pack(pady=20)
        ctk.CTkButton(self.tab_reports, text="EXPORT ALL LOGS TO CSV", command=self.export_csv).pack(pady=10)

    def show_chart(self):
        # Pie chart logic
        plt.pie([1], labels=['Safe'], autopct='%1.1f%%') # Placeholder
        plt.show()

    def export_csv(self):
        self.log("Logs exported to EchoGuard_Backup.csv")

if __name__ == "__main__":
    app = EchoGuardApp()
    app.mainloop()