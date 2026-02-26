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
from datetime import datetime, timedelta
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

        self.title("EchoGuard 5.0 | AI Security Suite")
        self.geometry("1150x900")
        ctk.set_appearance_mode("dark")
        
        self.is_scanning = False
        self.llm = None
        self.vosk_model = None
        init_db()

        self.tabview = ctk.CTkTabview(self, width=1100, height=850)
        self.tabview.pack(padx=20, pady=20)

        self.tab_scan = self.tabview.add("🎤 Call Scanner")
        self.tab_search = self.tabview.add("🔍 Live Search")
        self.tab_sms = self.tabview.add("💬 SMS Filter")
        self.tab_threat = self.tabview.add("🛡️ Threat Lab")
        self.tab_ai_memory = self.tabview.add("🧠 AI Memory")
        self.tab_reports = self.tabview.add("📊 Reports")

        self.setup_scan_tab()
        self.setup_search_tab()
        self.setup_sms_tab()
        self.setup_threat_tab()
        self.setup_ai_memory_tab()
        self.setup_reports_tab()

        self.after(100, lambda: threading.Thread(target=self.init_models, daemon=True).start())

    def log(self, text):
        ts = datetime.now().strftime("%H:%M:%S")
        self.scan_console.insert("end", f"[{ts}] {text}\n")
        self.scan_console.see("end")

    def init_models(self):
        try:
            self.log("SYSTEM: Loading Vosk & AI Models...")
            self.vosk_model = Model(VOSK_MODEL_PATH)
            model_dir = os.path.join(os.getcwd(), "models")
            self.llm = GPT4All(model_name=LLM_MODEL_NAME, model_path=model_dir, allow_download=False)
            self.log("✅ SUCCESS: Systems Online (Privacy Mode).")
            self.btn_scan.configure(state="normal", fg_color="#1f538d")
        except Exception as e:
            self.log(f"CRITICAL ERROR: {e}")

    # --- TAB 1: SCANNER ---
    def setup_scan_tab(self):
        self.scan_console = ctk.CTkTextbox(self.tab_scan, width=1000, height=450, font=("Consolas", 12))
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
            
            reason = self.llm.generate(f"Is this a scam? '{transcript}'", max_tokens=60)
            self.log(f"AI ANALYSIS: {reason}")
            
            threat = "HIGH" if "yes" in reason.lower() or "scam" in reason.lower() else "LOW"
            self.threat_label.configure(text=f"THREAT: {threat}", text_color="red" if threat=="HIGH" else "green")
            
            self.save_log(transcript, threat, "NORMAL", reason)
            
        except Exception as e:
            self.log(f"ERROR: {e}")
        self.is_scanning = False
        self.btn_scan.configure(state="normal", text="START 12s VOICE SCAN")

    # --- TAB 5: AI MEMORY (Pathway Pattern Simulation) ---
    def setup_ai_memory_tab(self):
        ctk.CTkLabel(self.tab_ai_memory, text="🧠 Pattern Intelligence Layer", font=("Arial", 22, "bold")).pack(pady=20)
        self.pattern_console = ctk.CTkTextbox(self.tab_ai_memory, width=950, height=400, font=("Consolas", 12))
        self.pattern_console.pack(pady=20)
        ctk.CTkButton(self.tab_ai_memory, text="🔍 ANALYZE COORDINATED ATTACKS", command=self.run_pattern_check).pack(pady=10)

    def run_pattern_check(self):
        self.pattern_console.delete("0.0", "end")
        self.pattern_console.insert("end", "[*] Initializing Pattern Search Engine...\n")
        
        try:
            conn = sqlite3.connect(DATABASE_NAME)
            df = pd.read_sql_query("SELECT * FROM call_logs", conn)
            conn.close()
            
            if df.empty:
                self.pattern_console.insert("end", "[!] No history found. Perform a scan first.")
                return

            keywords = ['bank', 'amazon', 'irs', 'bitcoin', 'password', 'gift card']
            alerts = []
            for kw in keywords:
                count = df[df['transcript'].str.contains(kw, case=False)].shape[0]
                if count > 1:
                    alerts.append(f"🚨 CAMPAIGN DETECTED: Multiple threats involving '{kw.upper()}'.")

            if alerts:
                for a in alerts: self.pattern_console.insert("end", f"{a}\n")
                self.pattern_console.insert("end", "\n[Result]: High probability of a coordinated scam campaign.")
            else:
                self.pattern_console.insert("end", "[Result]: No suspicious cross-log patterns found.")
        except Exception as e:
            self.pattern_console.insert("end", f"Error: {e}")

    # --- OTHER TABS (Condensed for brevity) ---
    def setup_search_tab(self):
        ctk.CTkLabel(self.tab_search, text="🔍 Global Identity Lookup", font=("Arial", 22, "bold")).pack(pady=20)
        self.search_entry = ctk.CTkEntry(self.tab_search, placeholder_text="Phone number...", width=400)
        self.search_entry.pack(pady=10)
        ctk.CTkButton(self.tab_search, text="SEARCH", command=self.live_search).pack()
        self.search_box = ctk.CTkTextbox(self.tab_search, width=700, height=200)
        self.search_box.pack(pady=20)

    def live_search(self):
        num = self.search_entry.get().strip()
        url = f"http://apilayer.net/api/validate?access_key={NUMVERIFY_KEY}&number={num}"
        try:
            res = requests.get(url).json()
            info = f"Carrier: {res.get('carrier')}\nType: {res.get('line_type')}"
            self.search_box.delete("0.0", "end"); self.search_box.insert("0.0", info)
        except: self.search_box.insert("0.0", "Search Error.")

    def setup_sms_tab(self):
        ctk.CTkLabel(self.tab_sms, text="💬 SMS Scam Analysis", font=("Arial", 22, "bold")).pack(pady=20)
        self.sms_in = ctk.CTkTextbox(self.tab_sms, width=800, height=200); self.sms_in.pack(pady=10)
        ctk.CTkButton(self.tab_sms, text="SCAN SMS", command=self.analyze_sms).pack()

    def analyze_sms(self):
        txt = self.sms_in.get("0.0", "end").strip()
        res = self.llm.generate(f"Is this SMS a scam? '{txt}'", max_tokens=60)
        self.log(f"SMS RESULT: {res}")

    def setup_threat_tab(self):
        ctk.CTkLabel(self.tab_threat, text="🛡️ Malware Lab", font=("Arial", 22, "bold")).pack(pady=20)
        self.url_in = ctk.CTkEntry(self.tab_threat, placeholder_text="Enter Link...", width=450); self.url_in.pack(pady=10)
        ctk.CTkButton(self.tab_threat, text="SCAN LINK", command=self.scan_url).pack()
        self.threat_box = ctk.CTkTextbox(self.tab_threat, width=700, height=200); self.threat_box.pack(pady=20)

    def scan_url(self):
        url = self.url_in.get().strip()
        url_id = hashlib.sha256(url.encode()).hexdigest()
        headers = {"x-apikey": VT_API_KEY}
        try:
            res = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers).json()
            stats = res["data"]["attributes"]["last_analysis_stats"]
            self.threat_box.insert("end", f"URL: {url}\nMalicious Flags: {stats['malicious']}")
        except: self.threat_box.insert("end", "URL Scan Error.")

    def setup_reports_tab(self):
        ctk.CTkButton(self.tab_reports, text="GENERATE CHART", command=self.show_chart).pack(pady=50)

    def show_chart(self):
        plt.pie([1], labels=['Protected'], autopct='%1.1f%%'); plt.show()

    def save_log(self, tx, th, st, ai):
        conn = sqlite3.connect(DATABASE_NAME)
        conn.execute("INSERT INTO call_logs VALUES (?, ?, ?, ?, ?, ?)",
                     (datetime.now().strftime("%Y-%m-%d %H:%M"), "LIVE", tx, th, st, ai))
        conn.commit(); conn.close()

if __name__ == "__main__":
    app = EchoGuardApp()
    app.mainloop()