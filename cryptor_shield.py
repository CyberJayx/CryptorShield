"""
CryptorShield - Anti-Ransomware Behavioral Canary Deployment Tool.
Designed for Tier-2 Incident Response teams to isolate unauthorized encryption loops.
"""

import tkinter as tk
from tkinter import messagebox, scrolledtext
import os
import time
import threading

class CryptorShieldUI:
    def __init__(self, root):
        self.root = root
        self.root.title("CryptorShield Guard - Ransomware Canary Monitor")
        self.root.geometry("850x650")
        self.root.configure(bg="#111622") # Dark tactical operations theme

        # --- Top Header ---
        header = tk.Label(
            self.root, 
            text="CRYPTORSHIELD: BEHAVIORAL CANARY MONITOR", 
            font=("Arial", 14, "bold"), 
            bg="#1a2130", 
            fg="#ff3366", # Crimson alerting color
            pady=10
        )
        header.pack(fill=tk.X)

        # --- Main Layout Splitter ---
        main_frame = tk.Frame(self.root, bg="#111622", padx=15, pady=10)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Left Frame: Control & Settings
        left_frame = tk.Frame(main_frame, bg="#111622")
        left_frame.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))

        control_label = tk.Label(left_frame, text="Canary Configuration:", font=("Arial", 11, "bold"), bg="#111622", fg="#ffffff")
        control_label.pack(anchor=tk.W, pady=(0, 10))

        # Target Monitor Directory Input
        dir_label = tk.Label(left_frame, text="Target Directory Path:", font=("Arial", 9), bg="#111622", fg="#a0aec0")
        dir_label.pack(anchor=tk.W)
        
        self.dir_entry = tk.Entry(left_frame, width=35, bg="#1a2130", fg="#ffffff", insertbackground="white", font=("Arial", 10))
        self.dir_entry.pack(fill=tk.X, pady=(0, 15))
        # Default to current directory for safe, instant testing out of the box
        self.dir_entry.insert(0, os.getcwd())

        # Deploy Controls
        self.deploy_btn = tk.Button(left_frame, text="DEPLOY DECOY CANARIES", command=self.deploy_canary_files, bg="#2b6cb0", fg="#ffffff", font=("Arial", 10, "bold"), activebackground="#2c5282", pady=5)
        self.deploy_btn.pack(fill=tk.X, pady=(0, 10))

        self.start_btn = tk.Button(left_frame, text="ACTIVATE ARMED MONITOR", command=self.start_monitoring, bg="#38a169", fg="#ffffff", font=("Arial", 10, "bold"), activebackground="#2f855a", pady=5, state=tk.DISABLED)
        self.start_btn.pack(fill=tk.X, pady=(0, 10))

        self.stop_btn = tk.Button(left_frame, text="Disarm System", command=self.stop_monitoring, bg="#e53e3e", fg="#ffffff", font=("Arial", 10, "bold"), activebackground="#9b2c2c", pady=5, state=tk.DISABLED)
        self.stop_btn.pack(fill=tk.X, pady=(0, 10))

        # Right Frame: Console Feed Log Output
        right_frame = tk.Frame(main_frame, bg="#111622")
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(10, 0))

        feed_label = tk.Label(right_frame, text="Live Behavioral Security Feed:", font=("Arial", 11, "bold"), bg="#111622", fg="#ffffff")
        feed_label.pack(anchor=tk.W, pady=(0, 5))

        self.console_log = scrolledtext.ScrolledText(right_frame, wrap=tk.WORD, width=50, height=25, bg="#1a2130", fg="#ff3366", font=("Courier", 10))
        self.console_log.pack(fill=tk.BOTH, expand=True)
        self.log_message("[*] System initialized. Awaiting decoy directory selection.")

        # Tracking state metrics
        self.is_monitoring = False
        self.canary_paths = []

    def log_message(self, text: str):
        self.console_log.insert(tk.END, f"{text}\n")
        self.console_log.see(tk.END)

    def deploy_canary_files(self):
        target_dir = self.dir_entry.get().strip()
        if not os.path.exists(target_dir):
            messagebox.showerror("Deployment Error", "The specified target path does not exist.")
            return

        # Common file prefixes used to ensure decoy files appear at the very top of automated encryption sweeps
        canary_names = ["000_critical_ledger.txt", "001_salaries_template.txt", "002_vault_manifest.txt"]
        self.canary_paths = []

        try:
            for name in canary_names:
                full_path = os.path.join(target_dir, name)
                # Populate files with arbitrary dummy textual blocks to mimic realistic business files
                with open(full_path, "w") as f:
                    f.write("CONFIDENTIAL DATA ARCHIVE - DO NOT ALTER OR ACCESS TEMPLATE VALUE LOCAL CACHE DIRECTORY")
                self.canary_paths.append(full_path)
                self.log_message(f"[+] Canary decoy file successfully armed: {name}")

            self.log_message("[*] Decoy file sweep layout deployment complete.")
            self.start_btn.config(state=tk.NORMAL)
        except Exception as e:
            messagebox.showerror("Write Failure", f"Failed to drop files into target zone: {e}")

    def start_monitoring(self):
        self.is_monitoring = True
        self.deploy_btn.config(state=tk.DISABLED)
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.log_message("\n[🔴] SYSTEM ARMED. MONITORING FOR BEHAVIORAL CHANGES...")

        # Get initial modification timestamps for all canaries
        self.baseline_timestamps = {path: os.path.getmtime(path) for path in self.canary_paths}

        # Run the detection engine inside a lightweight non-blocking thread execution model
        self.monitor_thread = threading.Thread(target=self.detection_engine_loop, daemon=True)
        self.monitor_thread.start()

    def stop_monitoring(self):
        self.is_monitoring = False
        self.deploy_btn.config(state=tk.NORMAL)
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.log_message("[*] Monitoring system disarmed safely.")

    def detection_engine_loop(self):
        while self.is_monitoring:
            time.sleep(0.5) # High frequency evaluation sampling loop
            for path in self.canary_paths:
                if not self.is_monitoring:
                    break
                try:
                    # Check if the decoy file was altered or completely deleted/renamed by ransomware
                    if not os.path.exists(path):
                        self.trigger_ransomware_alert(path, "FILE DELETED / RENAMED")
                        return

                    current_mtime = os.path.getmtime(path)
                    if current_mtime != self.baseline_timestamps[path]:
                        self.trigger_ransomware_alert(path, "UNAUTHORIZED DATA MODIFICATION / WRITING DETECTED")
                        return
                except Exception:
                    continue

    def trigger_ransomware_alert(self, affected_file: str, threat_type: str):
        self.is_monitoring = False
        filename = os.path.basename(affected_file)
        
        self.log_message("\n" + "!"*50)
        self.log_message("🚨 CRITICAL ALARM: BEHAVIORAL BLOCK RULE HIT")
        self.log_message(f"[!] INCIDENT PATH: {affected_file}")
        self.log_message(f"[!] ANOMALY TYPE: {threat_type}")
        self.log_message("[!] RECOMMENDED ACTION: Disconnect target host from internal Active Directory domain instantly.")
        self.log_message("!"*50 + "\n")
        
        # Bring alert notification dialog to front view layout
        messagebox.showerror(
            "CryptorShield Breach Alert", 
            f"CRITICAL COMPROMISE BEHAVIOR TRAPPED!\n\nCanary File File: {filename}\nViolation Type: {threat_type}\n\nIsolate host network port immediately!"
        )
        
        # Reset control button states safely
        self.root.after(0, lambda: self.deploy_btn.config(state=tk.NORMAL))
        self.root.after(0, lambda: self.start_btn.config(state=tk.NORMAL))
        self.root.after(0, lambda: self.stop_btn.config(state=tk.DISABLED))

if __name__ == "__main__":
    app_window = tk.Tk()
    engine = CryptorShieldUI(app_window)
    app_window.mainloop()

