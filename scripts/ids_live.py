import pandas as pd
import time
import os
from joblib import load
from collections import deque, Counter
from collections import defaultdict
from datetime import datetime

port_history = defaultdict(set)

# Loading trained model
model = load("../model/ids_model.joblib")

labels = {
    0: "NORMAL",
    1: "PORT SCAN",
    2: "SSH BRUTE FORCE",
    3: "DoS ATTACK"
}

severity_map = {
    "NORMAL": "INFO",
    "PORT SCAN": "MEDIUM",
    "SSH BRUTE FORCE": "HIGH",
    "DoS ATTACK": "CRITICAL"
}

BLUE = "\033[94m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD_RED = "\033[1;91m"
RESET = "\033[0m"

color_map = {
    "INFO": BLUE,
    "MEDIUM": YELLOW,
    "HIGH": RED,
    "CRITICAL": BOLD_RED
}

attack_counter = {v: 0 for v in labels.values()}
severity_counter = {v: 0 for v in severity_map.values()}
total_alerts = 0

buffer = deque(maxlen=5)

def log_alert(message):
    with open("../logs/alerts.log", "a") as f:
        f.write(f"{datetime.now()} | {message}\n")

def dashboard()
    print("\n=== IDS DASHBOARD ===")
    print("Total Alerts:", total_alerts)
    for k, v in attack_counter.items():
        print(f"{k}: {v}")
    for k, v in severity_counter.items():
        print(f"{k}: {v}")
    print("=====================\n")

print("[*] IDS running...")

while True:
    try:
        time.sleep(5)
        df = pd.read_csv(
            "../live_traffic.csv",
            sep=r"\s+",
            names=["src", "dst", "sport", "dport", "length"]
        )
        open("../live_traffic.csv", "w").close()

        if len(df) < 5: # Threshold lowered for easier testing
            continue

        for _, row in df.iterrows():
            port_history[row["src"]].add(row["dport"])

        #Preparing features for the ML model
        features = pd.DataFrame([{
            "Destination Port": df["dport"].nunique(),
            "Flow Duration": len(df),
            "Total Fwd Packets": len(df),
            "Total Backward Packets": 0,
            "Flow Bytes/s": df["length"].sum() * 5,
            "Packet Length Mean": df["length"].mean(),
            "Packet Length Std": df["length"].std(),
            "Fwd Packets/s": len(df) * 5,
            "Bwd Packets/s": 0
        }]).fillna(0)

        # Getting ML Prediction
        pred = model.predict(features)[0]

        # Calculating rates for manual fallback rules
        packet_rate = len(df) / 5
        ssh_df = df[df["dport"] == 22]
        ssh_packet_rate = len(ssh_df) / 5

        # Applying Manual Rules if ML Model thinks it is 'NORMAL'
        if pred == 0:
            # Checking for DoS (Flood) - increased threshold to 200
            if packet_rate >= 200:
                pred = 3
            # Checking for Port Scan (One IP hitting many ports)
            elif any(len(ports) >= 15 for ports in port_history.values()):
                pred = 1
            # Checking for SSH Brute Force
            elif ssh_packet_rate >= 10:
                pred = 2

        buffer.append(pred)
        if len(buffer) < 5:
            continue

        final_pred = Counter(buffer).most_common(1)[0][0]
        attack = labels[final_pred]
        
        # Only alert if it's not NORMAL
        if attack != "NORMAL":
            severity = severity_map[attack]
            color = color_map[severity]

            total_alerts += 1
            attack_counter[attack] += 1
            severity_counter[severity] += 1

            print(f"{color}ALERT: {attack} | SEVERITY: {severity}{RESET}")
            log_alert(f"{attack} | {severity}")
            dashboard()
            
            # Resetting port history for the attacker after flagging
            port_history.clear()

    except Exception as e:
        print(f"Error during processing: {e}")
        continue
