import time
import re
import os
import joblib
import numpy as np
from collections import defaultdict
from features import extract_features
from train_model import train

# CONFIGURATION
LOG_FILE = "/var/log/nginx/autonet.log"
BLOCK_FILE = "/etc/nginx/blocked_ips.conf"
MODEL_FILE = "security_model.pkl"

# STATE
ip_history = defaultdict(list)
blocked_ips = set()

def tail_logs(filepath):
    """Generator for reading new log lines"""
    while not os.path.exists(filepath):
        time.sleep(1)
    f = open(filepath, 'r')
    f.seek(0, 2)
    while True:
        line = f.readline()
        if not line:
            time.sleep(0.1)
            continue
        yield line

def block_ip(ip, reason):
    if ip in blocked_ips:
        return
    print(f"[🚨 AI ALERT] ANOMALY DETECTED from {ip}. Reason: {reason}")
    print(f"[🛡️ ACTION] Blocking {ip} via Nginx...")
    
    # 1. Write the rule
    with open(BLOCK_FILE, "a") as f:
        f.write(f"deny {ip};\n")
    
    # --- FIX IS HERE ---
    # DO NOT use "nginx -s reload"
    # USE this command:
    print("   -> Sending Reload Signal to Gateway...")
    os.system("kill -HUP 1") 
    # -------------------
    
    blocked_ips.add(ip)
def run_defense():
    # 1. Ensure Model Exists (Train if missing)
    if not os.path.exists(MODEL_FILE):
        train()
    
    # 2. Load the Brain
    model = joblib.load(MODEL_FILE)
    print("🤖 AI Security Agent: LOADED. Monitoring Traffic...")

    ip_pattern = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')

    for line in tail_logs(LOG_FILE):
        match = ip_pattern.search(line)
        if not match: continue
        ip = match.group(1)

        # Update Frequency Tracking
        now = time.time()
        ip_history[ip].append(now)
        # Keep only last 10 seconds of history
        ip_history[ip] = [t for t in ip_history[ip] if t > now - 10]
        request_freq = len(ip_history[ip])

        # 3. EXTRACT FEATURES
        # Convert the log line into numbers [length, special_chars, frequency]
        features = extract_features(line, request_freq)
        
        # Reshape for Sklearn (it expects a list of lists)
        features_vector = np.array(features).reshape(1, -1)

        # 4. PREDICT (The Magic Moment)
        # IsolationForest returns -1 for Anomaly, 1 for Normal
        prediction = model.predict(features_vector)

        if prediction[0] == -1:
            block_ip(ip, f"Model Confidence: High | Features: {features}")
        else:
            print(f"[OK] Traffic Normal: {ip} | Score: {features}")

if __name__ == "__main__":
    run_defense()