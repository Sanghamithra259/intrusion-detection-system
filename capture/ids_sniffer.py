from scapy.all import sniff, IP, TCP, ICMP
from cryptography.fernet import Fernet
import time
import os

# File paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY_FILE = os.path.join(BASE_DIR, "logs", "secret.key")
LOG_FILE = os.path.join(BASE_DIR, "logs", "packets.log")

# Ensure logs directory exists
os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)

def load_key():
    """Load existing key or generate a new one."""
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            return f.read()
    else:
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
        return key

# Initialize encryption
key = load_key()
cipher = Fernet(key)

def log_packet(data):
    """Encrypt and save packet logs."""
    encrypted_data = cipher.encrypt(data.encode())
    with open(LOG_FILE, "ab") as f:
        f.write(encrypted_data + b"\n")

def detect_attack(pkt):
    """Capture and apply basic attack detection rules."""
    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst
        proto = pkt[IP].proto

        # Log packet info
        info = f"[{time.strftime('%H:%M:%S')}] {src} -> {dst} (proto={proto})"
        print(info)
        log_packet(info)

        # Simple detections
        if pkt.haslayer(ICMP):
            print("ALERT: Possible ICMP flood detected.")
        if pkt.haslayer(TCP) and pkt[TCP].flags == "S":
            print("ALERT: Possible SYN flood attempt.")

if __name__ == "__main__":
    print("Starting packet capture (press Ctrl+C to stop)...")
    sniff(prn=detect_attack, count=50)
    print(f"\nCapture complete. Logs saved in {LOG_FILE}")
