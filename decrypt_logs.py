from cryptography.fernet import Fernet
import os

# File paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEY_FILE = os.path.join(BASE_DIR, "logs", "secret.key")
LOG_FILE = os.path.join(BASE_DIR, "logs", "packets.log")

# Load key
with open(KEY_FILE, "rb") as f:
    key = f.read()
cipher = Fernet(key)

# Decrypt logs
with open(LOG_FILE, "rb") as f:
    lines = f.readlines()

print("Decrypted Logs:\n")
for line in lines:
    try:
        decrypted = cipher.decrypt(line.strip())
        print(decrypted.decode())
    except Exception as e:
        print(f"Error decrypting line: {e}")
