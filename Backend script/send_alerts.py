import socket
import json
import time

BRIDGE_HOST = "127.0.0.1"
BRIDGE_PORT = 5140
DELAY       = 3          # seconds between alerts (give Ollama time to respond)

with open("alerts.json") as f:
    alerts = json.load(f)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

for i, alert in enumerate(alerts):
    payload = json.dumps(alert).encode("utf-8")
    sock.sendto(payload, (BRIDGE_HOST, BRIDGE_PORT))
    print(f"📤 Sent alert {i+1}/{len(alerts)}: {alert['rule']['description']}")
    time.sleep(DELAY)

print("✅ All alerts sent!")