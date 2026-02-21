import socket
import json
import asyncio
import threading
import ollama
import websockets

# ── Configuration ─────────────────────────────
UDP_HOST  = "0.0.0.0"
UDP_PORT  = 5140       # Wazuh forwards alerts here
WS_HOST   = "0.0.0.0"
WS_PORT   = 8765       # React UI connects here
MODEL     = "llama3"
MIN_LEVEL = 1          # Only process alerts at or above this Wazuh level
BLOCK_SCORE = 7 
BLOCKED_IPS = "Blocked_IPs.txt"
# ─────────────────────────────────────────────

connected_clients = set()
loop = None   # will hold the asyncio event loop

# ── WebSocket server ────────────────────────
async def ws_handler(websocket):
    print(f"🖥️  UI connected from {websocket.remote_address}")
    connected_clients.add(websocket)
    try:
        await websocket.wait_closed()
    finally:
        connected_clients.discard(websocket)
        print("🖥️  UI disconnected")

async def broadcast(payload: dict):
    if not connected_clients:
        return
    msg = json.dumps(payload)
    await asyncio.gather(
        *[c.send(msg) for c in connected_clients],
        return_exceptions=True
    )

# IP Blocking Simulation
def block_ip(ip, reason, level):
    if not ip or ip == "Unknown":
        return
    try:
        with open(BLOCKED_IPS, "a") as f:
            from datetime import datetime
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            f.write(f"{timestamp} | IP: {ip} | Level: {level} | Reason: {reason}\n")
        print(f"   🚫 IP {ip} written to {BLOCKED_IPS}")
    except Exception as e:
        print(f"   ❌ Failed to write blocked IP: {e}")

# ── UDP listener (runs in a background thread) ─
def udp_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((UDP_HOST, UDP_PORT))
    print(f"📡 Listening for Wazuh alerts on UDP {UDP_HOST}:{UDP_PORT}")

    while True:
        data, addr = sock.recvfrom(65535)
        print(f"\n📨 Packet from {addr}")

        try:
            raw = data.decode("utf-8")
            json_start = raw.find("{")
            if json_start == -1:
                print("   ⚠️  No JSON found in packet, skipping.")
                continue

            alert = json.loads(raw[json_start:])

            rule_desc = alert.get("rule", {}).get("description", "Unknown Alert")
            level     = alert.get("rule", {}).get("level", 0)
            src_ip    = (
                alert.get("data", {}).get("srcip")
                or alert.get("agent", {}).get("ip")
                or "Unknown"
            )

            print(f"   📋 [{level}] {rule_desc} | src: {src_ip}")

            if level < MIN_LEVEL:
                print("   ⏭️  Below minimum level, skipping.")
                continue

            print("   🚀 Querying Ollama...")
            prompt = (
                f"You are a SOC analyst. Analyze this Wazuh security alert:\n\n"
                f"Rule: {rule_desc}\n"
                f"Severity Level: {level}/15\n"
                f"Source IP: {src_ip}\n\n"
                f"Answer in 2-3 sentences: Is this dangerous? What is likely happening? "
                f"Should this IP be blocked?"
            )

            response = ollama.chat(model=MODEL, messages=[
                {"role": "user", "content": prompt}
            ])
            ai_text = response["message"]["content"]
            print(f"   🧠 AI: {ai_text[:80]}...")

            payload = {
                "rule_desc":   rule_desc,
                "level":       level,
                "src_ip":      src_ip,
                "ai_response": ai_text,
            }

            if level >= BLOCK_SCORE:
                block_ip(src_ip, rule_desc, level)

            # Thread-safe: schedule broadcast on the asyncio loop
            asyncio.run_coroutine_threadsafe(broadcast(payload), loop)

        except json.JSONDecodeError as e:
            print(f"   ❌ JSON parse error: {e}")
        except Exception as e:
            print(f"   ❌ Error: {e}")

# ── Main ──────────────────────────────────────
async def main():
    global loop
    loop = asyncio.get_running_loop()

    # Start UDP thread
    t = threading.Thread(target=udp_listener, daemon=True)
    t.start()

    # Start WebSocket server
    print(f"🌐 WebSocket server on ws://{WS_HOST}:{WS_PORT}")
    async with websockets.serve(ws_handler, WS_HOST, WS_PORT):
        await asyncio.Future()  # run forever

if __name__ == "__main__":
    asyncio.run(main())