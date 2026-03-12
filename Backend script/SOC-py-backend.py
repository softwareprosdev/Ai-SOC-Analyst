import socket
import json
import asyncio
import threading
import ollama
import websockets
import aiohttp
import base64

# –– WAZUH API Config
WAZUH_API_URL = "https://127.0.0.1:55000"
WAZUH_USER = "wazuh-wui"
WAZUH_PASS = "MyS3cr37P450r.*-"
AUTO_BLOCK_LEVEL = 10

# ── Configuration 
UDP_HOST      = "0.0.0.0"
UDP_PORT      = 5140       # Wazuh forwards alerts here
WS_HOST       = "0.0.0.0"
WS_PORT       = 8765       # React UI connects here
MODEL         = "llama3"
MIN_LEVEL     = 1          # Only process alerts at or above this Wazuh level
BLOCK_LEVEL   = 6          # Block IPs at or above this level
BLOCKED_FILE  = "blocked_ips.txt"   # Simulated blocklist file

connected_clients = set()
loop = None   # will hold the asyncio event loop

# ── Simulated IP blocker
def block_ip(ip, reason, level):
    if not ip or ip == "Unknown":
        return
    try:
        with open(BLOCKED_FILE, "a") as f:
            from datetime import datetime
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            f.write(f"{timestamp} | IP: {ip} | Level: {level} | Reason: {reason}\n")
        print(f"   🚫 IP {ip} written to {BLOCKED_FILE}")
    except Exception as e:
        print(f"   ❌ Failed to write blocked IP: {e}")

# ── Wazuh Active Response
async def trigger_wazuh_block(agent_id, src_ip):
    """Trigger Wazuh Active Response to block an IP via firewall-drop"""
    if not src_ip or src_ip == "Unknown":
        print(f"   ⚠️  Cannot block unknown IP")
        return False
    
    try:
        # Create auth header
        auth_string = f"{WAZUH_USER}:{WAZUH_PASS}"
        auth_bytes = auth_string.encode('ascii')
        base64_bytes = base64.b64encode(auth_bytes)
        base64_auth = base64_bytes.decode('ascii')
        
        headers = {
            "Authorization": f"Basic {base64_auth}",
            "Content-Type": "application/json"
        }
        
        async with aiohttp.ClientSession() as session:
            # Step 1: Get JWT token
            async with session.post(
                f"{WAZUH_API_URL}/security/user/authenticate",
                headers=headers,
                ssl=False  # Self-signed cert
            ) as resp:
                if resp.status != 200:
                    print(f"   ❌ Wazuh auth failed: {resp.status}")
                    return False
                
                auth_data = await resp.json()
                token = auth_data.get("data", {}).get("token")
                
                if not token:
                    print(f"   ❌ No JWT token received")
                    return False
            
            # Step 2: Trigger active response
            headers["Authorization"] = f"Bearer {token}"
            
            active_response_payload = {
                "command": "firewall-drop",
                "arguments": ["-", src_ip, "-"]
            }
            
            async with session.put(
                f"{WAZUH_API_URL}/active-response?agents_list={agent_id}",
                headers=headers,
                json=active_response_payload,
                ssl=False
            ) as resp:
                if resp.status == 200:
                    print(f"   ✅ Wazuh Active Response triggered: firewall-drop {src_ip} on agent {agent_id}")
                    return True
                else:
                    error_text = await resp.text()
                    print(f"   ❌ Active Response failed ({resp.status}): {error_text}")
                    return False
                    
    except Exception as e:
        print(f"   ❌ Wazuh API error: {e}")
        return False

# ── WebSocket server 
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

# ── UDP listener (runs in a background thread) 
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
            
            if level >= 12:
                severity_text = "CRITICAL"
                urgency = "Immediate action required"
                risk_context = "This represents an active, severe threat requiring instant response."
            elif level >= 9:
                severity_text = "HIGH"
                urgency = "Urgent response needed"
                risk_context = "This indicates a serious security incident requiring prompt investigation."
            elif level >= 6:
                severity_text = "MEDIUM"
                urgency = "Investigation recommended"
                risk_context = "This warrants attention and monitoring for escalation."
            else:
                severity_text = "LOW"
                urgency = "Routine monitoring sufficient"
                risk_context = "This is normal activity requires standard monitoring."
            
            prompt = (
                f"You are a tier-2 SOC analyst with 5 years of experience. Analyze this security event with precision and professionalism.\n\n"
                f"═══ ALERT CLASSIFICATION ═══\n"
                f"Severity: Level {level}/15 — {severity_text}\n"
                f"Context: {risk_context}\n"
                f"Rule Triggered: {rule_desc}\n"
                f"Source IP: {src_ip}\n"
                f"Affected System: {alert.get('agent', {}).get('name', 'Unknown')}\n\n"
                f"═══ YOUR TASK ═══\n"
                f"Provide a brief, precise incident assessment in 3-4 sentences:\n\n"
                f"1. EVENT IDENTIFICATION (1 sentence):\n"
                f"   - State exactly what occurred (successful login vs failed attempt vs port scan vs injection attempt vs file modification, etc.)\n"
                f"   - Be specific about the action that triggered this alert\n\n"
                f"2. RISK ASSESSMENT (1-2 sentences):\n"
                f"   - For LOW (1-5): State this is routine/expected activity unless indicators suggest otherwise\n"
                f"   - For MEDIUM (6-8): Explain why this warrants investigation\n"
                f"   - For HIGH (9-11): Identify the attack vector and potential impact\n"
                f"   - For CRITICAL (12+): Emphasize immediate danger and blast radius\n\n"
                f"3. ACTION STATUS (1 sentence):\n"
                f"   - Level 1-5: 'Continue routine monitoring' OR 'No action required'\n"
                f"   - Level 6-8: 'IP has been automatically blocked. Monitor closely for [specific behavior]' OR 'IP blocked. Investigate [specific aspect]'\n"
                f"   - Level 9-11: 'IP has been automatically blocked. Investigate [specific aspect] and review recent activity'\n"
                f"   - Level 12+: 'IP blocked immediately. Isolate affected system and [specific urgent action]'\n\n"
                f"═══ CRITICAL RULES ═══\n"
                f"- IPs are automatically blocked at level {BLOCK_LEVEL}+. For these alerts, state 'IP has been automatically blocked' — do NOT say 'recommend blocking'\n"
                f"- Match your language to the severity level ({severity_text}). Low alerts are NOT 'concerning' or 'suspicious'\n"
                f"- Distinguish between successful actions (logins, privilege escalations) vs failed attempts (brute force, rejected connections)\n"
                f"- Never recommend blocking for level 1-5 alerts unless you see concrete evidence of compromise\n"
                f"- Be direct and actionable. Avoid hedge words like 'might', 'could', 'possibly' for high-severity alerts\n"
                f"- For authentication events: successful login ≠ unauthorized access attempt"
                f"- Do not include meta-commentary about following guidelines — just provide the analysis"
            )
            
            response = ollama.chat(model=MODEL, messages=[
                {'role': 'user', 'content': prompt},
            ])
            ai_text = response["message"]["content"]
            print(f"   🧠 AI: {ai_text[:80]}...")

            # Determine if auto-block should trigger
            action_taken = None
            if level >= AUTO_BLOCK_LEVEL:
                agent_id = alert.get("agent", {}).get("id", "000")
                print(f"   🚨 AUTO-BLOCK TRIGGERED (Level {level} >= {AUTO_BLOCK_LEVEL})")
                
                # Trigger Wazuh Active Response
                block_success = asyncio.run_coroutine_threadsafe(
                    trigger_wazuh_block(agent_id, src_ip), 
                    loop
                ).result(timeout=10)
                
                if block_success:
                    action_taken = "Auto-Blocked via Wazuh"
                    block_ip(src_ip, rule_desc, level)  # Also log to file
                else:
                    action_taken = "Auto-Block Failed"
            elif level >= BLOCK_LEVEL:
                # File logging only for medium severity
                block_ip(src_ip, rule_desc, level)
                action_taken = "Logged to blocklist"

            payload = {
                "rule_desc":   rule_desc,
                "level":       level,
                "src_ip":      src_ip,
                "ai_response": ai_text,
                "action_taken": action_taken,  # NEW FIELD
                "agent_id":    alert.get("agent", {}).get("id", "Unknown"),
                "agent_name":  alert.get("agent", {}).get("name", "Unknown"),
            }

            # Thread-safe: schedule broadcast on the asyncio loop
            asyncio.run_coroutine_threadsafe(broadcast(payload), loop)

        except json.JSONDecodeError as e:
            print(f"   ❌ JSON parse error: {e}")
        except Exception as e:
            print(f"   ❌ Error: {e}")

# ── Main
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