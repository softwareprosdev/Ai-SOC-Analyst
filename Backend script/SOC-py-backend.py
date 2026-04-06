import socket
import json
import asyncio
import threading
import ollama
import websockets
import aiohttp
import base64
import re
import time
from datetime import datetime
from collections import deque

# ══════════════════════════════════════════════
# CONFIGURATION - Enhanced for Production
# ══════════════════════════════════════════════
UDP_HOST      = "0.0.0.0"
UDP_PORT      = 5140
WS_HOST       = "0.0.0.0"
WS_PORT       = 8765
MODEL         = "mistral-nemo"  # 12B - Superior reasoning

# Batch Configuration
BATCH_SIZE = 15
BATCH_TIMEOUT = 300  # 5 minutes

# Wazuh API Config
WAZUH_API_URL = "https://127.0.0.1:55000"
WAZUH_USER = "wazuh-wui"
WAZUH_PASS = "MyS3cr37P450r.*-"

# Global State
connected_clients = set()
loop = None
alert_buffer = deque()
last_batch_time = datetime.now()
batch_counter = 0
processing_times = []  # Track AI performance

# ══════════════════════════════════════════════
# WEBSOCKET SERVER
# ══════════════════════════════════════════════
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

# ══════════════════════════════════════════════
# MISTRAL NEMO - CHAIN OF THOUGHT ANALYST
# ══════════════════════════════════════════════
async def analyze_alert_batch(alerts):
    """
    Advanced batch analysis with Chain-of-Thought reasoning,
    FIM correlation, and strict anti-hallucination controls
    """
    global batch_counter, processing_times
    batch_counter += 1
    start_time = time.time()
    
    batch_id = f"BATCH-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{batch_counter}"
    window_start = alerts[0].get('timestamp', 'Unknown')
    window_end = alerts[-1].get('timestamp', 'Unknown')
    
    print(f"\n🔬 ANALYZING BATCH {batch_id} ({len(alerts)} alerts)")
    
    # ── Categorize alerts for pattern detection ──
    fim_events = []
    sudo_events = []
    terminal_commands = []
    network_events = []
    auth_events = []
    
    alert_details = []
    for i, alert in enumerate(alerts, 1):
        level = alert.get('level', 0)
        desc = alert.get('rule_desc', 'Unknown')
        src_ip = alert.get('src_ip', 'N/A')
        agent = alert.get('agent_name', 'Unknown')
        timestamp = alert.get('timestamp', 'N/A')
        
        # Categorize by type
        desc_lower = desc.lower()
        if 'file' in desc_lower or 'integrity' in desc_lower or 'modified' in desc_lower:
            fim_events.append(f"  • {desc} on {agent}")
        if 'sudo' in desc_lower or 'privilege' in desc_lower:
            sudo_events.append(f"  • {desc} on {agent}")
        if 'command' in desc_lower or 'execve' in desc_lower or 'bash' in desc_lower:
            terminal_commands.append(f"  • {desc} on {agent}")
        if 'connection' in desc_lower or 'network' in desc_lower or 'port' in desc_lower:
            network_events.append(f"  • IP {src_ip} → {agent}")
        if 'auth' in desc_lower or 'login' in desc_lower or 'password' in desc_lower:
            auth_events.append(f"  • {desc} | IP {src_ip} → {agent}")
        
        alert_details.append(
            f"[{i}] Time: {timestamp} | Severity: {level}/15 | Agent: {agent}\n"
            f"    Rule: {desc}\n"
            f"    Source IP: {src_ip}"
        )
    
    alert_text = "\n\n".join(alert_details)
    
    # Build categorized summary
    category_summary = "EVENT CATEGORIZATION:\n"
    if fim_events:
        category_summary += f"\n File Integrity Monitoring ({len(fim_events)} events):\n" + "\n".join(fim_events)
    if sudo_events:
        category_summary += f"\n\n Privilege Escalation ({len(sudo_events)} events):\n" + "\n".join(sudo_events)
    if terminal_commands:
        category_summary += f"\n\n Command Execution ({len(terminal_commands)} events):\n" + "\n".join(terminal_commands)
    if auth_events:
        category_summary += f"\n\n Authentication Events ({len(auth_events)} events):\n" + "\n".join(auth_events)
    if network_events:
        category_summary += f"\n\n Network Activity ({len(network_events)} events):\n" + "\n".join(network_events)
    
    # ── MISTRAL NEMO PROMPT - Chain of Thought ──
    prompt = f"""You are a Tier-3 SOC Analyst with expertise in MITRE ATT&CK and threat hunting. Analyze this batch of security events using Chain-of-Thought reasoning.

═══════════════════════════════════════════════
TIME WINDOW: {window_start} → {window_end}
TOTAL EVENTS: {len(alerts)}
═══════════════════════════════════════════════

{category_summary}

═══════════════════════════════════════════════
DETAILED EVENT LOG:
═══════════════════════════════════════════════
{alert_text}

═══════════════════════════════════════════════
ANALYSIS FRAMEWORK (Chain-of-Thought Process):
═══════════════════════════════════════════════

STEP 1 - FACTS EXTRACTION:
List ONLY the concrete facts you observe. Do NOT make assumptions.
- What IPs appear multiple times?
- What hosts/agents are involved?
- What is the temporal sequence?
- Are there FIM changes AND sudo/command events on the same host?

STEP 2 - PATTERN RECOGNITION:
Based ONLY on the facts, identify:
- Correlation: Do events form a logical attack chain?
  Example: Recon → Exploit → Privilege Escalation → Persistence → Exfiltration
- FIM + Command Correlation: Did a sudo command execute, followed by a file change in /etc, /var, or /root?
  This indicates persistence attempt (MITRE T1053, T1136, T1078)
- Same-Source Multi-Target: Is one IP hitting multiple systems? (Lateral movement)
- Authentication Anomalies: Multiple failed logins followed by success? (Brute force)

STEP 3 - MITRE ATT&CK MAPPING:
Map observed behaviors to MITRE techniques. Use ONLY techniques that directly match observed events.
Common mappings:
- T1078: Valid Accounts (successful auth after failures)
- T1059: Command Execution (shell commands, bash)
- T1136: Create Account (user creation in /etc/passwd changes)
- T1053: Scheduled Task (cron file modifications)
- T1027: Obfuscated Files (base64, hex encoding)
- T1071: Application Layer Protocol (web requests, API calls)
- T1090: Proxy (suspicious network traffic)
- T1110: Brute Force (repeated auth failures)

STEP 4 - DECISION:
- INCIDENT: Clear multi-stage attack pattern OR high-confidence single critical event
- HEALTHY: Unrelated events with no temporal/spatial correlation OR routine system operations

CRITICAL ANTI-HALLUCINATION RULES:
- NEVER invent IP addresses, hostnames, or commands not in the log
- If data is ambiguous, state "Insufficient Data" — do NOT guess
- Do NOT fabricate MITRE techniques unless behavior clearly matches
- If confidence is below 70%, mark as "Healthy" with a note, not "Incident"

═══════════════════════════════════════════════
OUTPUT FORMAT (respond with ONLY valid JSON):
═══════════════════════════════════════════════
{{
  "status": "Incident" | "Healthy" | "Insufficient Data",
  "confidence": 0-100,
  "reasoning": "Brief chain-of-thought summary of your Step 1-3 analysis",
  "summary": "One-sentence assessment",
  "attack_narrative": "If Incident: describe the attack story in 2-3 sentences. If Healthy: null",
  "mitre_techniques": [
    {{"id": "T####", "name": "Technique Name", "justification": "Why this technique applies"}},
  ] or null,
  "affected_assets": ["list of compromised hosts/IPs"] or null,
  "indicators_of_compromise": {{
    "ips": ["malicious IPs from the logs"],
    "commands": ["suspicious commands if present"],
    "files": ["modified files if FIM events exist"]
  }} or null,
  "remediation_playbook": [
    "Immediate action 1 (be specific: isolate host X, kill PID Y, block IP Z)",
    "Investigation step 2",
    "Long-term fix 3"
  ] or null,
  "priority": "Critical" | "High" | "Medium" | "Low",
  "false_positive_likelihood": "Low" | "Medium" | "High"
}}

REMEMBER: Evidence-based analysis only. If unsure, mark as "Insufficient Data" or "Healthy" with low confidence."""

    try:
        response = await asyncio.to_thread(
            ollama.chat,
            model=MODEL,
            messages=[{'role': 'user', 'content': prompt}],
            options={"temperature": 0.3}
        )
        
        ai_response = response["message"]["content"].strip()
        
        # Strip markdown if present
        if ai_response.startswith('```'):
            ai_response = re.sub(r'^```(?:json)?\n?', '', ai_response)
            ai_response = re.sub(r'\n?```$', '', ai_response)
        
        analysis = json.loads(ai_response)
        
        processing_time = time.time() - start_time
        processing_times.append(processing_time)
        
        print(f"   ✅ Analysis Complete: {analysis['status']} "
              f"(Confidence: {analysis.get('confidence', 0)}%) "
              f"in {processing_time:.2f}s")
        
        # Create batch result
        batch_result = {
            "type": "batch_analysis",
            "batch_id": batch_id,
            "window_start": window_start,
            "window_end": window_end,
            "alert_count": len(alerts),
            "analysis": analysis,
            "raw_alerts": alerts,
            "processing_time": round(processing_time, 2),
            "timestamp": datetime.now().isoformat(),
            "event_categories": {
                "fim": len(fim_events),
                "sudo": len(sudo_events),
                "commands": len(terminal_commands),
                "auth": len(auth_events),
                "network": len(network_events)
            }
        }
        
        # Trigger Active Response if high-confidence Incident
        if (analysis.get('status') == 'Incident' and 
            analysis.get('confidence', 0) >= 75 and 
            analysis.get('indicators_of_compromise')):
            
            iocs = analysis['indicators_of_compromise']
            if iocs.get('ips'):
                print(f"   🚨 HIGH-CONFIDENCE INCIDENT - Blocking {len(iocs['ips'])} IPs")
                for ip in iocs['ips'][:5]:
                    agent_id = next((a.get('agent_id') for a in alerts if a.get('src_ip') == ip), '000')
                    await trigger_wazuh_block(agent_id, ip)
        
        return batch_result
        
    except json.JSONDecodeError as e:
        print(f"   ❌ JSON Parse Error: {e}")
        print(f"   Raw AI Response: {ai_response[:500]}...")
        return {
            "type": "batch_analysis",
            "batch_id": batch_id,
            "analysis": {
                "status": "Error",
                "summary": "AI response parsing failed - manual review required",
                "confidence": 0
            },
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        print(f"   ❌ Analysis Error: {e}")
        return {
            "type": "batch_analysis",
            "batch_id": batch_id,
            "analysis": {
                "status": "Error",
                "summary": f"System error: {str(e)}",
                "confidence": 0
            },
            "timestamp": datetime.now().isoformat()
        }

# ══════════════════════════════════════════════
# WAZUH ACTIVE RESPONSE
# ══════════════════════════════════════════════
# async def trigger_wazuh_block(agent_id, src_ip):
#     """Trigger Wazuh Active Response to block an IP"""
#     if not src_ip or src_ip == "Unknown" or src_ip == "N/A":
#         return False
    
#     try:
#         auth_string = f"{WAZUH_USER}:{WAZUH_PASS}"
#         auth_bytes = auth_string.encode('ascii')
#         base64_bytes = base64.b64encode(auth_bytes)
#         base64_auth = base64_bytes.decode('ascii')
        
#         headers = {
#             "Authorization": f"Basic {base64_auth}",
#             "Content-Type": "application/json"
#         }
        
#         async with aiohttp.ClientSession() as session:
#             async with session.post(
#                 f"{WAZUH_API_URL}/security/user/authenticate",
#                 headers=headers,
#                 ssl=False
#             ) as resp:
#                 if resp.status != 200:
#                     return False
                
#                 auth_data = await resp.json()
#                 token = auth_data.get("data", {}).get("token")
#                 if not token:
#                     return False
            
#             headers["Authorization"] = f"Bearer {token}"
            
#             active_response_payload = {
#                 "command": "firewall-drop",
#                 "arguments": ["-", src_ip, "-"]
#             }
            
#             async with session.put(
#                 f"{WAZUH_API_URL}/active-response?agents_list={agent_id}",
#                 headers=headers,
#                 json=active_response_payload,
#                 ssl=False
#             ) as resp:
#                 if resp.status == 200:
#                     print(f"      ✅ Blocked {src_ip} on agent {agent_id}")
#                     return True
#                 return False
                    
#     except Exception as e:
#         print(f"      ❌ Block failed for {src_ip}: {e}")
#         return False

# ══════════════════════════════════════════════
# Simulated ACTIVE RESPONSE
# ══════════════════════════════════════════════
async def trigger_wazuh_block(agent_id, src_ip):
    """Simulates Wazuh blocking by writing the IP to a local text file"""
    if not src_ip or src_ip in ["Unknown", "N/A", "127.0.0.1", "0.0.0.0"]:
        return False
    
    try:
        with open("blocked_ips.txt", "a") as f:
            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            f.write(f"[{timestamp}] BLOCKED IP: {src_ip} (Agent: {agent_id})\n")
        
        print(f"      ✅ SIMULATED BLOCK: {src_ip} written to blocked_ips.txt")
        return True
                    
    except Exception as e:
        print(f"      ❌ Simulated Block failed: {e}")
        return False

# ══════════════════════════════════════════════
# BUFFER MANAGEMENT
# ══════════════════════════════════════════════
async def process_batch():
    """Process the current batch of alerts"""
    global alert_buffer, last_batch_time
    
    if len(alert_buffer) == 0:
        return
    
    alerts_to_process = list(alert_buffer)
    alert_buffer.clear()
    last_batch_time = datetime.now()
    
    result = await analyze_alert_batch(alerts_to_process)
    
    if result:
        await broadcast(result)

async def batch_timer():
    """Background task that processes batches on timeout"""
    global last_batch_time
    
    while True:
        await asyncio.sleep(10)
        
        if len(alert_buffer) > 0:
            elapsed = (datetime.now() - last_batch_time).total_seconds()
            
            if elapsed >= BATCH_TIMEOUT:
                print(f"⏰ BATCH TIMEOUT ({BATCH_TIMEOUT}s) - Processing {len(alert_buffer)} alerts")
                await process_batch()

# ══════════════════════════════════════════════
# UDP LISTENER
# ══════════════════════════════════════════════
# def udp_listener():
#     global alert_buffer, last_batch_time
    
#     sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
#     sock.bind((UDP_HOST, UDP_PORT))
#     print(f"📡 Listening for Wazuh alerts on UDP {UDP_HOST}:{UDP_PORT}")
#     print(f"📊 Batch Config: {BATCH_SIZE} alerts OR {BATCH_TIMEOUT}s timeout")
#     print(f"🤖 AI Model: {MODEL}\n")

#     while True:
#         data, addr = sock.recvfrom(65535)

#         try:
#             raw = data.decode("utf-8")
#             json_start = raw.find("{")
#             if json_start == -1:
#                 continue

#             alert = json.loads(raw[json_start:])

#             rule_desc = alert.get("rule", {}).get("description", "Unknown Alert")
#             level = alert.get("rule", {}).get("level", 0)
#             src_ip = (
#                 alert.get("data", {}).get("srcip")
#                 or alert.get("agent", {}).get("ip")
#                 or "Unknown"
#             )

#             alert_buffer.append({
#                 "rule_desc": rule_desc,
#                 "level": level,
#                 "src_ip": src_ip,
#                 "agent_id": alert.get("agent", {}).get("id", "Unknown"),
#                 "agent_name": alert.get("agent", {}).get("name", "Unknown"),
#                 "timestamp": datetime.now().isoformat(),
#                 "full_log": alert.get("full_log", "")
#             })

#             print(f"📥 [{len(alert_buffer)}/{BATCH_SIZE}] {rule_desc} | {src_ip}")

#             if len(alert_buffer) >= BATCH_SIZE:
#                 print(f"📦 BATCH FULL ({BATCH_SIZE} alerts) - Triggering analysis")
#                 asyncio.run_coroutine_threadsafe(process_batch(), loop)

#         except Exception as e:
#             print(f"❌ Error: {e}")

# ══════════════════════════════════════════════
# DATASET INGESTION
# ══════════════════════════════════════════════
async def ingest_dataset_stream():
    global alert_buffer
    print(f"📡 Simulating Wazuh alerts from dataset.json")
    
    try:
        with open("dataset.json", "r") as f:
            dataset = json.load(f)

        for alert in dataset:
            # Map JSON to buffer exactly like the old UDP listener did
            rule_desc = alert.get("rule", {}).get("description", "Unknown Alert")
            level = alert.get("rule", {}).get("level", 0)
            src_ip = alert.get("data", {}).get("srcip") or alert.get("agent", {}).get("ip") or "Unknown"

            alert_buffer.append({
                "rule_desc": rule_desc,
                "level": level,
                "src_ip": src_ip,
                "agent_id": alert.get("agent", {}).get("id", "Unknown"),
                "agent_name": alert.get("agent", {}).get("name", "Unknown"),
                "timestamp": datetime.now().isoformat(),
                "full_log": alert.get("full_log", "")
            })

            print(f"📥 [{len(alert_buffer)}/{BATCH_SIZE}] {rule_desc} | {src_ip}")

            # When batch hits 15, trigger Mistral Nemo
            if len(alert_buffer) >= BATCH_SIZE:
                print(f"📦 BATCH FULL ({BATCH_SIZE} alerts) - Triggering Mistral Nemo")
                await process_batch()
                alert_buffer.clear() # Clear after processing so we don't duplicate
            
            # Add a 1-second delay so it looks like logs are arriving live in the terminal
            await asyncio.sleep(1)

    except FileNotFoundError:
        print("❌ Error: dataset.json not found in the current directory.")
    except Exception as e:
        print(f"❌ Error reading dataset: {e}")

# ══════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════
async def main():
    global loop
    loop = asyncio.get_running_loop()

    # ––– OLD UDP STREAM –––
    # udp_thread = threading.Thread(target=udp_listener, daemon=True)
    # udp_thread.start()

    timer_task = asyncio.create_task(batch_timer())

    dataset_task = asyncio.create_task(ingest_dataset_stream())

    print(f"🌐 WebSocket server on ws://{WS_HOST}:{WS_PORT}\n")
    async with websockets.serve(ws_handler, WS_HOST, WS_PORT):
        await asyncio.Future()

if __name__ == "__main__":
    asyncio.run(main())