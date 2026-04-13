import json
import asyncio
import ollama
import websockets
import re
import time
from datetime import datetime

# ══════════════════════════════════════════════
# CONFIGURATION - SIMULATION MODE
# ══════════════════════════════════════════════
WS_HOST = "0.0.0.0"
WS_PORT = 8765
MODEL = "mistral-nemo"
DATASET_FILE = "dataset.json"
BLOCKED_IPS_FILE = "blocked_ips.txt"

# Global State
connected_clients = set()
processing_times = []

# ══════════════════════════════════════════════
# WEBSOCKET SERVER
# ══════════════════════════════════════════════
async def ws_handler(websocket):
    print(f"  UI connected from {websocket.remote_address}")
    connected_clients.add(websocket)
    try:
        # Keep connection alive indefinitely
        await websocket.wait_closed()
    finally:
        connected_clients.discard(websocket)
        print("  UI disconnected")

async def broadcast(payload: dict):
    """Send data to all connected WebSocket clients"""
    if not connected_clients:
        print("  No connected clients to broadcast to")
        return
    
    msg = json.dumps(payload)
    disconnected = set()
    
    for client in connected_clients:
        try:
            await client.send(msg)
            print(f"   Sent to {client.remote_address}")
        except websockets.exceptions.ConnectionClosed:
            disconnected.add(client)
            print(f"    Client {client.remote_address} disconnected")
    
    # Clean up disconnected clients
    for client in disconnected:
        connected_clients.discard(client)

# ══════════════════════════════════════════════
# SIMULATED IP BLOCKING (File-Based)
# ══════════════════════════════════════════════
def block_ip_to_file(agent_id, src_ip):
    """
    Simulated blocking: Write IP to blocked_ips.txt instead of Wazuh API
    """
    if not src_ip or src_ip == "Unknown" or src_ip == "N/A":
        print(f"       Skipping invalid IP: {src_ip}")
        return False
    
    try:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        with open(BLOCKED_IPS_FILE, "a") as f:
            f.write(f"{timestamp} | Agent: {agent_id} | IP: {src_ip} | Status: BLOCKED\n")
        
        print(f"      IP {src_ip} blocked (logged to {BLOCKED_IPS_FILE})")
        return True
        
    except Exception as e:
        print(f"      Failed to log blocked IP {src_ip}: {e}")
        return False

# ══════════════════════════════════════════════
# MISTRAL NEMO ANALYSIS (Non-Blocking)
# ══════════════════════════════════════════════
async def analyze_alerts(alerts):
    """
    Enhanced analysis with IP blocking decision.
    Uses asyncio.to_thread to prevent WebSocket freezing during LLM inference.
    """
    start_time = time.time()
    
    batch_id = f"BATCH-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    
    # Extract timestamps safely
    window_start = alerts[0].get('timestamp', 'Unknown') if len(alerts) > 0 else 'Unknown'
    window_end = alerts[-1].get('timestamp', 'Unknown') if len(alerts) > 0 else 'Unknown'
    
    print(f"\n🔬 ANALYZING {batch_id} ({len(alerts)} alerts)")

    try:
        with open ("business_context.txt", "r") as f:
            business_context = f.read()
    except FileNotFoundError:
        business_context = "No business conetxt file was found"
    
    # ── Categorize events ──
    fim_events = []
    sudo_events = []
    terminal_commands = []
    auth_events = []
    
    alert_details = []
    
    for i, alert in enumerate(alerts, 1):
        # Safely extract nested fields with defaults
        rule = alert.get('rule', {})
        level = rule.get('level', 0)
        desc = rule.get('description', 'Unknown')
        groups = rule.get('groups', [])
        
        agent = alert.get('agent', {})
        agent_name = agent.get('name', 'Unknown')
        
        data = alert.get('data', {})
        src_ip = data.get('srcip', 'N/A')
        command = data.get('command', 'N/A')
        
        timestamp = alert.get('timestamp', 'N/A')
        
        # Categorize events by type
        desc_lower = desc.lower()
        if 'syscheck' in groups or 'integrity' in desc_lower or 'file' in desc_lower:
            fim_events.append(f"  • {desc} on {agent_name}")
        
        if 'sudo' in groups or 'sudo' in desc_lower:
            sudo_events.append(f"  • {desc} on {agent_name}")
        
        if 'command' in desc_lower or command != 'N/A':
            terminal_commands.append(f"  • {desc}")
        
        if 'authentication' in ' '.join(groups) or 'auth' in desc_lower:
            auth_events.append(f"  • {desc} | IP {src_ip}")
        
        # Build detailed alert log
        alert_details.append(
            f"[{i}] Time: {timestamp} | Severity: {level}/15 | Agent: {agent_name}\n"
            f"    Rule ID: {rule.get('id', '?')} | Groups: {', '.join(groups)}\n"
            f"    Description: {desc}\n"
            f"    Source IP: {src_ip} | Command: {command}"
        )
    
    alert_text = "\n\n".join(alert_details)
    
    # Build category summary
    category_summary = "EVENT CATEGORIZATION:\n"
    if fim_events:
        category_summary += f"\n File Integrity ({len(fim_events)} events):\n" + "\n".join(fim_events)
    if sudo_events:
        category_summary += f"\n\n Privilege Escalation ({len(sudo_events)} events):\n" + "\n".join(sudo_events)
    if terminal_commands:
        category_summary += f"\n\n Commands ({len(terminal_commands)} events):\n" + "\n".join(terminal_commands)
    if auth_events:
        category_summary += f"\n\n Authentication ({len(auth_events)} events):\n" + "\n".join(auth_events)
    
    # ── Enhanced Mistral Nemo Prompt ──
    prompt = f"""You are an elite Tier-3 SOC Analyst and Lead Incident Responder. Your objective is to process raw security telemetry and produce a comprehensive, business aware forensic report.

================================================
BUSINESS CONTEXT
================================================

{business_context}

================================================
TIME WINDOW: {window_start} → {window_end}
TOTAL EVENTS: {len(alerts)}
================================================

{category_summary}

================================================
DETAILED EVENT LOG:
================================================
{alert_text}

================================================
ANALYSIS FRAMEWORK (Chain-of-Thought):
================================================

STEP 1 - FACTS EXTRACTION:
- What IPs are involved?
- What systems/agents are affected?
- Outline the exact sequence. Who logged in, from where, and to what machine?
- Distinguish between EXTERNAL origin attackers and INTERNAL pivot points.
- Are there FIM changes AND sudo commands on the same host within minutes?

STEP 2 - PATTERN RECOGNITION:
- Conclude the attacker's intent. What were they trying to achieve with each specific command?
- Attack chain progression: Recon → Initial Access → Privilege Escalation → Persistence → Defense Evasion?
- FIM + Command correlation (e.g., cron file created + sudo touch command = persistence attempt)
- Lateral movement (same source IP moving across multiple hosts)
- Credential theft attempts (accessing /root/.ssh/id_rsa, /etc/shadow, etc.)
- Log deletion or tampering (defense evasion)

STEP 3 - MITRE ATT&CK MAPPING:
Map observed behaviors to MITRE techniques:
- Search your internal knowledge base for MITRE ATT&CK Entreprise matrix
- Map the observed behaviors to the most PERCISE Sub-Technique available.
- DO NOT restrict yourself to common techniques, for example If a command matches "Indicator Removal on Host", explicitly cite T1070. Provide the ID, the official Name, and your justification.

STEP 4 - IP BLOCKING DECISION:
**CRITICAL CRITERIA**:
- Block if: Clear multi-stage attack pattern + external IP + confidence >80%
- ONLY block the ORIGINAL external attacker IP
- NEVER block internal pivot IPs
- Block if: Credential theft OR log deletion OR dangerous file permission changes
- Do NOT block: If confidence <70% or insufficient evidence
- Provide clear rationale for blocking decision

================================================
EXAMPLE OF A PERFECT, NON-HALLUCINATED RESPONSE:
(Use this exact tone, precision, and backtick formatting. Do NOT copy this data, only the style).
================================================
{{
  "status": "Incident",
  "confidence": 95,
  "attack_summary": "An external attacker breached the DMZ web server and executed commands as the www-data user. They performed initial reconnaissance and attempted to access system account information, indicating intent for privilege escalation.",
  "investigation_guide": [
    "Blast Radius: Check for other compromised web nodes. Query to run: `grep '198.51.100.22' /var/log/nginx/access.log`",
    "Hunt Query: Look for reverse shell execution. Query to run: `grep 'www-data' /var/log/auth.log | grep 'bash -i'`",
    "Next Steps: The attacker will likely attempt to download privilege escalation scripts (e.g., LinPEAS) or dump the shadow file."
  ],
  "mitre_techniques": [
    {{"id": "T1059.004", "name": "Command and Scripting Interpreter: Unix Shell", "justification": "Executed bash commands like whoami and cat."}}
  ],
  "affected_assets": ["MSc-Web-Node"],
  "indicators_of_compromise": {{
    "ips": ["198.51.100.22"],
    "commands": ["/usr/bin/whoami", "/usr/bin/cat /etc/passwd"],
    "files": ["/etc/passwd (Read access attempted)"]
  }},
  "blocking_rationale": "198.51.100.22 is an external IP actively executing reconnaissance commands post-exploitation. Immediate perimeter block is required.",
  "remediation_playbook": [
    "Immediate Action: Terminate active sessions for the compromised web user. Command: `sudo pkill -u www-data`",
    "Long-Term Fix: Restrict read permissions on sensitive files. Command: `sudo chmod 644 /etc/passwd`"
  ],
  "priority": "High",
  "false_positive_likelihood": "Low"
}}

================================================
OUTPUT FORMAT respond with ONLY valid JSON:
================================================
{{
  "status": "Incident" | "Healthy" | "Insufficient Data",
  "confidence": 0-100,
  "incident_title": "A breif 1 sentence summary of the attack"
  "attack_summary": "A comprehensive detailed explanation of the attack sequence, explicitly highlighting the entry point, lateral movement, the attacker's intent, and the ultimate business impact.",
  "investigation_guide": [
    "Blast Radius: [Explain the scope]. Query to run: [Generate the exact SIEM or grep query needed to find this]",
    "Hunt Query: [Explain what to look for]. Query to run: [Generate the exact bash or log analysis command needed]",
    "Next Steps: [Predict the attacker's next move and intent based on MITRE]."
  ] or null,
  "mitre_techniques": [
    {{"id": "T####", "name": "Technique Name", "justification": "Why this technique applies to observed events"}}
  ] or null,
  "affected_assets": ["list of compromised agent names"] or null,
  "indicators_of_compromise": {{
    "ips": ["list ONLY malicious IPs that should be blocked"],
    "commands": ["ALL suspicious commands executed"],
    "files": ["ALL modified or accessed sensitive files"]
  }} or null,
  "blocking_rationale": "Explain your decision to block (or not block) specific IPs",
  "remediation_playbook": [
    "Immediate Action: [Explain the specific containment action]. Command: [Generate the exact, context-aware bash command to execute this action]",
    "Long-Term Fix: [Explain the specific security control]. Command: [Generate the exact configuration command needed]"
  ] or null,
  "priority": "Critical" | "High" | "Medium" | "Low",
  "false_positive_likelihood": "Low" | "Medium" | "High"
}}

ANTI-HALLUCINATION RULES:
- Only list IPs that appear in the logs
- Only list files that were mentioned in FIM events
- Only list commands that were actually executed
- If data is ambiguous, state "Insufficient Data"
- Only include IPs in "ips" array if confidence >80%"""

    try:
        print("   Sending to Mistral Nemo (non-blocking)...")
        
        # CRITICAL FIX: Use asyncio.to_thread to prevent event loop blocking
        response = await asyncio.to_thread(
            ollama.chat,
            model=MODEL,
            messages=[{'role': 'user', 'content': prompt}],
            format= 'json',
            options={
                "temperature": 0.0,
                "top_p": 0.1,
                "num_ctx": 8192
                }
        )
        
        ai_response = response["message"]["content"].strip()
        
        print("   Received AI response, parsing...")
        
        # Clean markdown code blocks
        if ai_response.startswith('```'):
            ai_response = re.sub(r'^```(?:json)?\n?', '', ai_response)
            ai_response = re.sub(r'\n?```$', '', ai_response)
        
        analysis = json.loads(ai_response)
        
        processing_time = time.time() - start_time
        processing_times.append(processing_time)
        
        print(f"   Analysis Complete: {analysis['status']} "
              f"(Confidence: {analysis.get('confidence', 0)}%) "
              f"in {processing_time:.2f}s")
        
        # ── Auto-block IPs based on AI decision ──
        if (analysis.get('status') == 'Incident' and 
            analysis.get('confidence', 0) >= 80 and 
            analysis.get('indicators_of_compromise')):
            
            iocs = analysis['indicators_of_compromise']
            if iocs.get('ips'):
                print(f"\n   AI RECOMMENDS BLOCKING {len(iocs['ips'])} IP(s)")
                print(f"   Rationale: {analysis.get('blocking_rationale', 'Not provided')}")
                
                for ip in iocs['ips']:
                    # Find agent from alerts
                    agent_id = next(
                        (a.get('agent', {}).get('id', '000') 
                         for a in alerts if a.get('data', {}).get('srcip') == ip),
                        '000'
                    )
                    block_ip_to_file(agent_id, ip)
        
        # Build final result payload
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
                "auth": len(auth_events)
            }
        }
        
        return batch_result
        
    except json.JSONDecodeError as e:
        print(f"   JSON Parse Error: {e}")
        print(f"   Raw AI response (first 500 chars):\n{ai_response[:500]}...")
        
        return {
            "type": "batch_analysis",
            "batch_id": batch_id,
            "analysis": {
                "status": "Error",
                "summary": "AI response parsing failed - invalid JSON format",
                "confidence": 0,
                "reasoning": "The LLM returned malformed JSON. Manual review required."
            },
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        print(f"   Analysis Error: {e}")
        import traceback
        traceback.print_exc()
        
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
# DATASET LOADER & PROCESSOR
# ══════════════════════════════════════════════
async def process_dataset():
    """Load dataset.json and analyze with Mistral Nemo"""
    try:
        with open(DATASET_FILE, 'r') as f:
            alerts = json.load(f)
        
        print(f"\n Loaded {len(alerts)} alerts from {DATASET_FILE}")
        
        # Analyze
        result = await analyze_alerts(alerts)
        
        if result:
            print(f"\n Broadcasting analysis to {len(connected_clients)} client(s)...")
            await broadcast(result)
            print(" Broadcast complete\n")
        else:
            print(" Analysis failed, nothing to broadcast\n")
        
    except FileNotFoundError:
        print(f"\n ERROR: Dataset file '{DATASET_FILE}' not found!")
        print("   Please ensure dataset.json exists in the same directory.\n")
        
    except json.JSONDecodeError as e:
        print(f"\n ERROR: Invalid JSON in {DATASET_FILE}")
        print(f"   Details: {e}\n")
        
    except Exception as e:
        print(f"\n ERROR: Failed to process dataset")
        print(f"   Details: {e}\n")
        import traceback
        traceback.print_exc()

# ══════════════════════════════════════════════
# MAIN EXECUTION
# ══════════════════════════════════════════════
async def main():
    """Main entry point - starts WebSocket server and processes dataset"""
    
    print("\n" + "="*60)
    print("  SOC ANALYST - SIMULATION MODE")
    print("="*60)
    print(f"AI Model: {MODEL}")
    print(f"Dataset: {DATASET_FILE}")
    print(f"Blocked IPs Log: {BLOCKED_IPS_FILE}")
    print(f"WebSocket: ws://{WS_HOST}:{WS_PORT}")
    print("="*60 + "\n")
    
    # Start WebSocket server
    async with websockets.serve(ws_handler, WS_HOST, WS_PORT):
        print("WebSocket server running")
        print("Waiting for React UI to connect...\n")
        
        # Wait for at least one client
        while len(connected_clients) == 0:
            await asyncio.sleep(0.5)
        
        print(f" UI Connected! Starting analysis in 2 seconds...\n")
        await asyncio.sleep(2)  # Give UI time to initialize
        
        # Process the dataset
        await process_dataset()
        
        print("="*60)
        print("ANALYSIS COMPLETE")
        print("="*60)
        print("Server remains active for UI interactions")
        print("   Press Ctrl+C to stop the server")
        print("="*60 + "\n")
        
        # Keep server alive indefinitely
        try:
            await asyncio.Future()  # Run forever
        except asyncio.CancelledError:
            print("\n Server shutting down...")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n\n Server stopped by user (Ctrl+C)\n")