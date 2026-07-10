# AI SOC Analyst

**An autonomous tier-1 SOC analyst that runs entirely on local infrastructure** — Wazuh security alerts are triaged in real time by a locally-hosted LLM (llama3 via Ollama) and streamed to a live analyst console. No cloud APIs, no alert data leaving the machine.

![Python](https://img.shields.io/badge/Python-asyncio-3776AB?logo=python&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Ollama](https://img.shields.io/badge/LLM-llama3%20via%20Ollama-black)
![Tailwind](https://img.shields.io/badge/Tailwind-3-38BDF8?logo=tailwindcss&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

![Live dashboard — alerts streaming in with AI verdicts](docs/dashboard.png)

## Why this exists

SOC teams drown in alerts; tier-1 triage is repetitive, latency-sensitive, and mostly pattern recognition — exactly what an LLM is good at, and exactly the data you don't want to ship to a third-party API. This project (built as my MSc dissertation) explores whether a fully-local LLM can perform credible first-pass triage: classify the event, assess risk, recommend response steps, and map it to MITRE ATT&CK — in seconds, on commodity hardware.

## Engineering highlights

- **Two-phase streaming.** LLM inference takes ~7–8 s; an analyst console can't freeze for that. Alerts are broadcast to the UI the instant they arrive (`analysis_status: "analyzing"`), and the verdict streams in as a second message matched by alert id. The console always feels live.
- **Schema-constrained LLM output.** Ollama is called with a JSON schema (`format=`), so the model is *forced* to return a machine-readable verdict — `verdict`, `summary`, `risk`, `false_positive_likelihood`, `recommended_actions`, `mitre_techniques` — instead of free text that a UI can't act on. A parse-failure fallback degrades gracefully.
- **Pure-asyncio backend.** A single event loop runs the UDP listener (`DatagramProtocol`), a worker queue for LLM calls, and the WebSocket fan-out — no threads, no locks. Slow inference never blocks alert ingestion.
- **Resilient by design.** The dashboard auto-reconnects with exponential backoff; the bridge replays recent alert history to late-joining clients, so a page refresh mid-incident loses nothing.
- **Single source of truth.** Severity buckets and block decisions are computed once, server-side. The frontend renders state; it never re-derives security logic.
- **Simulated automated response.** Source IPs at Wazuh level ≥ 6 are auto-"blocked" (append-only blocklist file), deduplicated per session — and never when the source is the monitored host itself (a rootkit alert shouldn't firewall your own server).
- **Prompt engineering with severity calibration.** The prompt binds the model's language to the Wazuh severity scale — low-level events may not be described as "suspicious", high-severity verdicts may not hedge — and tells the model what response actions have *already* been taken so it doesn't recommend them.

## Architecture

```mermaid
flowchart LR
    W[Wazuh manager<br/>or send_alerts.py simulator] -- "UDP :5140<br/>alert JSON" --> B

    subgraph B [Python bridge — single asyncio loop]
        direction TB
        U[UDP listener] --> H[normalize + severity<br/>+ simulated IP block]
        H --> Q[LLM worker queue]
        Q --> O[Ollama · llama3<br/>JSON-schema output]
    end

    B -- "WS :8765 — phase 1: alert (instant)" --> D[React dashboard]
    B -- "WS :8765 — phase 2: AI verdict" --> D
```

The verdict panel an analyst sees per alert:

![Expanded AI verdict — summary, risk, response, MITRE ATT&CK](docs/verdict-panel.png)

## Quickstart

**1. Ollama** — install from [ollama.com](https://ollama.com), then:

```bash
ollama pull llama3
```

Any `llama3:*` tag works — the bridge resolves the installed quantization automatically.

**2. Bridge:**

```bash
pip install ollama websockets
cd "Backend script"
python3 SOC-py-backend.py
```

**3. Dashboard:**

```bash
npm install
npm run dev
```

Open the dev URL and press **Connect** (defaults to `localhost:8765`).

**4. Alerts** — point Wazuh's syslog output at UDP `5140`, or replay the 20 bundled sample alerts:

```bash
cd "Backend script"
python3 send_alerts.py                      # full range, 3s apart
python3 send_alerts.py --delay 1 --shuffle  # faster, random order
python3 send_alerts.py --count 5 --loop     # subset on repeat
```

## WebSocket protocol

| Message | Payload | Purpose |
| --- | --- | --- |
| `hello` | `{ model, block_level, min_level }` | handshake — UI learns the bridge config |
| `history` | `{ alerts: [record…] }` | replay of recent alerts on connect |
| `alert` | `{ alert: record }` | phase 1 — instant, `analysis_status: "analyzing"` |
| `analysis` | `{ id, status, analysis, analysis_ms }` | phase 2 — the LLM verdict, matched by id |

Bridge configuration is environment-driven: `SOC_UDP_PORT` (5140), `SOC_WS_PORT` (8765), `SOC_MODEL` (llama3), `SOC_MIN_LEVEL` (1), `SOC_BLOCK_LEVEL` (6), `SOC_HISTORY_SIZE` (200), `SOC_LLM_WORKERS` (1).

## Honest evaluation notes

Measured on an 8B quantized llama3 (`q4_K_M`) on a consumer Mac:

- **Triage latency:** ~7–8 s per alert end-to-end (the dashboard tracks a live average).
- **Verdict quality:** severity-appropriate and actionable for common event classes (brute force, SQLi, XSS, exfiltration). Verdicts skew conservative — an 8B model escalates more readily than a human tier-2 analyst would.
- **Known failure mode:** MITRE technique *names* are occasionally mislabeled (e.g., tagging XSS with "T1059 — Command and Control"). Structured output constrains the format, not the knowledge — a good argument for pairing the LLM with a lookup table in production.

## Roadmap

- Alert correlation — feed the LLM related recent alerts from the same source for multi-stage attack detection
- Real response integration (firewall API instead of the simulated blocklist)
- Side-by-side model benchmarking (llama3 vs mistral-nemo) with a labeled verdict set
- Analyst feedback loop — thumbs-up/down on verdicts to build an evaluation dataset

## License

MIT

---

*Built as an MSc project exploring LLM-assisted security operations. The stack: Python asyncio · Ollama · React 19 · Vite · Tailwind. Sample alerts follow the Wazuh alert format; all IPs and hosts are synthetic.*
