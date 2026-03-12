import { useState, useEffect, useRef } from "react";
import { Shield, AlertTriangle, CheckCircle, Wifi, WifiOff, GlobeX, Clock, OctagonAlert, BrainCircuit, XCircle, ArrowLeft } from "lucide-react";


//  CONFIG — point this at your Python bridge

const DEFAULT_HOST = "localhost";
const DEFAULT_PORT = "8765";          // must match WS_PORT in your Python script
const BLOCK_THRESHOLD = 6;           // Wazuh level >= this → marked as blocked

// ── Severity helpers ──────────────────────────
const SEV_MAP = {
  critical: { min: 12, pulse: "bg-red-400",    card: "bg-red-900/20 border-red-500/40",    badge: "bg-red-900/50 text-red-300 border-red-500/50",    label: "text-red-400"    },
  high:     { min: 9,  pulse: "bg-orange-400",  card: "bg-orange-900/20 border-orange-500/40", badge: "bg-orange-900/50 text-orange-300 border-orange-500/50", label: "text-orange-400" },
  medium:   { min: 6,  pulse: "bg-yellow-400",  card: "bg-yellow-900/20 border-yellow-500/40", badge: "bg-yellow-900/50 text-yellow-300 border-yellow-500/50", label: "text-yellow-400" },
  low:      { min: 0,  pulse: "bg-blue-400",    card: "bg-blue-900/20 border-blue-500/40",    badge: "bg-blue-900/50 text-blue-300 border-blue-500/50",    label: "text-blue-400"   },
};
const getSev  = l => l >= 12 ? "critical" : l >= 9 ? "high" : l >= 6 ? "medium" : "low";
const timeAgo = ts => { const d = Math.floor((Date.now()-ts)/1000); return d<60?`${d}s ago`:d<3600?`${Math.floor(d/60)}m ago`:`${Math.floor(d/3600)}h ago`; };

export default function SOCDashboard() {
  const [host, setHost]         = useState(DEFAULT_HOST);
  const [port, setPort]         = useState(DEFAULT_PORT);
  const [connected, setConnected] = useState(false);
  const [alerts, setAlerts]     = useState([]);
  const [expanded, setExpanded] = useState(null);
  const [filter, setFilter]     = useState("all");
  const [wsError, setWsError]   = useState("");
  const wsRef = useRef(null);
  const [view, setView] = useState("dashboard");

  // ── Stats ──
  const stats = {
    total:    alerts.length,
    critical: alerts.filter(a => getSev(a.level) === "critical").length,
    high:     alerts.filter(a => getSev(a.level) === "high").length,
    blocked:  alerts.filter(a => a.level >= BLOCK_THRESHOLD).length,
  };

  const blockedIPs = alerts
  .filter(a => a.blocked)
  .reduce((acc, alert) => {
    const existing = acc.find(item => item.ip === alert.src_ip);
    if (existing) {
      existing.count++;
      existing.lastSeen = Math.max(existing.lastSeen, alert.timestamp);
      if (alert.level > existing.maxLevel) {
        existing.maxLevel = alert.level;
        existing.reason = alert.rule_desc;
        existing.action = alert.action_taken; 
      }
    } else {
      acc.push({
        ip: alert.src_ip,
        reason: alert.rule_desc,
        level: alert.level,
        maxLevel: alert.level,
        timestamp: alert.timestamp,
        lastSeen: alert.timestamp,
        count: 1,
        action: alert.action_taken,
      });
    }
    return acc;
  }, [])
  .sort((a, b) => b.lastSeen - a.lastSeen);

  const filtered = filter === "all" ? alerts : alerts.filter(a => getSev(a.level) === filter);

  // ── Incoming alert handler ──
  function handleIncoming(data) {
    setAlerts(prev => [{
      id:           Date.now() + Math.random(),
      rule_desc:    data.rule_desc   ?? "Unknown Alert",
      level:        data.level       ?? 0,
      src_ip:       data.src_ip      ?? "Unknown",
      ai_response:  data.ai_response ?? "No AI response received.",
      action_taken: data.action_taken ?? null, 
      agent_id:     data.agent_id    ?? "Unknown",  
      agent_name:   data.agent_name  ?? "Unknown",
      timestamp:    Date.now(),
      blocked:      (data.level ?? 0) >= BLOCK_THRESHOLD,
    }, ...prev]);
  }

  // ── WebSocket connect/disconnect ──
  function connect() {
    setWsError("");
    try {
      const ws = new WebSocket(`ws://${host}:${port}`);
      wsRef.current = ws;

      ws.onopen = () => setConnected(true);

      ws.onmessage = (e) => {
        try { handleIncoming(JSON.parse(e.data)); }
        catch { setWsError("Received malformed JSON from server."); }
      };

      ws.onerror = () => setWsError(`Could not connect to ws://${host}:${port} — is the Python bridge running?`);

      ws.onclose = () => {
        setConnected(false);
        wsRef.current = null;
      };
    } catch (err) {
      setWsError(`WebSocket error: ${err.message}`);
    }
  }

  function disconnect() {
    wsRef.current?.close();
    setConnected(false);
  }

  useEffect(() => () => wsRef.current?.close(), []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-4" style={{ fontFamily: "'Rajdhani', sans-serif" }}>
      <div className="max-w-6xl mx-auto space-y-5">

        {/* ── Header ── */}
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            {view === "blocked" && (
              <button onClick={() => setView("dashboard")} className="p-2 hover:bg-slate-800 rounded-lg transition-colors">
                <ArrowLeft className="w-6 h-6 text-slate-400" />
              </button>
            )}
            <div className="p-2 bg-blue-600 rounded-lg"><Shield className="w-7 h-7 text-white" /></div>
            <div>
              <h1 className="text-2xl font-bold text-white">
                {view === "dashboard" ? "SOC Agent Dashboard" : "Blocked IP Addresses"}
              </h1>
              <p className="text-slate-400 text-sm">Real-time threat analysis</p>
            </div>
          </div>
          <div className={`flex items-center gap-2 px-3 py-1.5 rounded-full text-sm font-medium border ${connected ? "bg-green-900/30 text-green-400 border-green-600/40" : "bg-slate-800 text-slate-400 border-slate-700"}`}>
            {connected ? <Wifi className="w-4 h-4" /> : <WifiOff className="w-4 h-4" />}
            {connected ? "Live" : "Disconnected"}
          </div>
        </div>

        {view === "dashboard" ? (
          <>
        {/* ── Connection Bar ── */}
        <div className="bg-gray-900 rounded-xl p-4 border border-gray-800">
          <div className="flex flex-wrap gap-3 items-end">
            <div>
              <label className="block text-sm text-slate-300 mb-1">Host</label>
              <input value={host} onChange={e => setHost(e.target.value)} disabled={connected}
                className="bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white w-44 focus:outline-none focus:ring-2 focus:ring-blue-500 disabled:opacity-50" />
            </div>
            <div>
              <label className="block text-sm text-slate-300 mb-1">Port</label>
              <input value={port} onChange={e => setPort(e.target.value)} disabled={connected}
                className="bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-sm text-white w-24 focus:outline-none focus:ring-2 focus:ring-blue-500 disabled:opacity-50" />
            </div>
            <button onClick={connected ? disconnect : connect}
              className={`px-5 py-2 rounded-lg text-sm font-semibold transition-colors ${connected ? "bg-red-700 hover:bg-red-600 text-white" : "bg-blue-600 hover:bg-blue-500 text-white"}`}>
              {connected ? "Disconnect" : "Connect"}
            </button>
          </div>
          {wsError && (
            <p className="mt-3 text-xs text-red-400 bg-red-900/20 border border-red-800/40 rounded-lg px-3 py-2">{wsError}</p>
          )}
        </div>

        {/* ── Stats ── */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {[
            { label: "Alerts Received", value: stats.total,    icon: <OctagonAlert className="w-5 h-5" />,       color: "text-blue-500"   },
            { label: "Critical",         value: stats.critical, icon: <AlertTriangle className="w-5 h-5" />,  color: "text-red-500"    },
            { label: "High Severity",    value: stats.high,     icon: <AlertTriangle className="w-5 h-5" />,  color: "text-orange-500" },
            { label: "IPs Blocked",      value: stats.blocked,  icon: <CheckCircle className="w-5 h-5" />,    color: "text-green-500", onClick: () => setView("blocked") },
          ].map((s, i) => (
            <div key={i} 
              className={`bg-slate-900 rounded-xl p-4 border border-slate-800 ${s.onClick ? 'cursor-pointer hover:border-slate-700 transition-colors' : ''}`}
                  onClick={s.onClick}>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs text-slate-400">{s.label}</span>
                    <span className={s.color}>{s.icon}</span>
                  </div>
                  <p className={`text-3xl font-bold ${s.color}`}>{s.value}</p>
            </div>
          ))}
        </div>

        {/* ── Filter Tabs ── */}
        <div className="flex gap-2 flex-wrap">
          {["all","critical","high","medium","low"].map(f => (
            <button key={f} onClick={() => setFilter(f)}
              className={`px-4 py-1.5 rounded-full text-sm font-medium capitalize transition-colors border ${filter === f ? "bg-blue-600 border-blue-500 text-white" : "bg-slate-900 border-slate-700 text-slate-400 hover:text-white"}`}>
              {f}
            </button>
          ))}
        </div>

        {/* ── Alert Feed ── */}
        <div className="space-y-3">
          {filtered.length === 0 && (
            <div className="bg-slate-900 rounded-xl p-12 border border-slate-800 text-center">
              <GlobeX className="w-14 h-14 text-slate-600 mx-auto mb-3" />
              <p className="text-slate-400 font-medium">
                {connected ? "Waiting for Wazuh alerts…" : "Connect to start receiving alerts"}
              </p>
            </div>
          )}
          {filtered.map(alert => {
            const sev = getSev(alert.level);
            const sc  = SEV_MAP[sev];
            const isOpen = expanded === alert.id;
            return (
              <div key={alert.id} className={`rounded-xl border transition-all ${sc.card}`}>
                <button className="w-full text-left p-4 flex items-start gap-4" onClick={() => setExpanded(isOpen ? null : alert.id)}>
                  <div className={`mt-1.5 w-2 h-2 rounded-full flex-shrink-0 ${sc.pulse} animate-pulse`} />
                  <div className="flex-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 mb-1">
                      <span className="font-mono text-sm font-bold text-white" style={{ fontFamily: "'JetBrains Mono', monospace" }}>{alert.src_ip}</span>
                      <span className={`px-2 py-0.5 rounded-full text-xs font-semibold border uppercase ${sc.badge}`} style={{ fontFamily: "'JetBrains Mono', monospace" }}>{sev}</span>
                      <span className="text-xs text-slate-500" style={{ fontFamily: "'JetBrains Mono', monospace" }}>Level {alert.level}</span>
                      {alert.blocked && (
                        <span className="flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-green-900/40 text-green-400 border border-green-700/40">
                          <CheckCircle className="w-3 h-3" /> Blocked
                        </span>
                      )}
                      {alert.action_taken?.includes("Auto-Blocked") && (
                        <span className="flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold bg-red-900/40 text-red-300 border border-red-700/40 animate-pulse">
                          <Shield className="w-3 h-3" /> AUTO-BLOCKED
                        </span>
                      )}
                    </div>
                    <p className="text-slate-300 text-sm" style={{ fontFamily: "'JetBrains Mono', monospace" }}>{alert.rule_desc}</p>
                  </div>
                  <div className="flex items-center gap-1 text-xs text-slate-500 flex-shrink-0">
                    <Clock className="w-3 h-3" />{timeAgo(alert.timestamp)}
                  </div>
                </button>
                {isOpen && (
                  <div className="px-4 pb-4 border-t border-slate-700/50">
                    <div className="flex items-center gap-2 mt-3 mb-2">
                      <BrainCircuit className="w-4 h-4 text-purple-400" />
                      <span className="text-sm font-semibold text-purple-300" style={{ fontFamily: "'JetBrains Mono', monospace" }}>Llama3 Analysis</span>
                    </div>
                    <p className="text-slate-300 text-sm leading-relaxed whitespace-pre-wrap bg-slate-950/50 rounded-lg p-3 border border-slate-800" style={{ fontFamily: "'JetBrains Mono', monospace" }}>
                      {alert.ai_response}
                    </p>
                  </div>
                )}
              </div>
            );
          })}
        </div>
        </>
          ) : (
             /* ── Blocked IPs Page ── */
          <div className="space-y-3">
            {blockedIPs.length === 0 ? (
              <div className="bg-slate-900 rounded-xl p-12 border border-slate-800 text-center">
                <XCircle className="w-14 h-14 text-slate-700 mx-auto mb-3" />
                <p className="text-slate-400 font-medium">No IPs blocked yet</p>
                <p className="text-slate-500 text-sm mt-1">IPs are automatically blocked when alert level ≥ {BLOCK_THRESHOLD}</p>
              </div>
            ) : (
              <>
                <div className="bg-slate-900 rounded-xl p-4 border border-slate-800">
                  <p className="text-sm text-slate-400">
                    <span className="font-bold text-green-400">{blockedIPs.length}</span> unique IP{blockedIPs.length !== 1 ? 's' : ''} blocked · 
                    <span className="ml-2 font-bold text-orange-400">{stats.blocked}</span> total blocking events
                  </p>
                </div>

                {blockedIPs.map((item, idx) => {
                  const sev = getSev(item.maxLevel);
                  const sc = SEV_MAP[sev];
                  return (
                    <div key={idx} className={`rounded-xl border p-4 ${sc.card}`}>
                      <div className="flex items-start justify-between mb-3">
                        <div className="flex items-center gap-3">
                          <XCircle className="w-5 h-5 text-red-400" />
                          <span className="font-mono text-lg font-bold text-white">{item.ip}</span>
                          <span className={`px-2 py-0.5 rounded-full text-xs font-semibold border uppercase ${sc.badge}`}>
                            {sev}
                          </span>
                        </div>
                        <div className="text-right">
                          <p className="text-xs text-slate-500">Last seen</p>
                          <p className="text-sm text-slate-300">{timeAgo(item.lastSeen)}</p>
                        </div>
                      </div>

                      <div className="space-y-2">
                        <div className="flex items-start gap-2">
                          <span className="text-xs text-slate-500 w-20 flex-shrink-0">Reason:</span>
                          <span className="text-sm text-slate-300">{item.reason}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs text-slate-500 w-20 flex-shrink-0">Max Level:</span>
                          <span className="text-sm font-bold text-white">{item.maxLevel}/15</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs text-slate-500 w-20 flex-shrink-0">Alerts:</span>
                          <span className="text-sm text-slate-300">{item.count} violation{item.count !== 1 ? 's' : ''}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs text-slate-500 w-20 flex-shrink-0">First seen:</span>
                          <span className="text-sm text-slate-300">{timeAgo(item.timestamp)}</span>
                        </div>
                        {item.action && (
                          <div className="flex items-center gap-2">
                            <span className="text-xs text-slate-500 w-20 flex-shrink-0">Action:</span>
                            <span className={`text-sm font-semibold ${item.action.includes('Auto-Blocked') ? 'text-red-400' : 'text-slate-300'}`}>
                              {item.action}
                            </span>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}