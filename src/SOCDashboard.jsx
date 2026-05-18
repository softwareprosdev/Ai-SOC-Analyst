import { useState, useEffect, useRef } from "react";
import { Wifi, WifiOff, CheckCircle2, AlertTriangle, Activity, Clock, TrendingUp, Siren, Zap, Brain, FileSearch, Terminal, BrickWallShield, HatGlasses, Shield, Target, BrainCircuit, FilePen, BookText, SearchAlert } from "lucide-react";

const DEFAULT_HOST = "localhost";
const DEFAULT_PORT = "8765";

export default function SOCPulseDashboard() {
  const [host, setHost] = useState(DEFAULT_HOST);
  const [port, setPort] = useState(DEFAULT_PORT);
  const [connected, setConnected] = useState(false);
  const [batches, setBatches] = useState([]);
  const [expanded, setExpanded] = useState(null);
  const [wsError, setWsError] = useState("");
  const wsRef = useRef(null);

  const stats = {
    total: batches.length,
    healthy: batches.filter(b => b.analysis?.status === "Healthy").length,
    incidents: batches.filter(b => b.analysis?.status === "Incident").length,
    blocked_ips: batches.reduce((sum, b) => 
      sum + (b.analysis?.indicators_of_compromise?.ips?.length || 0), 0),
    avg_time: batches.length > 0 
      ? (batches.reduce((sum, b) => sum + (b.processing_time || 0), 0) / batches.length).toFixed(2)
      : 0
  };

  function handleIncoming(data) {
    if (data.type === "batch_analysis") {
      setBatches(prev => [data, ...prev].slice(0, 50)); // Keep last 50
      
      // Auto-expand high-confidence incidents
      if (data.analysis?.status === "Incident" && data.analysis?.confidence >= 75) {
        setExpanded(data.batch_id);
      }
    }
  }

  function connect() {
    setWsError("");
    try {
      const ws = new WebSocket(`ws://${host}:${port}`);
      wsRef.current = ws;

      ws.onopen = () => setConnected(true);
      ws.onmessage = (e) => {
        try { handleIncoming(JSON.parse(e.data)); }
        catch { setWsError("Malformed JSON from server"); }
      };
      ws.onerror = () => setWsError(`Cannot connect to ws://${host}:${port}`);
      ws.onclose = () => { setConnected(false); wsRef.current = null; };
    } catch (err) {
      setWsError(`WebSocket error: ${err.message}`);
    }
  }

  function disconnect() {
    wsRef.current?.close();
    setConnected(false);
  }

  useEffect(() => () => wsRef.current?.close(), []);

  const getPriorityColor = (priority) => {
    const colors = {
      'Critical': 'text-red-400 bg-red-900/40',
      'High': 'text-orange-400 bg-orange-900/40',
      'Medium': 'text-yellow-400 bg-yellow-900/40',
      'Low': 'text-blue-400 bg-blue-900/40'
    };
    return colors[priority] || 'text-slate-400 bg-slate-900/40';
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 text-slate-100 p-6">
      <div className="max-w-7xl mx-auto space-y-6">
        
        {/* Header */}
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-gradient-to-br from-purple-950 to-purple-600 rounded-xl shadow-2xl shadow-blue-900/50">
              <HatGlasses className="w-8 h-8 text-white" />
            </div>
            <div>
              <h1 className="text-3xl font-bold bg-gradient-to-r from-white to-slate-300 bg-clip-text text-transparent">
                Mistral Operations Center
              </h1>
              <p className="text-slate-400 text-sm flex items-center gap-2">
                <Brain className="w-3 h-3" />
                · LLM-powered Alert Triage · MITRE ATT&CK Mapping
              </p>
            </div>
          </div>
          <div className={`flex items-center gap-2 px-4 py-2 rounded-full text-sm font-semibold border-2 shadow-lg ${connected ? "bg-green-900/30 text-green-400 border-green-600/50 shadow-green-900/30" : "bg-slate-800 text-slate-400 border-slate-700"}`}>
            {connected ? <Wifi className="w-4 h-4" /> : <WifiOff className="w-4 h-4" />}
            {connected ? "Live" : "Offline"}
          </div>
        </div>

        {/* Connection */}
        <div className="bg-slate-900/50 backdrop-blur-sm rounded-xl p-4 border border-slate-800">
          <div className="flex gap-3 items-end flex-wrap">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Host</label>
              <input value={host} onChange={e => setHost(e.target.value)} disabled={connected}
                className="bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-sm w-40 disabled:opacity-50 focus:ring-2 focus:ring-blue-500 outline-none" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Port</label>
              <input value={port} onChange={e => setPort(e.target.value)} disabled={connected}
                className="bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-sm w-24 disabled:opacity-50 focus:ring-2 focus:ring-blue-500 outline-none" />
            </div>
            <button onClick={connected ? disconnect : connect}
              className={`px-6 py-2 rounded-lg text-sm font-bold shadow-lg transition-all ${connected ? "bg-red-600 hover:bg-red-500 shadow-red-900/30" : "bg-blue-600 hover:bg-blue-500 shadow-blue-900/30"}`}>
              {connected ? "Disconnect" : "Connect"}
            </button>
          </div>
          {wsError && <p className="mt-2 text-xs text-red-400 bg-red-900/20 rounded px-3 py-2 border border-red-800/40">{wsError}</p>}
        </div>

        {/* Enhanced Stats */}
        <div className="grid grid-cols-4 gap-4">
          <div className="bg-slate-900/50 backdrop-blur-sm border border-slate-800 rounded-xl p-5 hover:border-blue-700/50 transition-colors">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs text-slate-400">Time Windows</span>
              <Activity className="w-5 h-5 text-blue-400" />
            </div>
            <p className="text-3xl font-bold text-white">{stats.total}</p>
          </div>
          <div className="bg-slate-900/50 backdrop-blur-sm border border-green-900/40 rounded-xl p-5 hover:border-green-700/50 transition-colors">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs text-slate-400">Healthy</span>
              <CheckCircle2 className="w-5 h-5 text-green-400" />
            </div>
            <p className="text-3xl font-bold text-green-400">{stats.healthy}</p>
          </div>
          <div className="bg-slate-900/50 backdrop-blur-sm border border-red-900/40 rounded-xl p-5 hover:border-red-700/50 transition-colors">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs text-slate-400">Incidents</span>
              <Siren className="w-5 h-5 text-red-400 animate-pulse" />
            </div>
            <p className="text-3xl font-bold text-red-400">{stats.incidents}</p>
          </div>
          <div className="bg-slate-900/50 backdrop-blur-sm border border-orange-900/40 rounded-xl p-5 hover:border-orange-700/50 transition-colors">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs text-slate-400">IPs Blocked</span>
              <BrickWallShield className="w-5 h-5 text-orange-400" />
            </div>
            <p className="text-3xl font-bold text-orange-400">{stats.blocked_ips}</p>
          </div>
        </div>

        {/* Pulse Timeline */}
        <div className="space-y-3">
          {batches.length === 0 && (
            <div className="bg-slate-900/50 backdrop-blur-sm rounded-xl p-16 border border-slate-800 text-center">
              <TrendingUp className="w-16 h-16 text-slate-600 mx-auto mb-4" />
              <p className="text-slate-400 font-medium">
                {connected ? "Waiting for alert batches..." : "Connect to start monitoring"}
              </p>
            </div>
          )}

          {batches.map(batch => {
            const isIncident = batch.analysis?.status === "Incident";
            const isInsufficient = batch.analysis?.status === "Insufficient Data";
            const isOpen = expanded === batch.batch_id;
            const priority = batch.analysis?.priority || 'Low';
            const categories = batch.event_categories || {};
            
            return (
              <div key={batch.batch_id} 
                className={`rounded-xl border-2 transition-all backdrop-blur-sm ${
                  isIncident 
                    ? "bg-red-950/30 border-red-600/60 shadow-xl shadow-red-900/30" 
                    : isInsufficient
                    ? "bg-yellow-950/20 border-yellow-800/40 shadow-lg shadow-yellow-900/20"
                    : "bg-green-950/20 border-green-800/40"
                }`}>
                
                <button 
                  onClick={() => setExpanded(isOpen ? null : batch.batch_id)}
                  className="w-full p-5 text-left flex items-center gap-4 hover:bg-slate-900/20 transition-colors rounded-xl">
                  
                  <div className={`w-4 h-4 rounded-full flex-shrink-0 shadow-lg ${
                    isIncident ? "bg-red-500 animate-pulse shadow-red-500/50" : 
                    isInsufficient ? "bg-yellow-500 shadow-yellow-500/50" :
                    "bg-green-500 shadow-green-500/50"
                  }`} />

                  <div className="flex-1">
                    <div className="flex items-center gap-3 mb-1 flex-wrap">
                      <span className="font-mono text-sm font-bold text-white">
                        {batch.batch_id}
                      </span>
                      <span className={`px-3 py-1 rounded-full text-xs font-bold shadow-lg ${
                        isIncident 
                          ? "bg-red-600 text-white shadow-red-900/50" 
                          : isInsufficient
                          ? "bg-yellow-600 text-black shadow-yellow-900/50"
                          : "bg-green-600 text-white shadow-green-900/50"
                      }`}>
                        {batch.analysis?.status}
                      </span>
                      {isIncident && (
                        <>
                          <span className="text-xs text-red-300 bg-red-900/30 px-2 py-1 rounded">
                            Confidence: {batch.analysis?.confidence}%
                          </span>
                          <span className={`text-xs px-2 py-1 rounded font-semibold ${getPriorityColor(priority)}`}>
                            {priority}
                          </span>
                        </>
                      )}
                      {batch.analysis?.false_positive_likelihood && (isIncident || isInsufficient) && (() => {
                        const fp = batch.analysis.false_positive_likelihood;
                        const tone = fp === "Low"
                          ? "text-green-300 bg-green-900/30"
                          : fp === "Medium"
                          ? "text-amber-300 bg-amber-900/30"
                          : "text-orange-300 bg-orange-900/30";
                        return (
                          <span className={`text-xs px-2 py-1 rounded ${tone}`}>
                            False Positive Risk: {fp}
                          </span>
                        );
                      })()}
                    </div>
                    <p className={`text-sm ${isIncident ? "text-red-200" : isInsufficient ? "text-yellow-200" : "text-green-200"}`}>
                      {batch.analysis?.incident_title}
                    </p>
                    
                    {/* Event Categories Preview — prefers Windows-native keys, falls back to legacy */}
                    {Object.keys(categories).length > 0 && (
                      <div className="flex gap-2 mt-2 flex-wrap">
                        {/* Windows-native badges (rendered when present) */}
                        {categories.credential_access > 0 && (
                          <span className="text-xs bg-red-900/40 text-red-300 px-2 py-1 rounded flex items-center gap-1">
                            <Target className="w-3 h-3" /> Cred Access: {categories.credential_access}
                          </span>
                        )}
                        {categories.registry > 0 && (
                          <span className="text-xs bg-purple-900/30 text-purple-300 px-2 py-1 rounded flex items-center gap-1">
                            <Shield className="w-3 h-3" /> Registry: {categories.registry}
                          </span>
                        )}
                        {categories.script_chaining > 0 && (
                          <span className="text-xs bg-pink-900/30 text-pink-300 px-2 py-1 rounded flex items-center gap-1">
                            <Terminal className="w-3 h-3" /> PS Chain: {categories.script_chaining}
                          </span>
                        )}
                        {categories.file_drop > 0 && (
                          <span className="text-xs bg-blue-900/30 text-blue-300 px-2 py-1 rounded flex items-center gap-1">
                            <FilePen className="w-3 h-3" /> File Drop: {categories.file_drop}
                          </span>
                        )}
                        {categories.process_exec > 0 && (
                          <span className="text-xs bg-orange-900/30 text-orange-300 px-2 py-1 rounded flex items-center gap-1">
                            <Terminal className="w-3 h-3" /> Process Exec: {categories.process_exec}
                          </span>
                        )}
                        {categories.network > 0 && (
                          <span className="text-xs bg-cyan-900/30 text-cyan-300 px-2 py-1 rounded flex items-center gap-1">
                            <Activity className="w-3 h-3" /> Network: {categories.network}
                          </span>
                        )}
                        {/* Legacy Linux-style badges (only render if Windows keys are all absent) */}
                        {!categories.credential_access && !categories.registry && !categories.file_drop &&
                         !categories.script_chaining && !categories.process_exec && !categories.network && (
                          <>
                            {categories.fim > 0 && (
                              <span className="text-xs bg-blue-900/30 text-blue-300 px-2 py-1 rounded flex items-center gap-1">
                                <FilePen className="w-3 h-3" /> FIM: {categories.fim}
                              </span>
                            )}
                            {categories.sudo > 0 && (
                              <span className="text-xs bg-purple-900/30 text-purple-300 px-2 py-1 rounded flex items-center gap-1">
                                <Shield className="w-3 h-3" /> Sudo: {categories.sudo}
                              </span>
                            )}
                            {categories.commands > 0 && (
                              <span className="text-xs bg-orange-900/30 text-orange-300 px-2 py-1 rounded flex items-center gap-1">
                                <Terminal className="w-3 h-3" /> Cmds: {categories.commands}
                              </span>
                            )}
                          </>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="text-right text-xs text-slate-400 space-y-1">
                    <div className="flex items-center gap-1 justify-end">
                      <Clock className="w-3 h-3" />
                      {new Date(batch.window_start).toLocaleTimeString()}
                    </div>
                    <div>{batch.alert_count} events</div>
                    {batch.processing_time && (
                      <div className="text-purple-400 flex items-center gap-1 justify-end">
                        <Zap className="w-3 h-3" />
                        {batch.processing_time}s
                      </div>
                    )}
                  </div>
                </button>

                {/* Healthy verdict — show reasoning only (no full investigation/MITRE/IOC panels) */}
                {isOpen && !isIncident && !isInsufficient && batch.analysis?.attack_summary && (
                  <div className="px-5 pb-5 border-t border-green-800/40">
                    <div className="bg-green-950/30 rounded-lg p-4 border border-green-800/40 mt-4">
                      <h3 className="text-sm font-bold text-green-300 mb-2 flex items-center gap-2">
                        <BrainCircuit className="w-4 h-4" />
                        Why this batch is benign
                      </h3>
                      <p className="text-sm text-green-100/90 leading-relaxed">
                        {batch.analysis.attack_summary}
                      </p>
                    </div>
                  </div>
                )}

                {/* Detailed Analysis (Incident / Insufficient Data) */}
                {isOpen && (isIncident || isInsufficient) && (
                  <div className="px-5 pb-5 border-t border-slate-700/50 space-y-4">
                    
                    {/* Chain of Thought Reasoning */}
                    {batch.analysis.attack_summary && (
                      <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700">
                        <h3 className="text-sm font-bold text-blue-300 mb-2 flex items-center gap-2">
                          <BrainCircuit className="w-4 h-4" />
                          Mistral-Nemo Reasoning
                        </h3>
                        <p className="text-sm text-slate-300 leading-relaxed italic">
                          {batch.analysis.attack_summary}
                        </p>
                      </div>
                    )}

                    {/* Investigation Guide */}
                    {batch.analysis.investigation_guide && (
                      <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700">
                        <h3 className="text-sm font-bold text-red-400 mb-2 flex items-center gap-2">
                          <SearchAlert className="w-4 h-4" />
                          Investigation Guide
                        </h3>
                        <ol className="space-y-2">
                          {batch.analysis.investigation_guide.map((step, i) => (
                            <li key={i} className="text-sm text-green-100 flex gap-3">
                              <span className="text-red-400 font-bold min-w-[20px]">{i + 1}.</span>
                              <span>{step}</span>
                            </li>
                          ))}
                        </ol>
                      </div>
                    )}

                    {/* MITRE Techniques with Justification */}
                    {batch.analysis.mitre_techniques && batch.analysis.mitre_techniques.length > 0 && (
                      <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700">
                        <h3 className="text-xs font-bold text-slate-400 mb-3">MITRE ATT&CK Techniques</h3>
                        <div className="space-y-2">
                          {batch.analysis.mitre_techniques.map((tech, i) => (
                            <div key={i} className="bg-orange-900/20 border border-orange-800/40 rounded p-3">
                              <div className="flex items-center gap-2 mb-1">
                                <span className="px-2 py-1 bg-orange-900/40 text-orange-300 rounded text-xs font-mono font-bold">
                                  {tech.id}
                                </span>
                                <span className="text-sm font-semibold text-orange-200">{tech.name}</span>
                              </div>
                              <p className="text-xs text-slate-300 ml-16">{tech.justification}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* IOCs Grid */}
                    {batch.analysis.indicators_of_compromise && (
                      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                        {batch.analysis.indicators_of_compromise.ips && batch.analysis.indicators_of_compromise.ips.length > 0 && (
                          <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700 min-w-0 overflow-hidden">
                            <h3 className="text-xs font-bold text-slate-400 mb-2">Malicious IPs</h3>
                            <div className="space-y-1 min-w-0">
                              {batch.analysis.indicators_of_compromise.ips.map((ip, i) => (
                                <div key={i} className="text-xs font-mono text-red-300 flex items-center gap-2 break-all">
                                  <Target className="w-3 h-3 flex-shrink-0" />
                                  <span className="break-all">{ip}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                        
                        {batch.analysis.indicators_of_compromise.commands && batch.analysis.indicators_of_compromise.commands.length > 0 && (
                          <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700 min-w-0 overflow-hidden">
                            <h3 className="text-xs font-bold text-slate-400 mb-2">Suspicious Commands</h3>
                            <div className="space-y-1 min-w-0">
                              {batch.analysis.indicators_of_compromise.commands.map((cmd, i) => (
                                <pre key={i} className="text-xs font-mono text-yellow-300 bg-yellow-900/10 px-2 py-1 rounded whitespace-pre-wrap break-all max-w-full m-0">
                                  {cmd}
                                </pre>
                              ))}
                            </div>
                          </div>
                        )}
                        
                        {batch.analysis.indicators_of_compromise.files && batch.analysis.indicators_of_compromise.files.length > 0 && (
                          <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700 min-w-0 overflow-hidden">
                            <h3 className="text-xs font-bold text-slate-400 mb-2">Modified Files</h3>
                            <div className="space-y-1 min-w-0">
                              {batch.analysis.indicators_of_compromise.files.map((file, i) => (
                                <div key={i} className="text-xs font-mono text-purple-300 break-all">
                                  {file}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Remediation Playbook */}
                    {batch.analysis.remediation_playbook && (
                      <div className="bg-green-950/20 rounded-lg p-4 border border-green-800/40">
                        <h3 className="text-sm font-bold text-green-300 mb-3 flex items-center gap-2">
                          <BookText className="w-4 h-4" />
                          Remediation Playbook
                        </h3>
                        <ol className="space-y-2">
                          {batch.analysis.remediation_playbook.map((step, i) => (
                            <li key={i} className="text-sm text-green-100 flex gap-3">
                              <span className="text-green-400 font-bold min-w-[20px]">{i + 1}.</span>
                              <span>{step}</span>
                            </li>
                          ))}
                        </ol>
                      </div>
                    )}

                    {/* Affected Assets */}
                    {batch.analysis.affected_assets && batch.analysis.affected_assets.length > 0 && (
                      <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700">
                        <h3 className="text-xs font-bold text-slate-400 mb-2">Affected Assets</h3>
                        <div className="flex flex-wrap gap-2 min-w-0">
                          {batch.analysis.affected_assets.map((asset, i) => (
                            <span key={i} className="px-3 py-1 bg-slate-800 text-slate-300 rounded text-xs font-mono border border-slate-700 break-all max-w-full">
                              {asset}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}