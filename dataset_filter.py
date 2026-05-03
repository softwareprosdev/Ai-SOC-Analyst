import json

def compress_alerts(input_file, output_file):
    print(f"Loading raw alerts from {input_file}...")
    
    with open(input_file, 'r', encoding='utf-8') as f:
        raw_data = json.load(f)

    # Unwrap the Elasticsearch "hits" format
    if isinstance(raw_data, dict) and 'hits' in raw_data:
        raw_alerts = [hit.get('_source', {}) for hit in raw_data['hits'].get('hits', [])]
    else:
        raw_alerts = raw_data

    compressed_alerts = []

    for source in raw_alerts:
        # Safely grab nested dictionaries
        agent = source.get("agent", {})
        rule = source.get("rule", {})
        win_data = source.get("data", {}).get("win", {})
        eventdata = win_data.get("eventdata", {})
        system = win_data.get("system", {})

        # Build a flat, highly-optimized dictionary for the LLM
        compact_alert = {
            "timestamp": source.get("timestamp"),
            "host": agent.get("name"),
            "host_ip": agent.get("ip"),
            "user": eventdata.get("user"),
            "severity": rule.get("level"),
            "rule_description": rule.get("description"),
            "sysmon_event_id": system.get("eventID"),
            "process": eventdata.get("image"),
            "command_line": eventdata.get("commandLine"),
            "parent_process": eventdata.get("parentImage"),
            "parent_command": eventdata.get("parentCommandLine"),
            "target_file": eventdata.get("targetFilename"), # For file drops
            "destination_ip": eventdata.get("destinationIp") # For network connections
        }

        # Remove any keys that have None or empty values to save even more tokens
        clean_alert = {k: v for k, v in compact_alert.items() if v}
        
        compressed_alerts.append(clean_alert)

    # Save the highly optimized dataset
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(compressed_alerts, f, indent=2)

    print(f"Successfully compressed {len(compressed_alerts)} alerts!")
    print(f"Saved optimized dataset to: {output_file}")

# Run the compressor
compress_alerts('mistral_eval_dataset.json', 'llm_filtered_alerts.json')