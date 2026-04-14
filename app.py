from flask import Flask, render_template, jsonify, request
import json
import os

app = Flask(__name__)

LOG_FILE = "security_audit.log"
POLICY_FILE = "policy.json"

def fetch_and_parse_logs():
    logs = []
    if not os.path.exists(LOG_FILE):
        return logs
    
    with open(LOG_FILE, 'r') as f:
        for line in f:
            if line.strip():
                try:
                    logs.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return logs[::-1] # Reverse so newest is first

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/logs')
def api_logs():
    logs = fetch_and_parse_logs()
    
    total_calls = len(logs)
    denied_calls = sum(1 for log in logs if log.get('action_taken') == 'DENY')
    
    target_counts = {}
    for log in logs:
        target = log.get('target_resource', 'Unknown')
        target_counts[target] = target_counts.get(target, 0) + 1
        
    most_targeted = max(target_counts, key=target_counts.get) if target_counts else "N/A"
    
    return jsonify({
        'logs': logs[:100], # Send only the latest 100 to keep UI fast
        'stats': {
            'total_calls': total_calls,
            'denied_calls': denied_calls,
            'most_targeted': most_targeted
        }
    })

@app.route('/api/policy', methods=['GET'])
def get_policy():
    try:
        with open(POLICY_FILE, 'r') as f:
            return jsonify(json.load(f))
    except FileNotFoundError:
        return jsonify({"global_blocks": [], "sys_execve": {"blocked_targets": []}})

@app.route('/api/policy/toggle', methods=['POST'])
def toggle_policy():
    """Toggles the global block status for an entire system call."""
    data = request.json
    syscall = data.get('syscall')
    
    try:
        with open(POLICY_FILE, 'r') as f:
            policies = json.load(f)
    except FileNotFoundError:
        policies = {"global_blocks": []}
        
    if 'global_blocks' not in policies:
        policies['global_blocks'] = []
        
    if syscall in policies['global_blocks']:
        policies['global_blocks'].remove(syscall)
        status = "UNBLOCKED"
    else:
        policies['global_blocks'].append(syscall)
        status = "BLOCKED"
        
    with open(POLICY_FILE, 'w') as f:
        json.dump(policies, f, indent=4)
        
    return jsonify({"success": True, "syscall": syscall, "status": status})

@app.route('/api/policy/binary/toggle', methods=['POST'])
def toggle_binary():
    """Adds or removes a specific binary from the sys_execve blocklist."""
    data = request.json
    binary = data.get('binary')
    
    try:
        with open(POLICY_FILE, 'r') as f:
            policies = json.load(f)
    except FileNotFoundError:
        policies = {"sys_execve": {"blocked_targets": []}}
        
    if 'sys_execve' not in policies:
        policies['sys_execve'] = {"blocked_targets": []}
    if 'blocked_targets' not in policies['sys_execve']:
        policies['sys_execve']['blocked_targets'] = []
        
    target_list = policies['sys_execve']['blocked_targets']
    
    if binary in target_list:
        target_list.remove(binary)
        status = "UNBLOCKED"
    else:
        target_list.append(binary)
        status = "BLOCKED"
        
    with open(POLICY_FILE, 'w') as f:
        json.dump(policies, f, indent=4)
        
    return jsonify({
        "success": True, 
        "binary": binary, 
        "status": status, 
        "blocked_targets": target_list
    })

if __name__ == '__main__':
    print("[*] Starting UF-SCI Security Dashboard on http://127.0.0.1:5000")
    app.run(host='127.0.0.1', port=5000, debug=True)
