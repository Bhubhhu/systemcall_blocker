import socket
import os
import json
from datetime import datetime, timezone

SOCKET_PATH = "/var/run/securesys.sock"
LOG_FILE = "security_audit.log"
POLICY_FILE = "policy.json"

def init_default_policy():
    default_policy = {
        "global_blocks": [],
        "sys_open": {
            "blocked_paths": ["/etc/shadow", "/etc/passwd", "/root/"],
            "admin_uid": 0
        },
        "sys_execve": {
            "blocked_targets": ["/bin/sh", "/bin/bash", "nc", "curl"]
        }
    }
    
    # This 'if' MUST line up exactly with the 'default_policy' above it
    if not os.path.exists(POLICY_FILE):
        with open(POLICY_FILE, 'w') as f:
            json.dump(default_policy, f, indent=4)


def load_policies():
    init_default_policy()
    try:
        with open(POLICY_FILE, 'r') as f:
            return json.	load(f)
    except Exception as e:
        print(f"[-] Error reading policy.json: {e}")
        return {"global_blocks": []}

def log_event(pid, uid, syscall, target, action, reason):
    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "pid": int(pid),
        "uid": int(uid),
        "syscall_requested": syscall,
        "target_resource": target,
        "action_taken": action,
        "policy_reason": reason
    }
    
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(log_entry) + "\n")
    
    color = "\033[92m" if action == "ALLOW" else "\033[91m"
    reset = "\033[0m"
    print(f"{color}[{action}] {syscall} on {target} by UID {uid} (Reason: {reason}){reset}")

def evaluate_request(uid, syscall, target):
    uid = int(uid)
    policies = load_policies()

    if syscall in policies.get("global_blocks", []):
        return "0", f"CRITICAL: {syscall} is currently globally blocked by Admin."

    if uid == policies.get(syscall, {}).get("admin_uid", -1):
        return "1", "Admin override allowed"

    if syscall == "sys_open":
        for blocked in policies.get("sys_open", {}).get("blocked_paths", []):
            if target.startswith(blocked):
                return "0", f"Access to restricted path: {blocked}"
        return "1", "Path not restricted"

    elif syscall == "sys_execve":
        for blocked in policies.get("sys_execve", {}).get("blocked_targets", []):
            if blocked in target:
                return "0", f"Execution of restricted binary: {blocked}"
        return "1", "Binary execution permitted"

    return "0", "Unknown system call requested"

def start_daemon():
    init_default_policy()
    
    if os.path.exists(SOCKET_PATH):
        os.remove(SOCKET_PATH)

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(SOCKET_PATH)
    server.listen(5)
    os.chmod(SOCKET_PATH, 0o666) 

    print(f"[*] UF-SCI Security Daemon listening on {SOCKET_PATH}...")

    try:
        while True:
            conn, _ = server.accept()
            data = conn.recv(1024).decode('utf-8')
            
            if data:
                try:
                    pid, uid, syscall, target = data.split('|', 3)
                    response, reason = evaluate_request(uid, syscall, target)
                    action_str = "ALLOW" if response == "1" else "DENY"
                    
                    log_event(pid, uid, syscall, target, action_str, reason)
                    conn.send(response.encode('utf-8'))
                except ValueError:
                    print("[-] Received malformed payload.")
            
            conn.close()
    except KeyboardInterrupt:
        print("\n[*] Shutting down daemon...")
    finally:
        if os.path.exists(SOCKET_PATH):
            os.remove(SOCKET_PATH)

if __name__ == "__main__":
    start_daemon()
