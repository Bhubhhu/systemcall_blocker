import ctypes
import os
import time
import socket

# Load our compiled secure C wrapper
try:
    securesys = ctypes.CDLL("./libsecuresys.so")
except OSError:
    print("Error: Could not find libsecuresys.so. Did you compile it?")
    print("Run: gcc -shared -fPIC secure_syscalls.c -o libsecuresys.so")
    exit(1)

# Define argument types for our C functions
securesys.Secure_Open.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
securesys.Secure_Execve.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_char_p)]

O_RDONLY = 0

def test_authorized_open():
    print("\n--- Test 1: Authorized File Open ---")
    filename = b"/tmp/test_benign.txt"
    
    # Create a dummy file so it actually exists to be opened
    os.system("touch /tmp/test_benign.txt")
    
    # Call our custom C wrapper
    result = securesys.Secure_Open(filename, O_RDONLY, 0)
    
    if result >= 0:
        print(f"[SUCCESS] Wrapper allowed access. File Descriptor: {result}")
    else:
        print("[FAILED] Wrapper incorrectly blocked access.")

def test_unauthorized_open():
    print("\n--- Test 2: Unauthorized File Access (Simulating Privilege Escalation) ---")
    filename = b"/etc/shadow"
    
    result = securesys.Secure_Open(filename, O_RDONLY, 0)
    
    if result < 0:
        print("[SUCCESS] Wrapper successfully blocked access to /etc/shadow.")
    else:
        print("[FAILED] SECURITY BREACH: Wrapper allowed access to /etc/shadow!")

def test_unauthorized_execve():
    print("\n--- Test 3: Execution Control (Simulating Reverse Shell Attempt) ---")
    binary = b"/bin/bash"
    
    result = securesys.Secure_Execve(binary, None, None)
    
    if result < 0:
        print(f"[SUCCESS] Wrapper successfully blocked execution of {binary.decode()}.")
    else:
        print(f"[FAILED] SECURITY BREACH: Wrapper allowed restricted execution of {binary.decode()}!")

def test_daemon_bypass_attack():
    print("\n--- Test 4: Socket Flooding / Malformed Payload Attack ---")
    print("Simulating a rogue process trying to crash the security daemon via its socket...")
    
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect("/var/run/securesys.sock")
        # Send a malformed payload (missing pipes, random garbage)
        malicious_payload = b"GARBAGE_DATA_WITH_NO_DELIMITERS!@#$$%"
        sock.send(malicious_payload)
        sock.close()
        print("[SUCCESS] Malformed payload sent. Check daemon logs to ensure it didn't crash.")
    except Exception as e:
        print(f"[-] Could not connect to socket: {e}")

if __name__ == "__main__":
    print("Starting Attack Simulations...")
    time.sleep(1) # Give the user a moment to read
    
    test_authorized_open()
    test_unauthorized_open()
    test_unauthorized_execve()
    test_daemon_bypass_attack()
    
    print("\nAll simulations complete. Check 'security_audit.log' or the Web Dashboard for the daemon's perspective.")
