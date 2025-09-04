# detector/process_monitor.py
"""
Process-monitoring based detection.
Looks for suspicious processes / commands often used by ransomware (shadow copy deletion, cipher, suspicious encoded PowerShell)
"""

import psutil
import time
import threading
import logging
from .alerts import send_alert

logger = logging.getLogger("proc-mon")
logger.setLevel(logging.INFO)

# Strings to watch for in process name or command line
SUSPICIOUS_PROCS = {"vssadmin.exe", "wmic.exe", "cipher.exe"}
SUSPICIOUS_CMD_SUBSTRINGS = [
    "vssadmin delete shadows",
    "wmic shadowcopy delete",
    "wbadmin delete systemstatebackup",
    "cipher /w",
    "powershell -enc",
    "powershell -nop -w hidden -enc",
    "bcdedit /set {default} recoveryenabled No"  # sometimes used to hamper recovery (example)
]

POLL_INTERVAL = 2

def inspect_process(proc):
    try:
        name = proc.name().lower()
        cmd = " ".join(proc.cmdline()).lower() if proc.cmdline() else ""
        pid = proc.pid
        # Exact suspicious process names
        if name in SUSPICIOUS_PROCS:
            payload = {"type": "suspicious_process", "pid": pid, "name": name, "cmdline": cmd}
            logger.warning("Suspicious process observed: %s (pid=%d) cmd=%s", name, pid, cmd)
            send_alert(payload)
        # Suspicious command substrings
        for s in SUSPICIOUS_CMD_SUBSTRINGS:
            if s in cmd:
                payload = {"type": "suspicious_command", "pid": pid, "match": s, "cmdline": cmd}
                logger.warning("Suspicious command pattern matched for pid %d: %s", pid, s)
                send_alert(payload)
                break
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    except Exception as e:
        logger.debug("inspect_process exception: %s", e)

def monitor_processes(stop_event):
    logger.info("Starting process monitor (poll interval %ds)", POLL_INTERVAL)
    while not stop_event.is_set():
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            inspect_process(proc)
        stop_event.wait(POLL_INTERVAL)

def start_monitor_in_thread():
    stop_event = threading.Event()
    t = threading.Thread(target=monitor_processes, args=(stop_event,), daemon=True)
    t.start()
    return stop_event
