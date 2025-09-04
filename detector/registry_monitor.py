# detector/registry_monitor.py
"""
Registry change monitoring.
Two modes:
 - polling baseline comparison (works without Sysmon)
 - optional: Sysmon event log parsing (requires pywin32)
"""

import winreg
import time
import logging
import threading
from .alerts import send_alert

logger = logging.getLogger("reg-mon")
logger.setLevel(logging.INFO)

# Keys to check (both HKCU and HKLM are useful; using HKCU for safer non-admin usage)
SUSPICIOUS_KEYS = [
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
]

POLL_INTERVAL = 10

def read_registry_values(root, subkey):
    results = {}
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    results[name] = value
                    i += 1
                except OSError:
                    break
    except FileNotFoundError:
        pass
    except Exception as e:
        logger.debug("read_registry_values error %s %s: %s", root, subkey, e)
    return results

def baseline_snapshot():
    snap = {}
    for root, sub in SUSPICIOUS_KEYS:
        snap[(root, sub)] = read_registry_values(root, sub)
    return snap

def detect_changes_and_alert(baseline):
    for root, sub in SUSPICIOUS_KEYS:
        cur = read_registry_values(root, sub)
        old = baseline.get((root, sub), {})
        # additions / modifications
        for k, v in cur.items():
            if k not in old or old[k] != v:
                payload = {"type": "registry_change", "hive": str(root), "key": sub, "value_name": k, "value": str(v)}
                logger.warning("Registry change detected: %s -> %s = %s", sub, k, v)
                send_alert(payload)
        # deletions
        for k in old.keys():
            if k not in cur:
                payload = {"type": "registry_delete", "hive": str(root), "key": sub, "value_name": k}
                logger.warning("Registry value deleted: %s -> %s", sub, k)
                send_alert(payload)
        # update baseline to current snapshot so subsequent runs don't re-alert for same items
        baseline[(root, sub)] = cur

def monitor_registry(stop_event, poll_interval=POLL_INTERVAL):
    logger.info("Starting registry monitor (poll interval %ds)", poll_interval)
    baseline = baseline_snapshot()
    while not stop_event.is_set():
        detect_changes_and_alert(baseline)
        stop_event.wait(poll_interval)

def start_monitor_in_thread():
    stop_event = threading.Event()
    t = threading.Thread(target=monitor_registry, args=(stop_event,), daemon=True)
    t.start()
    return stop_event

# Optional: Sysmon event-based monitoring can be added separately using telemetry/log_parser.py
