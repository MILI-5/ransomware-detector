# detector/utils.py
"""
Helper utilities for the ransomware detector.
Contains: load_rules, sha256_of_file, record_write (shared), simple state storage.
"""

import os
import time
import hashlib
import logging
from collections import deque, defaultdict
import yaml
from .alerts import send_alert  # local alerts wrapper

logger = logging.getLogger("ransom-utils")
logger.setLevel(logging.INFO)

# Shared state
recent_writes = deque()  # (timestamp, path, pid)
per_process_counts = defaultdict(lambda: deque())
file_hash_cache = {}

# Default config (overwritten by rules.yml)
DEFAULTS = {
    "WATCH_PATHS": [r"C:\Users\Public", r"C:\Users\%USERNAME%\Documents"],
    "MASS_WRITE_THRESHOLD": 50,
    "MASS_WRITE_WINDOW_SEC": 10,
    "HASH_SAMPLE_LIMIT": 1000,
    "RANSOM_NOTE_PATTERNS": ["README", "HOW_TO_DECRYPT", "RECOVER_FILES", "README."],
    "SUSPICIOUS_EXTENSIONS": [".locked", ".crypt", ".enc", ".crypted", ".aes", ".HAes"],
    "ENTROPY_THRESHOLD": 7.5
}

def load_rules(path="detector/rules.yml"):
    try:
        with open(path, "r") as f:
            rules = yaml.safe_load(f) or {}
    except FileNotFoundError:
        logger.warning("rules.yml not found; loading defaults")
        rules = {}
    # merge defaults
    config = DEFAULTS.copy()
    config.update(rules.get("config", {}))
    # bring other named rules through
    config["rules"] = rules
    return config

def sha256_of_file(path, max_bytes=5_000_000):
    """Compute SHA256 of file (limit bytes to avoid hashing huge files)."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            total = 0
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
                if total >= max_bytes:
                    break
        return h.hexdigest()
    except Exception:
        return None

def record_write(path, get_pid_func=None, config=None):
    """
    Record a file write event and apply basic rules:
     - mass-write detection
     - ransom-note name detection
     - suspicious extension detection
     - store sample hash
    """
    config = config or load_rules()
    now = time.time()
    pid = 0
    if get_pid_func:
        try:
            pid = get_pid_func(path) or 0
        except Exception:
            pid = 0

    recent_writes.append((now, path, pid))
    per_process_counts[pid].append(now)

    # Trim global deque
    cutoff = now - config["MASS_WRITE_WINDOW_SEC"]
    while recent_writes and recent_writes[0][0] < cutoff:
        recent_writes.popleft()

    # Trim per-process deques
    for p, dq in list(per_process_counts.items()):
        while dq and dq[0] < cutoff:
            dq.popleft()
        if not dq:
            del per_process_counts[p]

    # Evaluate mass write
    if len(recent_writes) >= config["MASS_WRITE_THRESHOLD"]:
        sample_files = [os.path.basename(x[1]) for x in list(recent_writes)[-10:]]
        payload = {
            "type": "mass_write",
            "count": len(recent_writes),
            "window_s": config["MASS_WRITE_WINDOW_SEC"],
            "samples": sample_files
        }
        logger.warning("Mass write detected: %d writes in %ds", len(recent_writes), config["MASS_WRITE_WINDOW_SEC"])
        send_alert(payload)

    # Per-process spike
    if pid and len(per_process_counts.get(pid, [])) >= (config["MASS_WRITE_THRESHOLD"] // 2):
        payload = {"type": "process_spike", "pid": pid, "count": len(per_process_counts.get(pid, []))}
        logger.warning("High write rate by pid %d: %d writes", pid, payload["count"])
        send_alert(payload)

    # Ransom-note pattern
    base = os.path.basename(path).upper()
    for patt in config["RANSOM_NOTE_PATTERNS"]:
        if patt.upper() in base:
            payload = {"type": "ransom_note", "path": path}
            logger.warning("Possible ransom note created: %s", path)
            send_alert(payload)
            break

    # Suspicious extension
    _, ext = os.path.splitext(path)
    if ext and ext.lower() in [e.lower() for e in config["SUSPICIOUS_EXTENSIONS"]]:
        payload = {"type": "suspicious_ext", "path": path, "ext": ext}
        logger.warning("Suspicious extension observed: %s on %s", ext, path)
        send_alert(payload)

    # Hash sample
    if len(file_hash_cache) < config["HASH_SAMPLE_LIMIT"] and os.path.isfile(path):
        try:
            st = os.path.getmtime(path)
            cached = file_hash_cache.get(path)
            if not cached or cached[1] != st:
                h = sha256_of_file(path)
                if h:
                    file_hash_cache[path] = (h, st)
        except Exception:
            pass
