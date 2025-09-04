# detector/entropy_check.py
"""
Entropy calculation utilities for detecting encrypted files.
"""

import math
import os
import logging

logger = logging.getLogger("entropy")
logger.setLevel(logging.INFO)

def calculate_entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    entropy = 0.0
    length = len(data)
    for c in counts:
        if c == 0:
            continue
        p = c / length
        entropy -= p * math.log2(p)
    return entropy

def calculate_entropy(file_path, max_bytes=2_000_000):
    """Return entropy for a file. Reads up to max_bytes to avoid huge reads."""
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(max_bytes)
            return calculate_entropy_bytes(chunk)
    except Exception as e:
        logger.debug("Entropy calc failed for %s: %s", file_path, e)
        return 0.0

def is_high_entropy(file_path, threshold=7.5):
    ent = calculate_entropy(file_path)
    if ent >= threshold:
        logger.info("High entropy detected: %s -> %.3f", file_path, ent)
        return True, ent
    return False, ent
