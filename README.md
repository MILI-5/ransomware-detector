# Ransomware Behavior Analysis & Detection

This project safely simulates ransomware-like behaviors in a controlled VM and builds a Python-based detection tool.
It does **not** use real ransomware. Instead, safe simulations (e.g., Atomic Red Team) are used.

## Features
- File integrity & behavior monitoring using Python (watchdog + psutil)
- Rule-based detection of ransomware-like activity
- Sysmon & Procmon telemetry collection for deep analysis
- Incident reporting templates

## Safety
- Run only in isolated virtual machines (VMs).
- Never run real ransomware — only safe simulation frameworks.

See `vm_setup.md` for environment setup.
