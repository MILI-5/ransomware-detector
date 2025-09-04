# VM Setup Instructions

1. Create an isolated Windows VM using VMware/VirtualBox/Hyper-V.
2. Disable shared folders and host-guest clipboard.
3. Take a snapshot before running any simulations.
4. Install Sysinternals Suite (Procmon, Sysmon).
5. Install Python 3.10+ with `pip install watchdog psutil python-dateutil`.
6. Clone this repo or copy files into VM.
7. Run the detector:
   ```bash
   python detector/agent.py
   ```
8. Use Atomic Red Team for safe ransomware-like simulation tests.
9. Revert snapshot after each simulation.
