import win32evtlog
import xml.etree.ElementTree as ET
import logging
import time

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

# Sysmon Event IDs (common ransomware-relevant ones)
SYSMON_EVENTS = {
    1: "Process creation",
    11: "File create",
    13: "Registry modification",
    23: "FileDelete",
    25: "ProcessTampering",
}

def parse_event_xml(event):
    """Extract useful details from Sysmon event XML"""
    try:
        xml_str = event.StringInserts[-1] if event.StringInserts else ""
        xml_data = ET.fromstring(event.StringInserts[0]) if event.StringInserts else None
        return {
            "EventID": event.EventID,
            "TimeGenerated": event.TimeGenerated.Format(),
            "Computer": event.ComputerName,
            "Source": event.SourceName,
            "Data": event.StringInserts,
            "XML": xml_str if xml_str else "N/A"
        }
    except Exception as e:
        logging.error(f"Error parsing event XML: {e}")
        return None

def monitor_sysmon_logs():
    """Continuously monitor Sysmon logs for suspicious activity"""
    server = "localhost"
    logtype = "Microsoft-Windows-Sysmon/Operational"
    hand = win32evtlog.OpenEventLog(server, logtype)

    logging.info("🔍 Monitoring Sysmon logs for ransomware-like activity...")

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    offset = 0

    while True:
        events = win32evtlog.ReadEventLog(hand, flags, offset)
        if events:
            for event in events:
                if event.EventID in SYSMON_EVENTS:
                    details = parse_event_xml(event)
                    if details:
                        logging.warning(f"⚠️ Sysmon Event Detected: {SYSMON_EVENTS[event.EventID]} | {details}")
        time.sleep(5)

if __name__ == "__main__":
    monitor_sysmon_logs()
