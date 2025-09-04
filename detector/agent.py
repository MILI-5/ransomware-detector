"""
Main orchestrator:
 - Starts filesystem watcher (watchdog)
 - Spawns process monitor
 - Spawns registry monitor
 - Optionally starts telemetry log parser (Sysmon)
"""

import os
import logging
import time
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from . import utils
from .process_monitor import start_monitor_in_thread
from .registry_monitor import start_monitor_in_thread as start_registry_thread
from .alerts import alert   # ✅ Import alerts properly

# Optionally import sysmon parser if present
try:
    from telemetry.log_parser import monitor_sysmon_logs
    SYS_PARSER_AVAILABLE = True
except Exception:
    SYS_PARSER_AVAILABLE = False

logger = logging.getLogger("agent")
logger.setLevel(logging.INFO)


class FSHandler(FileSystemEventHandler):
    def __init__(self, config):
        super().__init__()
        self.config = config

    def on_created(self, event):
        if event.is_directory:
            return
        logger.debug("created %s", event.src_path)
        utils.record_write(event.src_path, get_pid_func=None, config=self.config)

        # ✅ Example detection rule: ransom note
        if "README" in os.path.basename(event.src_path).upper():
            alert("Possible Ransom Note", f"File created: {event.src_path}")

    def on_modified(self, event):
        if event.is_directory:
            return
        logger.debug("modified %s", event.src_path)
        utils.record_write(event.src_path, get_pid_func=None, config=self.config)

    def on_moved(self, event):
        if event.is_directory:
            return
        logger.debug("moved %s -> %s", event.src_path, event.dest_path)
        utils.record_write(event.dest_path, get_pid_func=None, config=self.config)


def start_filesystem_watch(config):
    watch_paths = config.get("WATCH_PATHS", utils.DEFAULTS["WATCH_PATHS"])
    # expand env and user
    final_paths = []
    for p in watch_paths:
        p2 = os.path.expandvars(p)
        p2 = os.path.expanduser(p2)
        if os.path.isdir(p2):
            final_paths.append(p2)
        else:
            logger.warning("Watch path not found: %s (skipping)", p2)
    if not final_paths:
        logger.error("No valid watch paths. Edit detector/rules.yml or utils.DEFAULTS.")
        return None

    observer = Observer()
    handler = FSHandler(config)
    for p in final_paths:
        observer.schedule(handler, path=p, recursive=True)
        logger.info("INFO: Watching: %s", p)
    observer.start()
    return observer


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
    config = utils.load_rules()

    # Start monitors
    proc_stop = start_monitor_in_thread()
    reg_stop = start_registry_thread()
    sys_stop_event = None
    sys_thread = None

    if SYS_PARSER_AVAILABLE:
        sys_stop_event = threading.Event()

        def run_sysmon():
            try:
                monitor_sysmon_logs()
            except Exception as e:
                logger.exception("Sysmon parser failed: %s", e)

        sys_thread = threading.Thread(target=run_sysmon, daemon=True)
        sys_thread.start()
        logger.info("Sysmon log parser started")

    # Start filesystem watch
    observer = start_filesystem_watch(config)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Shutting down...")
    finally:
        if observer:
            observer.stop()
            observer.join()
        if proc_stop:
            proc_stop.set()
        if reg_stop:
            reg_stop.set()
        if sys_stop_event:
            sys_stop_event.set()


if __name__ == "__main__":
    main()
