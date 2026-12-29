import ctypes
import string
import threading
import time
from pathlib import Path
from typing import Callable

DRIVE_REMOVABLE = 2 # Windows constant for USB/removable drives


def get_removable_drives() -> set[str]:
    """Returns a set of currently connected removable drive paths, e.g., {'E:\\', 'F:\\'}."""
    drives = set()
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for letter in string.ascii_uppercase:
        if bitmask & 1:
            root = f"{letter}:\\"
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(root)
            if drive_type == DRIVE_REMOVABLE:
                drives.add(root)
        bitmask >>= 1
    return drives


class USBMonitorThread(threading.Thread):
    def __init__(self, on_drive_inserted: Callable[[Path], None], poll_interval: float = 2.0):
        super().__init__(daemon=True)
        self.on_drive_inserted = on_drive_inserted
        self.poll_interval = poll_interval
        self._stop_event = threading.Event()
        self.known_drives = get_removable_drives()

    def stop(self):
        self._stop_event.set()

    def run(self):
        print(f"[USB MONITOR] Started. Currently connected removable drives: {self.known_drives}")
        while not self._stop_event.is_set():
            current_drives = get_removable_drives()
            new_drives = current_drives - self.known_drives

            for drive in new_drives:
                print(f"[USB MONITOR] New USB drive detected: {drive}")
                # Small pause so Windows finishes mounting the drive
                time.sleep(1.0)
                self.on_drive_inserted(Path(drive))

            self.known_drives = current_drives
            time.sleep(self.poll_interval)
