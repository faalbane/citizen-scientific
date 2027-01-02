"""Run hostile.py with and without walls and print one table."""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from csci.runtime import lockdown_macos

V1 = "(version 1)(deny default)"
EXTRA = "(deny process-info* nvram* iokit-get-properties file-map-executable)"
WALLS = {
    "none": "",
    "v1": V1,
    "v1x": V1 + EXTRA,
    "ours": lockdown_macos.profile(),
    "warm": lockdown_macos.profile(),
}
results = {}
for wall, profile in WALLS.items():
    place = Path(tempfile.mkdtemp(dir="/private/tmp"))
    server = socket.create_server(("127.0.0.1", 0))
    unix = socket.socket(socket.AF_UNIX)
    unix.bind(str(place / "socket"))
    unix.listen()
    for listener in (server, unix):
        threading.Thread(target=lambda s=listener: [s.accept() for _ in range(10)], daemon=True).start()
    file = place / "profile.sb"
    file.write_text(profile)
    keychain = str(place / "test.keychain-db")
    for command in (
        ["security", "create-keychain", "-p", "x", keychain],
        ["security", "unlock-keychain", "-p", "x", keychain],
        ["security", "add-generic-password", "-a", "me", "-s", "csci-test", "-w", "hunter2", "-A", keychain],
    ):
        made = subprocess.run(command, capture_output=True, text=True, check=False)
        if made.returncode:
            print(command, made.stderr)
    results[wall] = {}
    start = []
    while True:
        done = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("hostile.py")), wall, str(place), str(server.getsockname()[1]), str(file), *start],
            capture_output=True, text=True, check=False, timeout=100, cwd=place,
        )
        last = ""
        for line in done.stdout.splitlines():
            try:
                found = json.loads(line)
                results[wall] |= found
                last = next(iter(found))
            except ValueError:
                print(wall, "said", line)
        if done.stderr:
            print(wall, done.stderr[-1500:])
        if done.returncode == 0 or not last:
            break
        results[wall][last] = f"ENDED by {done.returncode}"
        names = list(results["none"])
        if last not in names or names.index(last) + 1 >= len(names):
            break
        start = [names[names.index(last) + 1]]
    subprocess.run(["security", "delete-keychain", keychain], check=False, capture_output=True)
    shutil.rmtree(place, ignore_errors=True)
names = list(results["none"])
for name in names:
    row = [results[wall].get(name, "-") for wall in WALLS]
    print(f"{name[:40]:40} " + " | ".join(f"{cell[:34]:34}" for cell in row))
