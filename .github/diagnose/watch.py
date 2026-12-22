"""Temporary: run a command, print what it wrote, and end it with its children if it hangs."""

import subprocess
import sys
from pathlib import Path

limit, *command = sys.argv[1:]
log = Path("watched.txt")
with log.open("wb") as out:
    process = subprocess.Popen(command, stdout=out, stderr=out, stdin=subprocess.DEVNULL)
    try:
        code = process.wait(float(limit))
    except subprocess.TimeoutExpired:
        code = 99
        shown = ["powershell", "-NoProfile", "-Command", "Get-CimInstance Win32_Process | Sort-Object WorkingSetSize -Descending | Select-Object -First 25 ProcessId,ParentProcessId,WorkingSetSize,CommandLine | Format-List"]
        try:
            print(subprocess.run(shown, capture_output=True, timeout=60, text=True).stdout, flush=True)
        except subprocess.TimeoutExpired:
            print("cannot list processes", flush=True)
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], timeout=60, check=False)
sys.stdout.buffer.write(log.read_bytes()[-60000:])
print("exit", code, flush=True)
sys.exit(code)
