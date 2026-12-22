"""Looks for ClickFix in process logs (Sysmon event 1, Windows 4688, or Elastic) and in the Run history."""

from __future__ import annotations

import json
import re
from typing import Any, Iterable, Iterator

from .command import Result, Signal, check_command

IMAGE = ("Image", "NewProcessName", "process.executable", "image")
PARENT = ("ParentImage", "ParentProcessName", "process.parent.executable", "parent_image")
CMD = ("CommandLine", "ProcessCommandLine", "process.command_line", "command_line", "cmdline")
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "rundll32.exe", "msiexec.exe", "curl.exe", "wscript.exe", "cscript.exe",
          "certutil.exe", "regsvr32.exe", "finger.exe", "bitsadmin.exe", "pcalua.exe", "conhost.exe", "wt.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe"}


def field(event: Any, names: Iterable[str]) -> str:
    nested = [event]
    if isinstance(event, dict):
        # exports of winlogbeat and evtx tools wrap the fields
        for path in (("winlog", "event_data"), ("Event", "EventData"), ("EventData",), ("_source",), ("_source", "winlog", "event_data")):
            cur = event
            for p in path:
                cur = cur.get(p) if isinstance(cur, dict) else None
            if isinstance(cur, dict):
                nested.append(cur)
    for obj in nested:
        for name in names:
            cur = obj.get(name) if isinstance(obj, dict) else None
            if cur is None:
                cur = obj
                for p in name.split("."):
                    cur = cur.get(p) if isinstance(cur, dict) else None
            if isinstance(cur, str) and cur:
                return cur
    return ""


def base(path: str) -> str:
    return re.split(r"[\\/]", path.strip('"'))[-1].lower()


def check_events(events: Iterable[tuple[str, dict]], minimum: int = 35) -> Iterator[tuple[str, str, Result]]:
    """Yields (place, command line, result)."""
    for place, ev in events:
        cmd = field(ev, CMD)
        if not cmd:
            continue
        image, parent = base(field(ev, IMAGE)), base(field(ev, PARENT))
        r = check_command(cmd)
        if image in SHELLS and parent == "explorer.exe" and r.score:
            # Win + R and the address bar both start programs from explorer.exe
            r.signals.append(Signal("from-explorer", 20, "started by explorer.exe, like something that was typed into the Run window", "T1204.004", parent))
        elif image in SHELLS and parent in BROWSERS:
            r.signals.append(Signal("from-browser", 25, "started by a browser", "T1204", parent))
        r.score = min(100, sum(s.points for s in r.signals))
        if r.score >= minimum:
            yield place, cmd, r


def read_jsonl(path: str) -> Iterator[tuple[str, dict]]:
    """One JSON object per line, or one JSON list."""
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        first = f.read(1)
        f.seek(0)
        if first == "[":
            for i, ev in enumerate(json.load(f), 1):
                if isinstance(ev, dict):
                    yield f"{path}#{i}", ev
            return
        for n, line in enumerate(f, 1):
            if line.strip():
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if isinstance(ev, dict):
                    yield f"{path}:{n}", ev


MRU = re.compile(r'^\s*"?([a-z])"?\s*(?:=|\s+REG_SZ\s+)\s*"?(.*?)"?\s*$')


def check_runmru(text: str) -> list[tuple[str, str, Result]]:
    """The Run window remembers the last commands. Reads the output of
    reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU or an exported .reg file."""
    out = []
    for line in text.replace("\x00", "").splitlines():
        m = MRU.match(line)
        if m:
            cmd = m[2].replace('\\"', '"').replace("\\\\", "\\")
            cmd = re.sub(r"\\1$", "", cmd)     # Windows ends every entry with \1
            out.append((m[1], cmd, check_command(cmd)))
    return out
