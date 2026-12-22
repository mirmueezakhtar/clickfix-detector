"""Checks one command, like the text that a web page put into the clipboard."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .decode import layers


@dataclass
class Signal:
    id: str
    points: int
    text: str
    attack: str = ""      # MITRE ATT&CK technique
    where: str = ""


@dataclass
class Result:
    score: int = 0
    signals: list[Signal] = field(default_factory=list)
    layers: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "malicious" if self.score >= 70 else "suspicious" if self.score >= 35 else "clean"

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "score": self.score, "signals": [s.__dict__ for s in self.signals],
                "decoded": self.layers[1:], "urls": self.urls}


URL = re.compile(r"""\b(?:https?|ftp)://[^\s'"<>|)`;,]+""", re.I)
_FETCH_PS = r"\b(?:irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|downloadfile|downloaddata|start-bitstransfer|net\.webclient|curl(?:\.exe)?|wget)\b"
_RUN_PS = r"\b(?:iex|invoke-expression|invoke-command|\[scriptblock\]::create|start-process|saps)\b"

# id, points, pattern, text, technique
RULES = [
    ("fetch-and-run", 60, rf"{_FETCH_PS}[\s\S]*\|\s*{_RUN_PS}|{_RUN_PS}[\s\S]{{0,40}}{_FETCH_PS}", "downloads code and runs it at once", "T1059.001"),
    ("pipe-to-shell", 45, r"\b(?:curl|wget)\b[^\n]*\|\s*(?:nohup\s+)?(?:sudo\s+)?(?:env\s+)?(?:ba|z|da)?sh\b", "sends a download straight into a shell", "T1059.004"),
    ("decode-to-shell", 60, r"(?:base64\s+(?:-d|-D|--decode)|openssl\s+(?:enc|base64)\b[^|]*-d|\brev\b)[^\n]*\|\s*(?:ba|z|da)?sh\b|(?:eval|bash\s+-c|zsh\s+-c)\s*[\"']?\$\([^)]*base64", "decodes hidden text and runs it", "T1140"),
    ("shell-download", 45, r"\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:\$|<)\(\s*curl", "runs the result of a download", "T1059.004"),
    ("mshta-remote", 70, r"\bmshta(?:\.exe)?\b[\"']?\s+[\"']?(?:https?:|javascript:|vbscript:)", "mshta runs a script from the web", "T1218.005"),
    ("rundll32-remote", 70, r"\brundll32(?:\.exe)?\b[^\n]*(?:\\\\[^\s\\]+(?:@\w+)?\\|javascript:|davwwwroot)", "rundll32 loads a file from another computer", "T1218.011"),
    ("regsvr32-remote", 70, r"\bregsvr32(?:\.exe)?\b[^\n]*/i:\s*https?:", "regsvr32 runs a script from the web", "T1218.010"),
    ("msiexec-remote", 60, r"\bmsiexec(?:\.exe)?\b[^\n]*(?:/|-)(?:i|package)\s*[\"']?https?:", "installs a program straight from the web", "T1218.007"),
    ("certutil", 60, r"\bcertutil(?:\.exe)?\b[^\n]*-(?:urlcache|decode|verifyctl)", "certutil is used to download or decode", "T1105"),
    ("finger", 70, r"\bfinger(?:\.exe)?\s+\S*@\S+", "finger is used to fetch commands", "T1105"),
    ("bitsadmin", 50, r"\bbitsadmin(?:\.exe)?\b[^\n]*/transfer", "bitsadmin is used to download", "T1197"),
    ("proxy-launch", 35, r"\b(?:pcalua|conhost|forfiles|wmic\s+process\s+call\s+create|ssh[^\n]*proxycommand)\b[^\n]*\b(?:powershell|cmd|mshta|curl)\b", "starts a shell through another Windows program", "T1202"),
    ("encoded", 35, r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-e(?:nc?|ncodedcommand|c)?\s+[\"']?[A-Za-z0-9+/=]{16,}", "encoded PowerShell", "T1027.010"),
    ("hidden-window", 25, r"\s-w(?:in(?:dowstyle)?)?\s+(?:h(?:idden)?|1)\b|\bwindowstyle\s*=?\s*hidden", "hides its window", "T1564.003"),
    ("policy-bypass", 10, r"\s-e(?:x(?:ecutionpolicy)?|p)\s+(?:bypass|unrestricted)", "switches off the script policy", "T1059.001"),
    ("temp-exe", 30, r"(?:%temp%|\$env:temp|%appdata%|\$env:appdata|/tmp/|\\temp\\)[^\s\"';&|]*\.(?:exe|dll|js|vbs|bat|ps1|scr|hta|msi)\b", "puts a program into a temporary folder", "T1105"),
    ("defender", 60, r"add-mppreference\s+-exclusion|set-mppreference[^\n]*-disable", "switches off parts of Windows Defender", "T1562.001"),
    ("osascript", 40, r"\bosascript\b[^\n]*(?:-e|do shell script|display dialog)", "runs AppleScript, often to ask for the Mac password", "T1059.002"),
    ("quarantine", 40, r"\bxattr\b[^\n]*(?:-c\b|-d\s+com\.apple\.quarantine)", "removes the download warning of macOS", "T1553.001"),
    ("webdav", 45, r"\bnet\s+use\b[^\n]*(?:https?:|\\\\[^\s\\]+@(?:ssl|\d+))|\\\\[\w.-]+@(?:ssl|\d+)\\", "opens a web folder as a drive", "T1021.002"),
]
RULES = [(i, p, re.compile(r, re.I), t, a) for i, p, r, t, a in RULES]

LURE = re.compile(r"(?:#|rem\b|::|echo|<#|//)\s*[^\n]*?((?:i am|i'm|you are|verify|verification|not a)\b[^\n]{0,30}\b(?:human|robot|bot)|"
                  r"(?:re)?captcha|cloudflare|ray\s*id|human verification|security check)", re.I)
RAW_IP = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}\b|https?://(?:0x[0-9a-f]+|\d{8,10})\b", re.I)
TRICKS = re.compile(r"(?:\w\^){3,}|(?:[A-Za-z]`){2,}|(?:'[^']{1,8}'\s*\+\s*){2,}")


def refang(text: str) -> str:
    """Reports write hxxp and [.] so that nobody clicks. Here it must match again."""
    return re.sub(r"\bhxxp", "http", text, flags=re.I).replace("[.]", ".").replace("[:]", ":")


def check_command(cmd: str) -> Result:
    cmd = refang(cmd)
    r = Result(layers=layers(cmd))
    seen: set[str] = set()

    def add(id: str, points: int, text: str, attack: str = "", where: str = "") -> None:
        if id not in seen:
            seen.add(id)
            r.signals.append(Signal(id, points, text, attack, where[:160]))

    for depth, layer in enumerate(r.layers):
        for id, points, rx, text, attack in RULES:
            m = rx.search(layer)
            if m:
                add(id, points, text + (" (hidden inside)" if depth else ""), attack, m[0])
        for u in URL.findall(layer):
            if u not in r.urls:
                r.urls.append(u)
        if RAW_IP.search(layer):
            add("raw-ip", 25, "the address is a number and not a name", "T1105", RAW_IP.search(layer)[0])
    m = LURE.search(cmd)
    if m:
        add("lure-text", 40, "a comment pretends to be a human check, so that the user sees this and not the command", "T1204.004", m[0])
    if TRICKS.search(cmd) or any(ord(c) in {0x200B, 0x200C, 0x200D, 0x2060, 0x202E} for c in cmd):
        add("disguised", 30, "words are cut up so that simple filters miss them", "T1027")
    if re.search(r"\S {60,}\S", cmd):
        add("pushed-away", 30, "many spaces push a part out of the Run window", "T1204.004")
    if len(r.layers) > 1 and any(URL.search(x) or re.search(r"powershell|\bsh\b|exec|iex", x, re.I) for x in r.layers[1:]):
        add("hidden-content", 25, "contains encoded text with an address or a command", "T1027")
    r.score = min(100, sum(s.points for s in r.signals))
    r.signals.sort(key=lambda s: -s.points)
    return r
