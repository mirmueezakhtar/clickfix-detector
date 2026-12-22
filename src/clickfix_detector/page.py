"""Checks the source of a web page for the parts of a ClickFix lure."""

from __future__ import annotations

import html
import re

from .command import Result, Signal, check_command
from .decode import ZERO_WIDTH

# Fake pages write the same letters from other alphabets
LOOKALIKE = str.maketrans("аеорсухіјѕԁԛԝΑΒΕΗΙΚΜΝΟΡΤΧΥΖ", "aeopcyxijsdqwABEHIKMNOPTXYZ")
COPY = re.compile(r"navigator\.clipboard\.write(?:Text)?\s*\(|execCommand\s*\(\s*['\"]copy|clipboardData\.setData|setData\s*\(\s*['\"]text/plain", re.I)
STEPS = [
    ("run-dialog", 40, r"(?:win(?:dows)?(?:\s*(?:key|button|logo))?|⊞)\s*(?:\+|and|&|then)\s*r\b|open (?:the )?run (?:dialog|window|box)", "tells the visitor to open the Run window"),
    ("power-menu", 40, r"(?:win(?:dows)?(?:\s*(?:key|button))?|⊞)\s*(?:\+|and|&)\s*x\b", "tells the visitor to open the Windows admin menu"),
    ("terminal", 25, r"(?:open|launch|start|go to)\s+(?:the\s+|a\s+)?(?:terminal|powershell|command prompt|cmd)\b|(?:cmd|command|⌘)\s*(?:\+|and)?\s*space\b", "tells the visitor to open a terminal"),
    ("address-bar", 35, r"paste[^.]{0,60}(?:address bar|file explorer|explorer window)", "tells the visitor to paste into the Explorer address bar (FileFix)"),
    ("paste-enter", 20, r"(?:ctrl|control|cmd|⌘|command)\s*\+?\s*v\b[\s\S]{0,160}\benter\b|\bpaste\b[\s\S]{0,120}\b(?:press|hit)\b[\s\S]{0,20}\b(?:enter|return)\b", "tells the visitor to paste and press Enter"),
]
STEPS = [(i, p, re.compile(r, re.I), t) for i, p, r, t in STEPS]
HUMAN = re.compile(r"verify (?:that )?you(?:'re| are)? (?:a )?human|i(?:'m| am) not a robot|human verification|unusual (?:web )?traffic|checking (?:if the site connection|your browser)|"
                   r"complete (?:these|the) (?:verification )?steps|browser (?:is out of date|update required)|missing font", re.I)
CHAIN_RPC = re.compile(r"bsc-dataseed|bsc-testnet|polygon-rpc|mainnet\.base\.org|sepolia[\w.-]*\.(?:org|io|com)|eth_call", re.I)
STRING = re.compile(r"""(['"`])((?:\\.|(?!\1)[^\\])*)\1""", re.S)


def visible_text(source: str) -> str:
    s = re.sub(r"<(script|style|noscript|template)\b[\s\S]*?</\1\s*>|<!--[\s\S]*?-->", " ", source, flags=re.I)
    s = html.unescape(re.sub(r"</?(?:p|div|li|br|h\d|ol|ul|tr|td|section|button)\b[^>]*>", " ", s, flags=re.I))
    s = re.sub(r"<[^>]+>", "", s)            # "<b>W</b>in + R" must become one word
    return re.sub(r"\s+", " ", s.translate(ZERO_WIDTH).translate(LOOKALIKE))


def _unescape(s: str) -> str:
    s = re.sub(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1] or m[2], 16)), s)
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": ""}.get(m[1], m[1]), s)


def candidates(source: str) -> list[str]:
    """Texts that could be the command: strings in scripts, input values and code boxes."""
    out = []
    for script in re.findall(r"<script\b[^>]*>([\s\S]*?)</script\s*>", source, re.I):
        parts = [_unescape(m[2]) for m in STRING.finditer(script)]
        out += parts + ["".join(p for p in parts if len(p) < 400)[:8000]]    # the command can be put together from pieces
    out += [html.unescape(v) for v in re.findall(r"\b(?:value|data-[\w-]+|onclick)\s*=\s*\"([^\"]{12,})\"", source, re.I)]
    out += [html.unescape(re.sub(r"<[^>]+>", "", v)) for v in re.findall(r"<(?:code|pre|textarea)\b[^>]*>([\s\S]*?)</(?:code|pre|textarea)>", source, re.I)]
    return [c for c in out if len(c) >= 12]


def check_page(source: str) -> Result:
    text, r = visible_text(source), Result()
    lower = text.lower()
    for id, points, rx, what in STEPS:
        m = rx.search(text)
        if m:
            r.signals.append(Signal(id, points, what, "T1204.004", m[0][:120]))
    steps = bool(r.signals)
    # real install guides also say "open a terminal", but never "press Win + R" and prove that you are human
    typical = bool({"run-dialog", "power-menu", "address-bar"} & {s.id for s in r.signals} or HUMAN.search(text))
    copies = COPY.search(source)
    if HUMAN.search(text):
        r.signals.append(Signal("human-check", 20 if steps else 5, "looks like a human check or an error message", "T1566", HUMAN.search(text)[0]))
    if copies:
        r.signals.append(Signal("clipboard", 25 if steps else 5, "puts something into the clipboard", "T1115", copies[0]))
    best = max((check_command(c) for c in candidates(source)), key=lambda x: x.score, default=Result())
    if best.score >= 35:
        # an install guide shows commands too, so without the other signs this counts less
        weight = 1.0 if copies and typical else 0.6
        r.signals.append(Signal("command", int(min(60, best.score) * weight), f"contains a {best.verdict} command: " + ", ".join(s.id for s in best.signals), "T1059", best.layers[0][:160]))
        r.layers, r.urls = best.layers, best.urls
    if CHAIN_RPC.search(source) and (steps or copies):
        r.signals.append(Signal("blockchain", 25, "loads content from a blockchain, used to hide where it comes from", "T1102", CHAIN_RPC.search(source)[0]))
    if steps and lower != re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", source)).lower() and re.search(r"[\u200b-\u200d\u2060]", source):
        r.signals.append(Signal("invisible", 15, "invisible characters between the letters", "T1027"))
    r.score = min(100 if typical else 65, sum(s.points for s in r.signals))
    r.signals.sort(key=lambda s: -s.points)
    return r
