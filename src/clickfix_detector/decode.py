"""Takes the disguise off a command. Every layer that was found is kept, and nothing is ever run."""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a\u202b\u202c\u202d\u202e"))
B64 = re.compile(r"(?<![\w+/=])([A-Za-z0-9+/]{16,}={0,2})(?![\w+/=])")
CONCAT = re.compile(r"""(['"])\s*\+\s*(['"])""")
CHARS = re.compile(r"(?:\[char\]\s*(?:0x[0-9a-f]+|\d+)\s*\+?\s*){3,}", re.I)
CHAR_LIST = re.compile(r"\(?((?:\d{2,3}\s*,\s*){5,}\d{2,3})\)?")


def _text(raw: bytes) -> str | None:
    """Readable text or None. PowerShell uses UTF-16."""
    tries = ("utf-16-le", "utf-8") if len(raw) > 3 and raw[1:8:2].count(0) >= 2 else ("utf-8",)
    for enc in tries:
        try:
            s = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if s and sum(c.isprintable() or c in "\r\n\t" for c in s) / len(s) > 0.95:
            return s
    return None


def plain(cmd: str) -> str:
    """The same command without tricks that a shell ignores."""
    s = cmd.translate(ZERO_WIDTH).replace("\u00a0", " ")
    s = re.sub(r"\^(?=\S)", "", s)                       # cmd: p^o^w^e^r
    s = re.sub(r"`(?=[A-Za-z-])", "", s)                 # PowerShell: i`e`x
    s = re.sub(r"(?<=\w)(?:''|\"\")(?=\w)", "", s)       # po""wershell
    s = CONCAT.sub(lambda m: "" if m[1] == m[2] else m[0], s)   # 'ht' + 'tp'
    return re.sub(r"[ \t]+", " ", s).strip()


def _inner(s: str) -> list[str]:
    out = []
    for m in B64.finditer(s):
        word = m[1]
        if re.fullmatch(r"[a-fA-F0-9]+|[a-z]+|[A-Z]+|[\w]*/[\w/]*[a-z]{4,}", word):
            continue    # a hash, a word or a path
        for w in (word, word[::-1]):   # "rev" is used against simple rules
            try:
                text = _text(base64.b64decode(w + "=" * (-len(w) % 4), validate=True))
            except (binascii.Error, ValueError):
                continue
            if text and len(text) > 5:
                out.append(text)
                break
    for m in CHARS.finditer(s):
        out.append("".join(chr(int(n, 0) & 0x10FFFF) for n in re.findall(r"0x[0-9a-f]+|\d+", re.sub(r"\[char\]", " ", m[0], flags=re.I), re.I)))
    for m in CHAR_LIST.finditer(s):
        nums = [int(n) for n in m[1].split(",")]
        if all(9 <= n < 127 for n in nums):
            out.append("".join(map(chr, nums)))
    if re.search(r"%[0-9a-f]{2}", s, re.I):
        out.append(unquote(s))
    return out


def layers(cmd: str, depth: int = 4) -> list[str]:
    """[the command without tricks, what was hidden in it, what was hidden in that, ...]"""
    out, todo = [], [(plain(cmd), 0)]
    while todo:
        s, d = todo.pop(0)
        if not s or s in out or len(out) > 40:
            continue
        out.append(s)
        if d < depth:
            todo += [(plain(x), d + 1) for x in _inner(s)]
    return out
