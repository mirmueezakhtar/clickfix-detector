from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .command import Result, check_command
from .logs import check_events, check_runmru, read_jsonl
from .page import check_page
from .term import paint


def safe(text: str) -> str:
    """Addresses that nobody can click by accident, and no control characters."""
    text = text.replace("http", "hxxp").replace("://", "[:]//")
    return "".join(c if c.isprintable() else " " for c in text)


def show(r: Result, title: str = "") -> None:
    print(paint(f"{r.verdict.upper()}  {r.score}/100" + (f"  {title}" if title else "")))
    for s in r.signals:
        print(paint(f"  +{s.points:<3} {s.text}" + (f"  [{s.attack}]" if s.attack else "")))
    for x in r.layers[1:]:
        print(f"  decoded: {safe(x)[:300]}")
    for u in r.urls:
        print(f"  address: {safe(u)}")


def _ui(argv: list[str]) -> int:
    from .dashboard import APP, ACTIONS
    from .webapp import serve
    p = argparse.ArgumentParser(prog="clickfix-detector ui", description="Opens the dashboard in the browser.")
    p.add_argument("--port", type=int, default=0, help="default: a free one")
    p.add_argument("--no-browser", action="store_true", help="only print the address")
    a = p.parse_args(argv)
    return serve(APP, ACTIONS, a.port, not a.no_browser)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["ui"]:
        return _ui(argv[1:])
    p = argparse.ArgumentParser(prog="clickfix-detector", description="Finds ClickFix attacks. Nothing is ever run or downloaded.", epilog="'clickfix-detector ui' opens the dashboard in the browser.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--json", action="store_true")
    sub = p.add_subparsers(dest="what", required=True)
    c = sub.add_parser("command", help="check a command, for example what a page told you to paste")
    c.add_argument("text", nargs="?", help="the command in quotes, or - to read it from standard input", default="-")
    c = sub.add_parser("page", help="check saved web pages")
    c.add_argument("files", nargs="+")
    c = sub.add_parser("logs", help="check process logs (JSON lines)")
    c.add_argument("files", nargs="+")
    c.add_argument("--min", type=int, default=35, help="lowest score to report (default 35)")
    c = sub.add_parser("runmru", help="check the history of the Windows Run window")
    c.add_argument("file", nargs="?", default="-")
    a = p.parse_args(argv)

    found: list[tuple[str, Result]] = []
    try:
        if a.what == "command":
            found.append(("", check_command(sys.stdin.read() if a.text == "-" else a.text)))
        elif a.what == "page":
            for f in a.files:
                found.append((f, check_page(Path(f).read_text(encoding="utf-8", errors="replace"))))
        elif a.what == "logs":
            for f in a.files:
                found += [(f"{place}  {safe(cmd)[:120]}", r) for place, cmd, r in check_events(read_jsonl(f), a.min)]
        else:
            if a.file == "-":
                text = sys.stdin.read()
            else:
                raw = Path(a.file).read_bytes()
                text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
            found = [(f"{key}: {safe(cmd)[:120]}", r) for key, cmd, r in check_runmru(text)]
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if a.json:
        print(json.dumps([{"source": t, **r.to_dict()} for t, r in found], indent=2, ensure_ascii=False))
    else:
        for i, (title, r) in enumerate(found):
            if i:
                print()
            show(r, title)
        if not found:
            print("nothing found")
    return 1 if any(r.verdict != "clean" for _, r in found) else 0
