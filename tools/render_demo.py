#!/usr/bin/env python3
"""Run real commands and render their output as an animated terminal SVG.

Nothing in the SVG is typed by hand: every output line comes from running the
command in `run` (or `cmd` if `run` is not set) during this script's execution.
Long outputs are cut to `max_lines` and the cut is shown in the SVG.

Usage:
    python tools/render_demo.py docs/demo/demo.json

Spec (JSON):
{
  "title": "iacscan demo",
  "out": "docs/demo/demo.svg",
  "cwd": ".",                       # relative to the spec file's repo root (cwd of the call)
  "width_cols": 96,
  "steps": [
    {"cmd": "python -m iacscan examples/bad.json", "max_lines": 18, "keep": "head"},
    {"cmd": "echo $?", "run": "python -c \"...\""}
  ]
}
Standard library only. SMIL animation, so it plays inside GitHub's <img> rendering.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from xml.sax.saxutils import escape

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CHAR_W = 8.4
LINE_H = 19
FONT = 14
PAD_X = 16
TOP = 44
TYPE_CPS = 38  # typing speed, characters per second
OUT_LPS = 30  # output speed, lines per second
PAUSE_AFTER_CMD = 0.35
PAUSE_AFTER_OUT = 1.1
HOLD_END = 5.0

RED = re.compile(r"\b(FAIL(ED)?|DENIED|denied|BLOCKED|blocked|CRITICAL|critical|HIGH|high|ERROR|forbidden|Forbidden|violation)\b")
GREEN = re.compile(r"\b(PASS(ED)?|passed|OK|ok|clean|No findings|0 findings|satisfied|Satisfied)\b")
YELLOW = re.compile(r"\b(WARN(ING)?|MEDIUM|medium|DETECTED|detected|ALERT|alert|partial|Partial)\b")


def run_step(step: dict, cwd: Path) -> tuple[list[str], int, float]:
    cmd = step.get("run", step["cmd"])
    env = dict(os.environ, PYTHONIOENCODING="utf-8", NO_COLOR="1", COLUMNS="120", PYTHONUTF8="1")
    t0 = time.perf_counter()
    p = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, env=env)
    dt = time.perf_counter() - t0
    text = (p.stdout + p.stderr).decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    lines = [ANSI.sub("", ln).rstrip() for ln in text.split("\n")]
    while lines and not lines[-1]:
        lines.pop()
    return lines, p.returncode, dt


def wrap(line: str, cols: int) -> list[str]:
    line = line.expandtabs(4)
    if len(line) <= cols:
        return [line]
    pad = " " * min(len(line) - len(line.lstrip()), cols // 2)
    return textwrap.wrap(line.strip(), width=cols, initial_indent=pad, subsequent_indent=pad + "  ",
                         break_on_hyphens=False) or [line[:cols]]


def cut(lines: list[str], n: int, keep: str) -> list[str]:
    if n <= 0 or len(lines) <= n:
        return lines
    hidden = len(lines) - n
    note = f"[... {hidden} more lines, see full output in the repo ...]"
    if keep == "tail":
        return [note] + lines[-n:]
    if keep == "both":
        h = n // 2
        return lines[:h] + [note] + lines[-(n - h):]
    return lines[:n] + [note]


def colour(line: str) -> str:
    if line.startswith("[... "):
        return "#6e6e6e"
    if RED.search(line):
        return "#ff6b5e"
    if YELLOW.search(line):
        return "#d9b44a"
    if GREEN.search(line):
        return "#8fd18f"
    return "#d0d0d0"


def main() -> int:
    spec_path = Path(sys.argv[1])
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    root = Path.cwd()
    cwd = (root / spec.get("cwd", ".")).resolve()
    cols = int(spec.get("width_cols", 96))
    prompt = spec.get("prompt", "$ ")

    # rows: (kind, text, start_time, end_time)
    rows: list[tuple[str, str, float, float]] = []
    t = 0.6
    log = []
    for step in spec["steps"]:
        out, rc, dt = run_step(step, cwd)
        log.append({"cmd": step["cmd"], "exit": rc, "seconds": round(dt, 2), "lines": len(out)})
        if step.get("expect_exit") is not None and rc != step["expect_exit"]:
            print(f"step failed: {step['cmd']} exited {rc}\n" + "\n".join(out[-30:]), file=sys.stderr)
            return 1
        typed = prompt + step["cmd"]
        dur = max(0.4, len(step["cmd"]) / TYPE_CPS)
        for i, seg in enumerate(wrap(typed, cols)):
            rows.append(("cmd", seg, t, t + dur))
        t += dur + PAUSE_AFTER_CMD
        shown = cut(out, int(step.get("max_lines", 20)), step.get("keep", "head"))
        for ln in shown:
            c = colour(ln)
            for seg in wrap(ln, cols):
                rows.append(("out:" + c, seg, t, t))
                t += 1.0 / OUT_LPS
        t += PAUSE_AFTER_OUT
    rows.append(("cursor", prompt, t, t))
    total = t + HOLD_END

    width = int(PAD_X * 2 + cols * CHAR_W)
    height = int(TOP + LINE_H * len(rows) + 16)

    def kt(x: float) -> str:
        return f"{min(max(x / total, 0.0), 1.0):.5f}"

    accent = spec.get("accent", "#e8590c")
    label = escape(spec.get("title", ""))
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{label}">',
        f"<title>{label}</title>",
        '<style>text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:14px;white-space:pre}'
        '.lab{font-family:"Arial Narrow","Roboto Condensed","Helvetica Neue",Arial,sans-serif;font-stretch:condensed;font-size:12px}</style>',
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" fill="#000" stroke="#3a3a3a"/>',
        f'<line x1="0" y1="26.5" x2="{width}" y2="26.5" stroke="#3a3a3a"/>',
        f'<rect x="0" y="0" width="4" height="26" fill="{accent}"/>',
        f'<text class="lab" x="{PAD_X}" y="18" fill="#bdbdbd">{label}</text>',
        f'<text class="lab" x="{width - PAD_X}" y="18" fill="#6e6e6e" text-anchor="end">recorded from a real run</text>',
        "<defs>",
    ]
    clips = []
    body = []
    for i, (kind, text, start, end) in enumerate(rows):
        y = TOP + LINE_H * i
        vis = f'<animate attributeName="opacity" values="0;1;1" keyTimes="0;{kt(start)};1" calcMode="discrete" dur="{total:.2f}s" repeatCount="indefinite"/>'
        if kind == "cmd":
            w = len(text) * CHAR_W + 2
            clips.append(
                f'<clipPath id="c{i}"><rect x="{PAD_X}" y="{y - 15}" height="{LINE_H}" width="0">'
                f'<animate attributeName="width" values="0;0;{w:.1f};{w:.1f}" keyTimes="0;{kt(start)};{kt(end)};1" dur="{total:.2f}s" repeatCount="indefinite"/>'
                f"</rect></clipPath>"
            )
            p = len(prompt)
            body.append(
                f'<text x="{PAD_X}" y="{y}" clip-path="url(#c{i})">'
                f'<tspan fill="{accent}">{escape(text[:p])}</tspan><tspan fill="#ffffff">{escape(text[p:])}</tspan></text>'
            )
        elif kind == "cursor":
            body.append(
                f'<g opacity="0">{vis}<text x="{PAD_X}" y="{y}" fill="{accent}">{escape(text)}</text>'
                f'<rect x="{PAD_X + len(text) * CHAR_W}" y="{y - 13}" width="8" height="16" fill="#ffffff">'
                f'<animate attributeName="opacity" values="1;0;1" dur="1s" repeatCount="indefinite"/></rect></g>'
            )
        else:
            body.append(f'<text x="{PAD_X}" y="{y}" fill="{kind[4:]}" opacity="0">{escape(text)}{vis}</text>')
    parts += clips + ["</defs>"] + body + ["</svg>"]
    out = root / spec["out"]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(parts) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"out": str(spec["out"]), "loop_seconds": round(total, 1), "steps": log}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
