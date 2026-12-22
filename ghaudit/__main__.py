"""CLI.

  python -m ghaudit .github/workflows               human-readable report
  python -m ghaudit .github/workflows --sarif out.sarif   for GitHub code scanning
  --fail-on high    exit 1 if any finding is at or above this severity (default: high)

Exit codes: 0 no finding at or above --fail-on, 1 at least one, 2 the target does not exist
or a file in it could not be audited. On exit 2 no SARIF is written: an upload that leaves a
file out would read as "fixed" and close its open alerts.
"""
import argparse
import json
import sys
from pathlib import Path

import yaml

from . import __version__
from .checks import ALL_CHECKS, Finding
from .load import load

ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


class NotAudited(Exception):
    """A file this tool could not read as a workflow. Never the same as "no findings"."""


def audit_file(path: Path) -> list[Finding]:
    try:
        raw = path.read_text(encoding="utf-8")
        wf = load(raw) or {}
    except (OSError, ValueError, RecursionError, yaml.YAMLError) as e:
        raise NotAudited(f"not readable as YAML ({type(e).__name__})") from e
    if not isinstance(wf, dict):
        return []
    try:
        return [f for check in ALL_CHECKS for f in check(wf, raw)]
    except Exception as e:  # a shape no check expected: say so, keep auditing the other files
        raise NotAudited(f"not a workflow this tool understands ({type(e).__name__})") from e


def _show(value) -> str:
    """Text from a workflow or a file name, safe to print: no control characters, no lone surrogates."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))


def collect(target: Path) -> dict[Path, list[Finding] | NotAudited]:
    files = [target] if target.is_file() else sorted(
        p for p in [*target.rglob("*.yml"), *target.rglob("*.yaml")] if p.is_file())
    results: dict = {}
    for p in files:
        try:
            results[p] = audit_file(p)
        except NotAudited as e:
            results[p] = e
    return results


def to_sarif(results: dict[Path, list[Finding]]) -> dict:
    rules = sorted({f.rule for fs in results.values() for f in fs})
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "ghaudit", "version": __version__,
                                "rules": [{"id": r, "name": r} for r in rules]}},
            "results": [{
                "ruleId": f.rule, "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"[{f.severity}] {f.message}" + (f" (job: {f.job})" if f.job else "")},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": p.as_posix()},
                                                    "region": {"startLine": 1}}}],
            } for p, fs in results.items() for f in fs],
        }],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ghaudit", description="GitHub Actions security auditor")
    ap.add_argument("target", type=Path)
    ap.add_argument("--sarif", type=Path)
    ap.add_argument("--fail-on", default="high", choices=list(ORDER))
    args = ap.parse_args(argv)

    if not args.target.exists():
        # A typo in the path must not look like a clean run.
        print(f"ghaudit: error: {args.target.as_posix()} does not exist", file=sys.stderr)
        return 2
    for stream in (sys.stdout, sys.stderr):  # a console that cannot show a character must not end the run
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    results = collect(args.target)
    worst, skipped = -1, 0
    for path, findings in results.items():
        if isinstance(findings, NotAudited):
            print(f"ghaudit: error: {_show(path.as_posix())} was not audited: {findings}", file=sys.stderr)
            skipped += 1
            continue
        print(f"{_show(path.as_posix())}: {len(findings)} finding(s)")
        for f in sorted(findings, key=lambda f: -ORDER[f.severity]):
            # YAML turns a job called `yes` or a step named 2024 into a bool or an int, and both are
            # text chosen by whoever wrote the file.
            loc = "/".join(_show(x) for x in (f.job, f.step) if x not in ("", None))
            print(f"  {f.severity.upper():8} {f.rule} {loc}\n           {_show(f.message)}")
            worst = max(worst, ORDER[f.severity])
    if skipped:
        if args.sarif:
            print(f"ghaudit: error: {skipped} file(s) not audited, so no SARIF was written", file=sys.stderr)
        return 2
    if args.sarif:
        args.sarif.write_text(json.dumps(to_sarif(results), indent=2), encoding="utf-8")
    return 1 if worst >= ORDER[args.fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
