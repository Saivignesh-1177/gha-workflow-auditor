#!/usr/bin/env python3
"""Count ghaudit findings per rule across the workflows of some public repositories.

    python tools/scan_public.py WORKDIR owner/repo [owner/repo ...]

Each repository is cloned shallow and sparse (only .github/workflows) into WORKDIR, then every
workflow file is audited. Prints a Markdown table: one row per repository with the commit, the
number of workflow files, findings per rule, files that failed to parse, and audit time.

The counts are raw tool output. They are not a list of vulnerabilities: many findings are
intended patterns or are mitigated by something ghaudit does not model (see the README).
"""
import collections
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ghaudit.__main__ import audit_file  # noqa: E402

RULES = [f"GHA00{i}" for i in range(1, 9)]


def fetch(workdir: Path, repo: str) -> Path:
    dest = workdir / repo.replace("/", "__")
    if not dest.exists():
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse",
                        f"https://github.com/{repo}", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", ".github/workflows"], check=True)
    return dest


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    workdir = Path(argv[0])
    workdir.mkdir(parents=True, exist_ok=True)
    print("| Repository | Commit | Workflow files | " + " | ".join(RULES) + " | Parse errors | Seconds |")
    print("|---|---|---:|" + "---:|" * len(RULES) + "---:|---:|")
    for repo in argv[1:]:
        dest = fetch(workdir, repo)
        sha = subprocess.run(["git", "-C", str(dest), "rev-parse", "--short=12", "HEAD"],
                             capture_output=True, text=True, check=True).stdout.strip()
        wf = dest / ".github" / "workflows"
        files = sorted([*wf.glob("*.yml"), *wf.glob("*.yaml")]) if wf.exists() else []
        counts, errors = collections.Counter(), 0
        t0 = time.perf_counter()
        for f in files:
            try:
                counts.update(x.rule for x in audit_file(f))
            except Exception as exc:  # report, keep going
                errors += 1
                print(f"parse error: {f}: {type(exc).__name__}: {exc}", file=sys.stderr)
        secs = time.perf_counter() - t0
        print(f"| {repo} | `{sha}` | {len(files)} | " + " | ".join(str(counts[r]) for r in RULES)
              + f" | {errors} | {secs:.1f} |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
