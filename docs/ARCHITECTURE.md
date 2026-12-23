# Architecture

ghaudit is a single pass over YAML: load each workflow, run every check function on it, then print a report
and optionally write SARIF. There is no network access and no state between runs.

```mermaid
flowchart LR
  classDef accent fill:#fff,stroke:#b08900,stroke-width:2px,color:#000
  A[".github/workflows/*.yml<br/>or one file"] --> B["collect()<br/>__main__.py"]
  B --> C["load.load()<br/>(PyYAML, compiled reader)"]
  C --> D{"ALL_CHECKS<br/>checks.py"}
  D --> R1[GHA001 unpinned uses]
  D --> R2[GHA002 script injection]
  D --> R3[GHA003 pwn request]
  D --> R4[GHA004 permissions]
  D --> R5[GHA005 persist-credentials]
  D --> R6["GHA006 curl piped to shell<br/>GHA007 secret to log or file"]
  D --> R8[GHA008 self-hosted on PR]
  R1 & R2 & R3 & R4 & R5 & R6 & R8 --> F["list[Finding]<br/>rule, severity, message, job, step"]
  F --> T[Text report on stdout]
  F --> S["SARIF 2.1.0 (--sarif)"]
  F --> X["Exit code<br/>1 if any finding >= --fail-on"]:::accent
  S --> GH[GitHub code scanning]
```

## Files

| Path | Role |
|---|---|
| `ghaudit/__main__.py` | CLI: argument parsing, file collection, text report, SARIF writer, exit code |
| `ghaudit/load.py` | Reads YAML with PyYAML's compiled reader and keeps the line of every value |
| `ghaudit/checks.py` | The `Finding` dataclass, helpers, the eight check functions and `ALL_CHECKS` |
| `tests/test_checks.py` | One or more tests per rule, including cases that must not fire |
| `tests/test_load.py` | The reader gives the same data as PyYAML's own, and stays fast |
| `examples/` | A workflow that triggers every rule and its remediated version |
| `tools/render_demo.py` | Runs the commands in `docs/demo/demo.json` and renders the README animation |
| `tools/scan_public.py` | Sparse-clones public repos and counts findings per rule (the Results table) |

## How a check works

Every check has the signature `check(wf: dict, raw: str) -> list[Finding]`. `wf` is the parsed workflow, `raw`
is the original text for the few checks that need it.

Three helpers do most of the shared work:

- `_triggers(wf)` returns the set of events, and handles PyYAML turning the bare key `on:` into `True`.
- `_jobs(wf)` and `_steps(wf)` walk jobs and steps, so checks do not repeat the traversal.
- The expression parser (`_lex`, `_parse`, `_leaks`) turns `${{ ... }}` into a small tree, so GHA002 can tell
  `format('{0}', github.event.issue.title)` (passes the title through) from `contains(github.event.issue.title, 'x')`
  (returns a boolean).

## Design decisions

- **Parse, do not grep, expressions.** Regexes over `${{ }}` miss `github['event']['issue']['title']` and flag
  `startsWith(...)`. The parser is about 110 lines and removes both problems.
- **Severity reflects who controls the ref.** A first-party `actions/*` tag is low, a third-party tag is high,
  because the tj-actions incident was a third-party tag being moved.
- **SARIF line numbers are 1 for now.** `load.py` keeps the line of every value (`line_of`), but the checks do not
  pass it on yet; it is tracked as an open issue.
- **No network.** Verifying that a SHA belongs to the tag in its comment would need the GitHub API. I kept the
  tool offline so it can run anywhere, including on untrusted forks, and listed the check as a limit.
