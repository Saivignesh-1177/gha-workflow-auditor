"""Security checks for GitHub Actions workflows.

Each check is a function (workflow_dict, raw_text) -> list[Finding]. The checks target the patterns behind
real incidents: tj-actions/changed-files (2025, a mutable tag repointed to malicious code), "pwn request"
pull_request_target abuse, and script injection through issue and PR titles.
"""
import re
from dataclasses import dataclass

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DOCKER_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget)\b[^\n]*\|\s*(sudo(\s+-\S+)*\s+)?(env\s+)?((ba|z|da|k|c|tc|fi)?sh|python[0-9.]*|perl|ruby|node|php)\b"
    r"|\b(ba|z)?sh\s+(<\(|-c\s+[\"']?\$\()\s*(curl|wget)\b"
    r"|\beval\s+[\"']?\$\(\s*(curl|wget)\b")
SECRET_ECHO = re.compile(r"(echo|printf|cat)\b[^\n]*\$\{\{\s*secrets\.", re.IGNORECASE)
WRITES_OUT = re.compile(r"\b(echo|printf|cat|tee)\b|>")
ENCODER = re.compile(r"\b(base64|xxd|od|rev|hexdump)\b")
PR_FETCH = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+(fetch|pull)\b.*\bpull/[^\s/]+/(head|merge)\b")
GIT_FETCH = re.compile(r"\bgit\s+(fetch|checkout|switch|pull)\b")


# ---- GitHub's expression language, enough to follow where a value ends up --------------------------------
def _blocks(s: str) -> list[str]:
    """The bodies of the ${{ ... }} blocks in s. A '}}' inside a quoted literal doesn't end one."""
    out, i = [], s.find("${{")
    while i >= 0:
        j, quoted = i + 3, False
        while j < len(s) and (quoted or s[j:j + 2] != "}}"):
            quoted ^= s[j] == "'"
            j += 1
        if j >= len(s):
            break
        out.append(s[i + 3:j])
        i = s.find("${{", j + 2)
    return out


_TOKEN = re.compile(r"\s+|('(?:[^']|'')*')|(-?(?:0x[0-9a-f]+|\d+(?:\.\d*)?(?:e[+-]?\d+)?))|([a-z_][a-z0-9_-]*)"
                    r"|(&&|\|\||==|!=|<=|>=|[!<>()\[\].,*])", re.IGNORECASE)


def _lex(src):
    toks, pos = [], 0
    while pos < len(src):
        m = _TOKEN.match(src, pos)
        if not m or m.end() == pos:
            return None   # something we don't read: say nothing
        pos = m.end()
        if m[1]:
            toks.append(("str", m[1][1:-1].replace("''", "'")))
        elif m[2]:
            toks.append(("num", None))
        elif m[3]:
            toks.append(("id", m[3].lower()))   # contexts, properties and functions ignore case
        elif m[4]:
            toks.append((m[4], None))
    return toks


def _parse(src):
    """Parse to a tree of tuples. Precedence, low to high: ||, &&, == !=, < <= > >=, !, then . [ ] and calls."""
    toks = _lex(src)
    if toks is None:
        return None
    i = 0

    def peek():
        return toks[i][0] if i < len(toks) else None

    def take(kind):
        nonlocal i
        if peek() != kind:
            raise SyntaxError
        i += 1
        return toks[i - 1][1]

    def binary(ops, nxt):
        def go():
            nonlocal i
            left = nxt()
            while peek() in ops:
                op = peek()
                i += 1
                left = (op, left, nxt())
            return left
        return go

    def unary():
        nonlocal i
        if peek() == "!":
            i += 1
            return ("!", unary())
        return post()

    def post():
        nonlocal i
        n = atom()
        while True:
            if peek() == ".":
                i += 1
                if peek() == "*":
                    i += 1
                    n = ("idx", n, "*")
                else:
                    n = ("idx", n, take("id"))
            elif peek() == "[":
                i += 1
                e = orr()
                take("]")
                key = e[1].lower() if e[0] == "str" else "*" if e[0] in ("num", "star") else None
                n = ("idx", n, key)
            else:
                return n

    def atom():
        nonlocal i
        k = peek()
        if k in ("str", "num"):
            i += 1
            return (k, toks[i - 1][1])
        if k == "*":
            i += 1
            return ("star",)
        if k == "(":
            i += 1
            e = orr()
            take(")")
            return e
        name = take("id")
        if name in ("true", "false", "null"):
            return ("lit",)
        if peek() == "(":
            i += 1
            args = []
            if peek() != ")":
                args.append(orr())
                while peek() == ",":
                    i += 1
                    args.append(orr())
            take(")")
            return ("call", name, args)
        return ("ctx", name)

    cmp = binary(("<", "<=", ">", ">="), unary)
    eq = binary(("==", "!="), cmp)
    orr = binary(("||",), binary(("&&",), eq))
    try:
        tree = orr()
    except (SyntaxError, IndexError):
        return None
    return tree if i == len(toks) else None


def _path(n):
    """a.b['c'][0] -> ['a', 'b', 'c', '*'], or None when part of it is computed."""
    if n[0] == "ctx":
        return [n[1]]
    if n[0] == "idx" and n[2] is not None:
        p = _path(n[1])
        return p and p + [n[2]]
    return None


def _seg_ok(seg, pat):
    return seg == pat or (pat == "*" and (seg == "*" or seg.isdigit()))


def _match(path, pat):
    return len(path) == len(pat) and all(_seg_ok(s, p) for s, p in zip(path, pat))


def _prefix_of(path, pat):
    return len(path) <= len(pat) and all(_seg_ok(s, p) for s, p in zip(path, pat))


# Text an attacker writes (GitHub Security Lab's list of untrusted input).
UNTRUSTED = [s.split(".") for s in (
    "github.event.issue.title", "github.event.issue.body", "github.event.pull_request.title",
    "github.event.pull_request.body", "github.event.pull_request.head.ref", "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch", "github.event.comment.body", "github.event.review.body",
    "github.event.review_comment.body", "github.event.discussion.title", "github.event.discussion.body",
    "github.event.discussion_comment.body", "github.event.pages.*.page_name", "github.event.commits.*.message",
    "github.event.commits.*.author.email", "github.event.commits.*.author.name", "github.event.head_commit.message",
    "github.event.head_commit.author.email", "github.event.head_commit.author.name", "github.head_ref",
    "github.event.workflow_run.head_branch", "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author.email", "github.event.workflow_run.head_commit.author.name")]
# Refs that point at the pull request's own code.
PR_CODE = [s.split(".") for s in (
    "github.event.pull_request.head.sha", "github.event.pull_request.head.ref",
    "github.event.pull_request.merge_commit_sha", "github.head_ref", "github.event.workflow_run.head_sha",
    "github.event.workflow_run.head_branch", "github.event.workflow_run.head_commit.id")]
SECRETS = [["secrets", "*"]]


def _leaks(n, sources) -> bool:
    """Does a value from `sources` come out of this expression as text? Comparisons and contains() don't let it out."""
    op = n[0]
    if op in ("ctx", "idx"):
        p = _path(n)
        return bool(p) and any(_match(p, u) for u in sources)
    if op in ("||", "&&"):
        return _leaks(n[1], sources) or _leaks(n[2], sources)
    if op == "call" and n[2]:
        if n[1] == "tojson":   # toJSON(github.event) prints every untrusted field under it
            p = _path(n[2][0]) if n[2][0][0] in ("ctx", "idx") else None
            return _leaks(n[2][0], sources) or (bool(p) and any(_prefix_of(p, u) for u in sources))
        if n[1] in ("format", "join", "fromjson"):
            return any(_leaks(a, sources) for a in n[2])
    return False


def _paths(n, out=None):
    """Every context path an expression mentions."""
    out = [] if out is None else out
    p = _path(n) if n[0] in ("ctx", "idx") else None
    if p:
        out.append(p)
    elif n[0] in ("||", "&&", "==", "!=", "<", "<=", ">", ">="):
        _paths(n[1], out), _paths(n[2], out)
    elif n[0] == "!":
        _paths(n[1], out)
    elif n[0] == "call":
        for a in n[2]:
            _paths(a, out)
    return out


def _exprs(s: str):
    return [(b.strip(), e) for b in _blocks(s) if (e := _parse(b)) is not None]


def _leaking_expr(s, sources):
    return next((b for b, e in _exprs(s) if _leaks(e, sources)), None)


def _mentions(s, pats) -> bool:
    return any(_match(p, u) for _, e in _exprs(s) for p in _paths(e) for u in pats)


def _mentions_secret(s) -> bool:
    return any(p[0] == "secrets" for _, e in _exprs(s) for p in _paths(e))


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str  # critical | high | medium | low
    message: str
    job: str = ""
    step: str = ""


def _triggers(wf: dict) -> set[str]:
    on = wf.get("on", wf.get(True))   # PyYAML (YAML 1.1) parses the bare key `on` as boolean True
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return set(on)
    if isinstance(on, dict):
        return set(on)
    return set()


def _jobs(wf: dict):
    jobs = wf.get("jobs")
    for job_id, job in (jobs.items() if isinstance(jobs, dict) else ()):
        if isinstance(job, dict):
            yield job_id, job


def _steps(wf: dict):
    for job_id, job in _jobs(wf):
        for i, step in enumerate(job.get("steps") or []):
            if isinstance(step, dict):
                yield job_id, job, step.get("name") or step.get("uses") or f"step {i + 1}", step


def _unpinned(uses: str, job_id: str, name: str = ""):
    if uses.startswith("./"):
        return None
    if uses.startswith("docker://"):   # an image tag can be repointed like an action tag; a digest can't
        if DOCKER_DIGEST.search(uses):
            return None
        return Finding("GHA001", "high", f"'{uses}' is a mutable image tag. Pin it to @sha256:<digest>.", job_id, name)
    if SHA_RE.match(uses.partition("@")[2]):
        return None
    first_party = uses.startswith(("actions/", "github/"))
    return Finding("GHA001", "low" if first_party else "high",
                   f"'{uses}' is pinned to a mutable ref. Pin it to a full commit SHA.", job_id, name)


def check_unpinned_actions(wf, _raw):
    found = [_unpinned(s["uses"], j, n) for j, _job, n, s in _steps(wf) if isinstance(s.get("uses"), str)]
    # a job-level `uses:` is a reusable workflow: the whole job runs code from that ref
    found += [_unpinned(job["uses"], j) for j, job in _jobs(wf) if isinstance(job.get("uses"), str)]
    return [f for f in found if f]


def check_script_injection(wf, _raw):
    out = []
    for job_id, _job, name, step in _steps(wf):
        body = step.get("run")
        if isinstance(body, str) and (expr := _leaking_expr(body, UNTRUSTED)):
            out.append(Finding("GHA002", "critical",
                               f"Untrusted '{expr}' is interpolated into a shell script. Pass it via env: "
                               "and quote \"$VAR\".", job_id, name))
        script = (step.get("with") or {}).get("script")
        if isinstance(script, str) and (expr := _leaking_expr(script, UNTRUSTED)):
            out.append(Finding("GHA002", "critical",
                               f"Untrusted '{expr}' is interpolated into a github-script body.", job_id, name))
    return out


def check_pwn_request(wf, _raw):
    if not _triggers(wf) & {"pull_request_target", "workflow_run"}:
        return []
    out = []
    for job_id, _job, name, step in _steps(wf):
        hit = False
        if str(step.get("uses", "")).startswith("actions/checkout"):
            ref = str((step.get("with") or {}).get("ref", ""))
            hit = "refs/pull/" in ref or _mentions(ref, PR_CODE)
        run = step.get("run")
        if isinstance(run, str):
            hit = hit or any(PR_FETCH.search(ln) or (GIT_FETCH.search(ln) and _mentions(ln, PR_CODE))
                             for ln in run.splitlines())
        if hit:
            out.append(Finding("GHA003", "critical",
                               "Privileged trigger checks out untrusted PR code ('pwn request'). Secrets and a "
                               "write token are exposed to attacker-controlled code.", job_id, name))
    return out


def check_permissions(wf, _raw):
    out = []
    top = wf.get("permissions")
    if top is None:
        jobs = wf.get("jobs") or {}
        if not all(isinstance(j, dict) and "permissions" in j for j in jobs.values()):
            out.append(Finding("GHA004", "medium",
                               "No 'permissions:' block, so GITHUB_TOKEN gets the repo default (often write-all). "
                               "Declare least privilege, e.g. 'contents: read'."))
    elif top == "write-all":
        out.append(Finding("GHA004", "high", "permissions: write-all grants every scope."))
    out += [Finding("GHA004", "high", "This job's permissions: write-all grants every scope.", job_id)
            for job_id, job in _jobs(wf) if job.get("permissions") == "write-all"]
    return out


def check_persist_credentials(wf, _raw):
    out = []
    for job_id, _job, name, step in _steps(wf):
        if str(step.get("uses", "")).startswith("actions/checkout"):
            if (step.get("with") or {}).get("persist-credentials") is not False:
                out.append(Finding("GHA005", "low",
                                   "checkout leaves GITHUB_TOKEN in .git/config. Set persist-credentials: false.",
                                   job_id, name))
    return out


def _secret_vars(*envs) -> list[str]:
    return [k for env in envs if isinstance(env, dict) for k, v in env.items()
            if isinstance(k, str) and isinstance(v, str) and _mentions_secret(v)]


def _writes_secret(line: str, secret_vars) -> bool:
    if SECRET_ECHO.search(line):
        return True
    if WRITES_OUT.search(line) and _leaking_expr(line, SECRETS):   # e.g. toJSON(secrets)
        return True
    if ENCODER.search(line) and _mentions_secret(line):        # encoding gets a secret past log masking
        return True
    # echo "$TOKEN", where env: TOKEN holds a secret. Piping it into a command's stdin is the safe pattern.
    return bool(re.match(r"\s*(echo|printf)\b", line)) and ("|" not in line or bool(ENCODER.search(line))) and any(
        re.search(rf"\$\{{?{re.escape(k)}\b", line) for k in secret_vars)


def check_dangerous_run(wf, _raw):
    out = []
    for job_id, job, name, step in _steps(wf):
        body = step.get("run")
        if not isinstance(body, str):
            continue
        if PIPE_TO_SHELL.search(body):
            out.append(Finding("GHA006", "medium", "Remote script piped to a shell without integrity check.",
                               job_id, name))
        secret_vars = _secret_vars(wf.get("env"), job.get("env"), step.get("env"))
        if any(_writes_secret(ln, secret_vars) for ln in body.splitlines()):
            out.append(Finding("GHA007", "high", "A secret is written to stdout or a file. Masking is easy to bypass.",
                               job_id, name))
    return out


def check_self_hosted_on_pr(wf, _raw):
    if not _triggers(wf) & {"pull_request", "pull_request_target"}:
        return []
    out = []
    for job_id, job in _jobs(wf):
        runs_on = job.get("runs-on")
        if isinstance(runs_on, dict):   # runs-on: {group: ..., labels: ...}
            runs_on = runs_on.get("labels")
        labels = runs_on if isinstance(runs_on, list) else [runs_on]
        if any(isinstance(x, str) and x.lower() == "self-hosted" for x in labels):   # labels ignore case
            out.append(Finding("GHA008", "high",
                               "Self-hosted runner reachable from pull requests. Fork PRs can run code on your "
                               "infrastructure.", job_id))
    return out


ALL_CHECKS = (check_unpinned_actions, check_script_injection, check_pwn_request, check_permissions,
              check_persist_credentials, check_dangerous_run, check_self_hosted_on_pr)
