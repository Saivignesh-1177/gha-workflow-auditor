<p align="center">
  <img src="docs/header.png" width="100%" alt="gha-workflow-auditor: Static checks for the workflow mistakes behind real supply-chain incidents. 9 → 0 findings, vulnerable → hardened; 388 public workflows, 0 parse errors; 40 tests">
</p>

**`ghaudit` runs static checks for the GitHub Actions mistakes behind real supply-chain incidents (unpinned actions, script injection, pwn requests, token scope), with SARIF output for code scanning.** 9 findings on the vulnerable example, 0 on the hardened one, and 388 workflow files from seven large projects parsed with 0 errors.

[![CI](https://github.com/Saivignesh-1177/gha-workflow-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/gha-workflow-auditor/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/Saivignesh-1177/gha-workflow-auditor)](https://github.com/Saivignesh-1177/gha-workflow-auditor/releases) [![license](https://img.shields.io/github/license/Saivignesh-1177/gha-workflow-auditor)](LICENSE)

![ghaudit run against a vulnerable workflow, its hardened version, and this repo's own CI](docs/demo/demo.svg)

*The animation above is a recording of a real run, rendered by [`tools/render_demo.py`](tools/render_demo.py) from
[`docs/demo/demo.json`](docs/demo/demo.json). Regenerate it with `python tools/render_demo.py docs/demo/demo.json`.*

## Quickstart

```bash
git clone https://github.com/Saivignesh-1177/gha-workflow-auditor
cd gha-workflow-auditor
python -m venv .venv
source .venv/bin/activate            # Windows (Git Bash): source .venv/Scripts/activate
pip install -r requirements.txt      # one dependency: PyYAML
python -m ghaudit examples/vulnerable.yml          # 9 findings, exit code 1
python -m ghaudit examples/hardened.yml           # 0 findings, exit code 0
python -m ghaudit path/to/your-repo/.github/workflows
```

I timed this twice from a fresh clone into an empty folder on a Windows laptop: 66 and 71 seconds end to end, almost all of
it `git clone`, `venv` and `pip install`. The audit itself takes under a second.

## Checks

| Rule | Finding | Real-world precedent |
|---|---|---|
| GHA001 | Action or reusable workflow (job-level `uses:`) pinned to a mutable tag or branch instead of a commit SHA; `docker://` image on a tag instead of `@sha256:` digest | tj-actions/changed-files compromise (Mar 2025): tags were repointed to secret-dumping code |
| GHA002 | **Script injection**: untrusted `${{ github.event.issue.title }}` / PR body / branch name (including `workflow_run.head_branch`) inside `run:` or `github-script`, also when it flows through `\|\|`, `format()`, `join()` or `toJSON()` | A long-running class of GitHub Security Lab advisories |
| GHA003 | **"Pwn request"**: `pull_request_target` / `workflow_run` checks out the PR head or merge commit (`actions/checkout` ref, `gh pr checkout`, `git fetch` of a PR ref) | Fork PR code runs with secrets and a write token |
| GHA004 | Missing or `write-all` `permissions:` (workflow or job level) | Over-privileged GITHUB_TOKEN |
| GHA005 | `actions/checkout` without `persist-credentials: false` | Token left in `.git/config` for later steps or artifacts |
| GHA006 | `curl \| bash` (also `\| sudo -E bash`, `\| python3`, `bash <(curl ...)`) without an integrity check | Codecov bash-uploader compromise (2021) |
| GHA007 | Secret echoed or written to a file, directly, via an `env:` variable, as `toJSON(secrets)`, or encoded (e.g. `base64`) past log masking | Masking bypass, secrets leaking into artifacts |
| GHA008 | Self-hosted runner reachable from pull requests (labels matched case-insensitively, including `runs-on: {group, labels}`) | Fork PRs persisting on your infrastructure |

Severity is graded: first-party `actions/*` on a tag is *low*, a third-party action on a tag is *high*.

## Results

### The example workflows

[`examples/vulnerable.yml`](examples/vulnerable.yml) triggers all 8 rules (9 findings).
[`examples/hardened.yml`](examples/hardened.yml) is the remediated version and comes back clean. The 42 unit tests in
[`tests/test_checks.py`](tests/test_checks.py) pin down each rule, including the cases it must not flag, and the CLI exit codes.

### Workflows of seven public projects

I ran ghaudit over the workflow files of seven large open-source projects on 2026-12-07 to see how it behaves on
real code: does it parse everything, how noisy is it, and which rules fire.

```bash
python tools/scan_public.py /tmp/gha-scan python/cpython nodejs/node microsoft/vscode home-assistant/core \
  grafana/grafana hashicorp/terraform pytorch/pytorch
```

| Repository | Commit | Workflow files | GHA001 | GHA002 | GHA003 | GHA004 | GHA005 | GHA006 | GHA007 | GHA008 | Parse errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| python/cpython | `67c62c1ee4a9` | 23 | 83 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| nodejs/node | `07a9aa0f4a11` | 47 | 12 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 |
| microsoft/vscode | `30623fd2b9f4` | 19 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| home-assistant/core | `0c8070f52d3f` | 19 | 166 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| grafana/grafana | `bbf4ad3128cb` | 105 | 229 | 0 | 0 | 1 | 25 | 0 | 0 | 0 | 0 |
| hashicorp/terraform | `05569c58bd89` | 11 | 0 | 0 | 0 | 0 | 18 | 0 | 0 | 0 | 0 |
| pytorch/pytorch | `dbc3be682e6b` | 164 | 184 | 0 | 0 | 41 | 71 | 0 | 1 | 0 | 0 |

These are raw counts, not vulnerabilities. What I took from them:

- **388 files, 0 parse errors.** The whole run took about 20 seconds including the sparse clones.
- **Most findings are GHA001**, and most of those are *low* (first-party `actions/*` on a version tag). That is a
  policy choice many projects make on purpose and manage with Dependabot or Renovate.
- **I read every finding above *medium* that was not GHA001.** I did not find one that was exploitable as written:
  - GHA003 in home-assistant/core (`pr-reviewer.lock.yml`): a `workflow_run` job does fetch the PR head, but the job
    has an `if:` that rejects runs from forks, and the step restores agent config from the base branch.
    ghaudit does not evaluate `if:` guards, so this is a correct pattern match with a mitigation the tool cannot see.
  - GHA007 in pytorch/pytorch (`_docs.yml`): a token is written to `~/.netrc` on purpose, which is how git reads
    credentials. The rule fires as designed; whether it matters depends on whether `$HOME` ends up in an artifact.
  - GHA006 in microsoft/vscode: `curl https://sh.rustup.rs | sh`, the installer rustup documents. It matches the
    rule's definition (no integrity check), and many teams accept that risk.
- kubernetes/kubernetes was on my list but has no workflow files at that commit (its CI runs on Prow), so it is
  not in the table.

### Same input, other tools

On 2026-12-07 I ran two well-known tools over the same two example files, offline:
[zizmor](https://github.com/zizmorcore/zizmor) 1.33.1 (`zizmor --offline`, and again with `--persona auditor`) and
[actionlint](https://github.com/rhysd/actionlint) 1.7.12. A tick means the tool reported something for the same
problem on `examples/vulnerable.yml`.

| Problem in `vulnerable.yml` | ghaudit | zizmor (default) | zizmor (auditor persona) | actionlint |
|---|---|---|---|---|
| Unpinned third-party action (GHA001) | yes | yes (`unpinned-uses`) | yes | no |
| Script injection from issue title (GHA002) | yes | yes (`template-injection`) | yes | yes (`expression`) |
| `pull_request_target` + PR head checkout (GHA003) | yes, on the checkout | flags the trigger itself (`dangerous-triggers`) | same | no |
| Missing `permissions:` (GHA004) | yes | yes (`excessive-permissions`) | yes | no |
| Checkout keeps credentials (GHA005) | yes | yes (`artipacked`) | yes | no |
| `curl \| bash` (GHA006) | yes | no | no | no |
| Secret echoed to the log (GHA007) | yes | no | reports `secrets-outside-env` instead | no |
| Self-hosted runner on PRs (GHA008) | yes | no | yes (`self-hosted-runner`) | no |
| `hardened.yml` | 0 findings | 0 findings | not run | not run |

On 2026-12-23 I timed both on the PyTorch workflow folder (commit `f0770cddb1f5`), offline, on a 4-core Linux machine, taking
turns for 10 rounds: ghaudit 0.21 seconds, zizmor 0.52 (medians), ghaudit faster in every round. zizmor checks many more
rules in that time and is the more complete tool. ghaudit needs PyYAML's compiled reader for this speed; the usual `pip`
packages include it.

## Why this exists

I wanted to understand GitHub Actions attacks well enough to write the detections myself, and to have a checker
small enough that a reviewer can read all of it. ghaudit is about 620 lines of Python with one dependency
(PyYAML). Each rule is one function that takes the parsed workflow and returns findings, so adding a rule means
writing one function and two tests, one that must fire and one that must not.

## How it compares

- **[zizmor](https://github.com/zizmorcore/zizmor)** is a Rust static analyzer for Actions with many more audits
  than ghaudit, a persona system for noise control, SARIF output, and online audits that call the GitHub API. It
  overlaps with GHA001 to GHA005 and GHA008 (the last only in auditor persona, per the table above).
- **[actionlint](https://github.com/rhysd/actionlint)** is a linter first: workflow syntax, expression types and
  shellcheck on `run:` blocks. Of these eight problems it reported the script injection.
- **[OpenSSF Scorecard](https://github.com/ossf/scorecard)** scores a whole repository through the GitHub API.
  Its Pinned-Dependencies, Token-Permissions and Dangerous-Workflow checks cover ground similar to GHA001, GHA004,
  GHA002 and GHA003, as a 0-10 score per check rather than per-step findings.
- **[Semgrep](https://semgrep.dev/)** has GitHub Actions rules in its public registry (shell injection, PR target
  checkout) inside a general-purpose engine.

What ghaudit adds that I could not find in the zizmor and actionlint runs above: a `curl | bash` rule, and a rule
for secrets echoed or written to files. What it lacks is most of everything else, listed below.

## When not to use it

- **You want the most coverage.** Use zizmor; it found everything ghaudit found except the two rules above, plus
  problems ghaudit has no rule for.
- **You need exact line numbers** in code scanning. ghaudit reports every SARIF result at line 1 today.
- **Your risk is in composite actions** or in what a pinned SHA really points to. ghaudit does not look inside
  called actions and does not verify SHAs against upstream.
- **You rely on `if:` guards** (fork checks, actor checks) to make a privileged trigger safe. ghaudit does not
  evaluate them and will still report the pattern.

## Usage

```bash
pip install -r requirements.txt
python -m ghaudit .github/workflows                       # report, exit 1 on high+, exit 2 if the path does not exist or a file could not be audited (then no SARIF is written)
python -m ghaudit .github/workflows --fail-on critical --sarif ghaudit.sarif
python -m unittest -v
```

In CI (this repo's own [`ci.yml`](.github/workflows/ci.yml) does this with every action pinned to a SHA; it uploads the SARIF on pushes only, so its `if:` is `always() && github.event_name == 'push'`):

```yaml
      - run: python -m ghaudit .github/workflows --fail-on high --sarif ghaudit.sarif
      - uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
        if: always()
        with:
          sarif_file: ghaudit.sarif
```

How the pieces fit together is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Implementation notes

- Handles the YAML 1.1 quirk where PyYAML parses the bare key `on:` as boolean `True`. A naive parser would
  silently miss every trigger-based rule.
- `${{ }}` expressions are parsed, not pattern-matched: identifiers are case-insensitive, `['x']` and `[0]` are
  normalised, and the check follows which values reach the output. `a || b`, `format()`, `join()` and
  `toJSON(github.event)` pass untrusted text through; comparisons, `contains()` and `startsWith()` do not.
- The script-injection check recognizes the safe `env:` indirection pattern, and it does not flag
  non-attacker-controlled contexts such as `github.sha` or `pull_request.number`.
- Piping a secret env var into a command's stdin (`echo "$TOKEN" | docker login --password-stdin`) is not GHA007.
- Severity is graded: first-party `actions/*` on a tag is *low*, third-party is *high*.

## Limits and next steps

- [ ] Report real line numbers in SARIF (use a YAML loader that keeps positions)
- [ ] Composite actions: audit the steps inside actions this workflow calls (reusable workflow refs are pin-checked)
- [ ] Check that a pinned SHA actually belongs to the claimed upstream repo and tag
- [ ] Job and step `if:` guards are not evaluated, so a fork-only guard does not lower GHA003 (seen in the public run above)
- [ ] GHA007 does not distinguish a deliberate credential file such as `~/.netrc` from a leak

Open issues tagged [good first issue](https://github.com/Saivignesh-1177/gha-workflow-auditor/labels/good%20first%20issue)
are a good place to start.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and how to add a rule. This project follows the
[Contributor Covenant](CODE_OF_CONDUCT.md). Please report security problems privately as described in
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
