# Contributing

Thanks for looking. Bug reports, false positives, false negatives and new rules are all welcome.

## Set up

```bash
git clone https://github.com/Saivignesh-1177/gha-workflow-auditor
cd gha-workflow-auditor
python -m venv .venv && source .venv/bin/activate   # Windows (Git Bash): source .venv/Scripts/activate
pip install -r requirements.txt
python -m unittest -v
```

All 40+ tests should pass in under a second.

## Reporting a false positive or a miss

The most useful report is a trimmed workflow that reproduces it, the command you ran and the output. Use the
bug report form. If you think the miss is itself a security problem in ghaudit, use SECURITY.md instead.

## Adding a rule

1. Write `check_<name>(wf, raw) -> list[Finding]` in `ghaudit/checks.py`. Use `_triggers`, `_jobs` and `_steps`
   rather than walking the dict yourself. Pick the next free `GHA0NN` id.
2. Append it to `ALL_CHECKS`.
3. In `tests/test_checks.py` add at least one test that must fire and one close case that must not.
4. If the rule belongs in the demo, add a step to `examples/vulnerable.yml` and the fix to
   `examples/hardened.yml`. `hardened.yml` must stay at zero findings.
5. Add a row to the Checks table in the README with a real-world precedent.

## Before you open a pull request

```bash
python -m unittest -v
python -m ghaudit .github/workflows --fail-on low   # this repo's own workflows must stay clean
python -m ghaudit examples/hardened.yml
```

If you changed output format, regenerate the README animation: `python tools/render_demo.py docs/demo/demo.json`.

## Style

- Standard library plus PyYAML only. No network calls.
- Messages say what is wrong and what to do instead, in one or two sentences.
- Any new workflow in `.github/workflows/` pins actions to a full commit SHA.

By taking part you agree to the [code of conduct](CODE_OF_CONDUCT.md).
