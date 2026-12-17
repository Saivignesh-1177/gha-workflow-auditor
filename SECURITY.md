# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/gha-workflow-auditor/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the steps or input file that reproduce the problem,
and what you observed.

## Scope

This repository is a static security auditor for GitHub Actions workflows. It is a portfolio project, not a hosted service.

In scope:

- Code in `ghaudit/`: a crafted workflow file that crashes the auditor or makes it execute anything.
- A risky pattern one of the rules claims to catch but misses.
- This repository's own workflows in `.github/workflows/`.

Out of scope:

- `examples/vulnerable.yml` is insecure on purpose.

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
