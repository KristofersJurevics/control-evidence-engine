# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/control-evidence-engine/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the steps or input file that reproduce the problem,
and what you observed.

## Scope

This repository is a GRC-as-code engine that turns configuration snapshots into audit evidence. It is a portfolio project, not a hosted service.

In scope:

- Code in `cee/`: an edited evidence pack, run log or ledger that `cee verify` accepts.
- A crafted snapshot that crashes the engine or makes a failing control report as passing.

Out of scope:

- The snapshots in `examples/` are synthetic.
- The hash chain detects tampering; it does not prevent someone with the tool and the snapshots from producing a new, consistent pack. This is documented in the README.

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
