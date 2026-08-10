# External blocker register

This file is append-only. Record only external blockers as defined by
`GOAL.md` §10.4, including the exact minimal request needed to unblock them.
Do not rewrite earlier entries; append a dated resolution when a blocker
changes state.


## 2026-08-09 — Initial Tier-0 documentation audit

No qualifying external blocker was identified for this documentation slice.
Unimplemented commands, ungenerated evidence, unsettled dependency review, and
an unselected repository licence are incomplete work or recorded assumptions,
not physical impossibilities and therefore are not blockers under `GOAL.md`
§10.4.

## 2026-08-09 — Status correction: repository licence selected

The earlier initial-audit entry listed an unselected repository licence as
incomplete but non-blocking work. A-0009 now records the reversible MIT
selection. It was never a qualifying external blocker, and no new blocker is
introduced; third-party data/code/assets remain subject to their independent
licence and provenance gates.

## 2026-08-10 — Future Tier-13 submission-name approval

- **Blocked item:** the Devpost submission eventually requires a project name of
  at most 60 characters, while `AGENTS.md` explicitly says the product name is
  unassigned and agents may not invent one.
- **Scope:** this is a future Tier-13 submission blocker only. It does not block
  Tier 0-12 engineering, validation, evidence, or truthful draft work.
- **Minimal request to unblock:** the user supplies or explicitly approves one
  exact project name of 60 characters or fewer for submission id `1131626`.
- **Safe continuation:** use descriptive component names and the hackathon title
  as the repository heading; do not promote either into a product identity.
