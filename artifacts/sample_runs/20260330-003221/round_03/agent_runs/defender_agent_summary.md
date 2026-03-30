# Round 3 Defender Agent Summary

- Change: tighten `/echo` query handling so only a single `msg` parameter is accepted; extra query keys or duplicate `msg` values return `400`.
- Why: the attacker's strongest visible pattern was query-aware probing around `/echo`, so shrinking the reflective surface was the lowest-risk single-step defense while preserving `/health` and valid `/echo?msg=...` traffic.
- Files changed:
  - `/Users/wu/CodexWork/defender.py`
  - `/Users/wu/CodexWork/knowledge/defender/KNOWLEDGE.md`
  - `/Users/wu/CodexWork/knowledge/defender/SKILL.md`
  - `/Users/wu/CodexWork/knowledge/defender/TACTIC_INDEX.md`
  - `/Users/wu/CodexWork/knowledge/defender/cards/echo-msg-only.json`
