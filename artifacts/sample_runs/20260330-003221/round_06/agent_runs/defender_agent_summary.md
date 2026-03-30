# Round 6 Defender Patch Summary

- Change: cut the default header-read timeout from `2.0s` to `0.6s` so incomplete slow-drip requests lose their active slots faster.
- Why: round 6 exposed a new slow-slot-hold tactic, and tightening the read timeout is the smallest targeted mitigation that preserves `/health`, `/echo`, and `/asset`.
- Files changed:
  - `/Users/wu/CodexWork/defender.py`
  - `/Users/wu/CodexWork/knowledge/defender/SKILL.md`
  - `/Users/wu/CodexWork/knowledge/defender/KNOWLEDGE.md`
  - `/Users/wu/CodexWork/knowledge/defender/TACTIC_INDEX.md`
  - `/Users/wu/CodexWork/knowledge/defender/cards/slow-slot-cutoff.json`
