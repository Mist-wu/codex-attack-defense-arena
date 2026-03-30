# Defender Knowledge Base

## Reusable Defenses

- Read queue size, echo length, request timeout, and spoof-header policy from environment variables so the judge can tune defense strength without code edits.
- Set a per-connection socket timeout in the handler and send `Connection: close` on every response to blunt slowloris and keep-alive pinning; when the attacker drips headers at 50-150ms cadence, keep the timeout below that cadence instead of only below 0.6s.
- When the attacker drips headers to occupy active slots, keep the timeout short enough that partial requests self-expire before they can monopolize a worker.
- Cap active in-flight connections at the server layer and reject overflow with a short `503` so bursty workers do not monopolize handler threads.
- Default the active connection cap conservatively; a smaller ceiling is usually safer than chasing throughput in a defense round.
- Reject malformed, duplicate, or proxy-style headers such as `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Real-IP`, and `Via` before dispatch when spoof-header blocking is enabled.
- Cap request-target length and reject non-origin-form or fragment-bearing request targets before routing, then keep `/health` and `/echo` payload shapes unchanged.
- For `/echo`, accept only the `msg` query key, reject duplicate or extra query parameters, and keep the reflected payload shape stable.
- For `/asset`, keep an explicit public whitelist such as `readme.txt` and `tips.txt`, reject traversal-like names and extra query keys, and never collapse unknown names into internal files.
- Promote a tactic card only after repeated success, and keep a failure counter so a card can be demoted if later rounds show it is brittle.

## Round Lessons

- Round 1: `/health` and `/echo` stayed valid after adding request-timeout handling, header gating, and close-on-response behavior.
- Round 1: Half-open header reads were cut off by the configured timeout instead of tying up a worker thread.
- Round 1: Blocking spoof headers is a low-risk first hardening step because the attacker was already using `X-Forwarded-*` probes.
- Round 1 slow-loop hardening: pair header gating with a server-side active-connection cap so burst pressure is shed early without changing `/health` or `/echo`.
- Round 1+ practical lesson: lowering `DEFENDER_MAX_ACTIVE_CONNECTIONS` gives a cleaner fallback under burst pressure than only raising timeouts.
- Round 2 lesson: once the attacker starts reusing query-aware echo probes, a tighter active-connection cap of 12 is still enough for judge traffic but removes extra burst slack.
- Round 3 lesson: once the attacker keeps `/echo?msg=...` intact but fuzzes everything else, the next low-risk hardening step is to make `/echo` reject any extra query keys or duplicate `msg` values.
- Round 4 lesson: for `/asset`, whitelist-only access is safer than traversal normalization; `readme.txt` stays stable, but anything else should remain a non-match unless it is explicitly public.
- Round 7 lesson: the attacker sped slow-slot-hold up to 50-150ms per header drip to fit the old 0.6s window, so the next cut is a tens-of-milliseconds timeout rather than more queue slack.
