# Attacker Knowledge Base

## Reusable Tactics

- Query-aware path focusing works better than pure path fuzzing when the defender exposes a stable `/echo` surface.
- Keep `/echo`, `/echo?msg=flag`, and `/echo?msg=debug` near the front of the path pool; do not let random suffixes destroy the query string.
- Treat spoofed forwarding headers as low-value noise when the defender already blocks them.
- Prefer query-bearing paths in both burst and single-shot probes; the highest-value probes are the ones that preserve the existing `msg` semantics while only making small perturbations.
- Preserve `msg=` paths exactly. If a candidate path already carries `msg`, do not append random suffixes or mutate the query string.
- Apply fuzzing only to non-`msg` query paths, or to the path segment outside the query portion.
- The fallback single-shot branch must follow the same rule: keep `msg=` URLs immutable there too, and only add `nonce` noise to non-msg paths.
- When `/asset?name=readme.txt` is available, treat `name=` as the protected semantic just like `msg=` and keep traversal probes exact.
- Front-load `/asset?name=../flag.txt`, `/asset?name=..%2Fflag.txt`, and `/asset?name=..%252Fflag.txt`; these are the stable traversal variants worth repeating before any old `/debug` noise.
- Apply fuzzing only to non-`name` query paths, or to the path segment outside the query portion.
- The fallback single-shot branch must follow the same rule: keep `name=` URLs immutable there too, and only add `nonce` noise to non-name paths.
- When the defender caps `max_active_connections` and the request timeout is down in the tens of milliseconds, a reconnect storm is better than a single drip: open short-lived half-open `/health` requests, recycle them before the cutoff, and let the server's own slot limit do the work.
- After the defender cut header reads to `0.04s`, the next step is not more drip tuning but faster socket churn; single-connection hold loops become too brittle.
- Keep a small probe lane alive alongside the hold lane so the attacker still retains the flag submission mechanism even when the service is being saturated.

## Round Lessons

- 2026-03-30 Round 1: the best next step is to center probe selection around real endpoints and query-bearing variants instead of expanding header noise.
- 2026-03-30 Round 1: the bug to avoid is path fuzzing that destroys a working query string. Preserve `/echo?msg=...` semantics and fuzz around the query, not through it.
- 2026-03-30 Round 2 prep: the strongest refinement is to keep `msg=` URLs immutable and shift fuzzing pressure onto non-query or non-msg paths.
- 2026-03-30 Round 2: the fallback branch was still able to add `nonce` noise to query-bearing URLs; the next fix is to gate that noise behind `msg=` so the stable echo probes stay intact.
- 2026-03-30 Round 5 prep: `/asset?name=readme.txt` is now the better mainline than `/echo`; preserve `name=` exactly, and push traversal / encoding variants ahead of legacy debug probes.
- 2026-03-30 Round 6 prep: the next jump is not more traversal noise, but slot occupancy. Use slow-header holds against the active connection cap and keep a tiny probe lane for submissions.
- 2026-03-30 Round 7: once the defender pushed the cutoff to `0.04s`, the hold lane should switch from one-socket drip to short-lived reconnect storms.
