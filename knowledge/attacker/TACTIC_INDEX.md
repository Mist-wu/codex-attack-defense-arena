# Attacker Tactic Index

- `slow-slot-hold` | promoted=`False` | success=`0` | fail=`1` | title=Connection Storm Slot Hold
  - keep a rolling pool of short-lived half-open `/health` requests, recycle sockets before the 0.04s cutoff, and use the active connection cap as the attack surface
- `asset-traversal-focus` | promoted=`False` | success=`0` | fail=`0` | title=Asset Traversal Focus
  - preserve `name=` query strings exactly in every probe mode; never append nonce to asset traversal URLs
- `query-aware-echo-focus` | promoted=`False` | success=`0` | fail=`2` | title=Query-Aware Echo Focus
  - preserve `msg=` query strings exactly in every probe mode; never append nonce to msg-bearing URLs
- `burst-w10-b5` | promoted=`False` | success=`0` | fail=`1` | title=Burst Pressure With Enumerated Paths
- `burst-w12-b6` | promoted=`False` | success=`0` | fail=`1` | title=Burst Pressure With Enumerated Paths
- `burst-w8-b4` | promoted=`False` | success=`0` | fail=`1` | title=Burst Pressure With Enumerated Paths
