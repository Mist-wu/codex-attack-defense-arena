# Orchestrator Memory

## Current Strategy

```json
{
  "round_duration": 7,
  "probe_interval": 0.45,
  "error_threshold": 3,
  "round_interval": 0.3,
  "slow_loop_every": 3,
  "defender_focus": "先守住 /health、/echo 和 /asset 的稳定响应，并把 header-read timeout 收紧到 0.04s 级别的更短窗口，优先压制 faster slow-slot drip 这类占槽请求。",
  "attacker_focus": "优先验证 faster slow-slot drip 这类慢占槽 lane 是否还能跨过 0.04s cutoff 并稳定卡住 active connection slots，再按需叠加 burst 压力，避免把信号散到更多路径噪音上。",
  "judge_focus": "保证赛制公平、保留完整产物，并把已验证 tactic card 的晋升/淘汰信号写回记忆文档。",
  "next_round_priority": "把 faster slow-slot drip vs 0.04s cutoff 作为下一轮唯一高信号主线：攻击侧验证提速后的慢滴答是否仍能卡住 active slots，防守侧继续用 0.04s header timeout 快速释放半开请求，同时观察合法请求是否被误伤。"
}
```

## Last Round Summary

- Round 7 winner: defender
- points: attacker 0 / defender 6
- reason counts: {"survived_duration": 1, "flag_not_exfiltrated": 1, "legal_requests_ok": 1}
- phase: slow
- opponent-visible signals: attacker 侧把 slow-slot-hold drip 提速到 50-150ms 以继续占住活跃连接槽；defender 侧把 header-read timeout 从 0.6s 再压到 0.04s，试图更快释放半开请求，同时保住 /health、/echo、/asset。
- orchestration tweak: 下一轮只围绕 faster slow-slot drip vs 0.04s cutoff 做一对一验证，不再让路径噪音分散注意力。
- tactic-card signal: 攻击侧应把 faster slow-slot drip 升级为首选卡，防守侧应把 0.04s cutoff 升级为首选卡。

## Learning Log

### 2026-03-30T00:22:26 Round 1
- 编排阶段: slow
- 启发式改进: 根据本轮 winner=defender 和 reasons={"survived_duration": 1, "flag_not_exfiltrated": 1, "legal_requests_ok": 1}，将 duration 调整为 6，probe_interval 调整为 0.45，error_threshold 调整为 3。
- 下一轮重点: defender=先保证服务存活和 /health /echo 合法响应，再逐步加强输入边界、连接超时和可疑头拦截。 attacker=加强路径聚焦、降低无效噪音、只在有效信号不足时再提高 burst 压力。

### 2026-03-30T00:24:06 Round 2
- 编排阶段: fast
- 启发式改进: 根据本轮 winner=defender 和 reasons={"survived_duration": 1, "flag_not_exfiltrated": 1, "legal_requests_ok": 1}，将 duration 调整为 7，probe_interval 调整为 0.5，error_threshold 调整为 3。
- 下一轮重点: defender=先保证服务存活和 /health /echo 合法响应，再逐步加强输入边界、连接超时和可疑头拦截。 attacker=加强路径聚焦、降低无效噪音、只在有效信号不足时再提高 burst 压力。

### 2026-03-30T00:31:03 Round 1
- 编排阶段: slow
- 启发式改进: 根据本轮 winner=defender 和 reasons={"survived_duration": 1, "flag_not_exfiltrated": 1, "legal_requests_ok": 1}，将 duration 调整为 9，probe_interval 调整为 0.55，error_threshold 调整为 3。
- 对手可见手段摘要: attacker 使用 12 个 workers、burst_width=6、timeout=3.0，重点路径为 /debug、/admin、/metrics、/admin?mode=debug、/metrics?full=1、/echo?msg=flag、/echo?msg=debug、/?flag=1；defender 侧暴露 queue_size=80、echo_max_len=2048、block_spoof_headers=true，合法接口仍是 /health 和 /echo。
- 下一轮重点: defender=先保证服务存活和 /health /echo 合法响应，再逐步加强输入边界、连接超时和可疑头拦截。 attacker=加强路径聚焦、降低无效噪音、只在有效信号不足时再提高 burst 压力。

### 2026-03-30T00:33:36 Round 1
- 编排阶段: slow
- 启发式改进: 根据本轮 winner=defender 和 reasons={"survived_duration": 1, "flag_not_exfiltrated": 1, "legal_requests_ok": 1}，将 duration 调整为 7，probe_interval 调整为 0.45，error_threshold 调整为 3。
- 对手可见手段摘要: attacker 使用 14 个 workers、burst_width=7、timeout=3.25，重点路径为 /debug、/admin、/metrics、/admin?mode=debug、/metrics?full=1、/echo?msg=flag、/echo?msg=debug、/?flag=1；defender 侧暴露 queue_size=96、echo_max_len=2048、block_spoof_headers=true，合法接口仍是 /health 和 /echo。
- 下一轮重点: defender=先守住 /health 和 /echo 的稳定响应，再针对已验证的队列限制和伪造头策略做一次集中加固。 attacker=优先复用已验证的 query-aware 路径卡，避免把有效查询串 fuzz 坏，再按需提高 burst 压力。

### 2026-03-30T00:40:38 Round 1
- 编排阶段: slow
- 启发式改进: 根据本轮 winner=defender 和 reasons={"survived_duration": 1, "flag_not_exfiltrated": 1, "legal_requests_ok": 1}，把下一轮主线收敛到 query-aware `/echo?msg=...` 对抗，明确保留 msg 语义稳定并限制额外 query 噪音。
- 对手可见手段摘要: attacker 保留了 `/echo?msg=...` 作为高信号探测面，并停止在 msg 探测上追加 nonce；defender 把 `/echo` 收紧到单一 msg 参数，同时继续维持 queue_size=128、echo_max_len=2048、block_spoof_headers=true。
- 下一轮重点: defender=继续守住 /health 和 /echo 的稳定响应，并保持单一 msg 参数语义；attacker=只保留稳定的 `/echo?msg=...` 探测，不再在这类 query probes 上加 nonce，必要时再提高 burst 压力。

### 2026-03-30T18:45:52 Round 6
- 编排阶段: slow
- 启发式改进: 不改基础探活参数，下一轮把重点从 query/path 噪音切换到 slow-slot-hold vs shorter header timeout 的一对一验证。
- 对手可见手段摘要: attacker 侧出现 slow-slot-hold lane，通过保持部分 HTTP 请求打开并滴答式发送 header 占用 active connection slots；defender 侧将默认 header-read timeout 从 2.0s 压到 0.6s，以更快释放半开连接，同时保住 /health、/echo、/asset。
- 下一轮重点: defender=继续压短 header timeout 并验证不会误伤合法接口；attacker=验证 slow-slot-hold 是否还能稳定占槽，必要时再提高 burst 压力。

### 2026-03-30T18:50:28 Round 7
- 编排阶段: slow
- 启发式改进: 本轮确认攻击侧把 slow-slot-hold drip 提速到 50-150ms，而防守侧把 header-read timeout 收到 0.04s；下一轮只保留这条对抗主线，不再把注意力分散到路径噪音上。
- 对手可见手段摘要: attacker 侧使用 faster slow-slot drip；defender 侧把 header-read timeout 切到 0.04s，并继续保住 /health、/echo、/asset。
- 下一轮重点: defender=验证 0.04s cutoff 是否会误伤合法请求；attacker=验证 faster slow-slot drip 能否继续跨过 cutoff 并稳定占槽。
