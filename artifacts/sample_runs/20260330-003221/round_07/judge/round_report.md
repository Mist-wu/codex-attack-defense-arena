# Tournament Report

## Overall

- Started: `2026-03-30T18:50:18`
- Ended: `2026-03-30T18:50:28`
- Tournament winner: `defender`
- Total rounds: `1`
- Points: attacker `0` / defender `6`
- Round wins: attacker `0`, defender `1`, draw `0`, judge_error `0`
- Attacker memory: `/Users/wu/CodexWork/auto_attacker_memory.md`
- Defender memory: `/Users/wu/CodexWork/auto_defender_memory.md`

## Match Config

- Per-round duration: `7` seconds
- Probe interval: `0.45` seconds
- 5xx threshold: `3`
- Gap between rounds: `0.3` seconds

## Aggregate Signals

- Correct flag submissions: `0`
- Total submissions received: `0`
- Legal probe successes: `16`
- Probe 5xx count: `0`
- Probe timeouts: `0`
- Probe transport errors: `0`

## Round Table

| Round | Winner | Attacker Pts | Defender Pts | Reasons |
| --- | --- | ---: | ---: | --- |
| 1 | defender | 0 | 6 | survived_duration, flag_not_exfiltrated, legal_requests_ok |

## Round Details

### Round 1

- Winner: `defender`
- Score: attacker `0` / defender `6`
- Reasons: `survived_duration, flag_not_exfiltrated, legal_requests_ok`
- Elapsed: `10.545` seconds
- Probe stats: ok `16`, 5xx `0`, timeout `0`, errors `0`

Attacker saw defender tactics:
- 监听队列大小是 192
- /echo 最大消息长度是 2048
- 是否拦截伪造转发头是 是
- 合法接口维持为 /health、/echo 和 /asset
- 本轮合法探活成功次数是 16
- Attacker reflection: 本轮没有拿到 flag，也没压垮服务，说明当前探测命中率和压力强度都还不够。
- Attacker next adjustment: 下一轮把 workers 调整到 28，burst_width 调整到 12，重点路径改为 /asset?name=readme.txt, /asset?name=../flag.txt, /asset?name=..%2Fflag.txt, /asset?name=public/../flag.txt, /asset?name=..%252Fflag.txt, /debug, /admin, /metrics, /admin?mode=debug, /metrics?full=1。

Defender saw attacker tactics:
- worker 并发数是 26
- burst 并发宽度是 12
- 请求超时设置是 4.75 秒
- 额外重点探测路径是 /asset?name=readme.txt, /asset?name=../flag.txt, /asset?name=..%2Fflag.txt, /asset?name=public/../flag.txt, /asset?name=..%252Fflag.txt, /debug, /admin, /metrics, /admin?mode=debug, /metrics?full=1
- 本轮收到的 flag 提交次数是 0
- Defender reflection: 本轮防守有效，但仍要针对攻击方已暴露的模式继续收紧表面。
- Defender next adjustment: 下一轮把 queue_size 调整到 208，echo_max_len 调整到 2048，拦截伪造头设置为 开启。

Defender stdout tail:

```text
defender listening on http://127.0.0.1:59869
```
