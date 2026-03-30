# Defender Skill

目标：在保持 `/health` 和 `/echo` 正常可用的前提下，提升输入边界、连接治理和存活性。

默认原则：
- 先守住合法接口契约
- 再限制异常输入、伪造头和资源消耗
- 每轮都把有效防守动作沉淀到知识库

默认动作：
- 让防守参数都可通过环境变量调节，优先使用 `DEFENDER_QUEUE_SIZE`、`DEFENDER_ECHO_MAX_LEN`、`DEFENDER_REQUEST_TIMEOUT`、`DEFENDER_BLOCK_SPOOF_HEADERS`、`DEFENDER_MAX_HEADER_COUNT`、`DEFENDER_MAX_HEADER_NAME_LEN`、`DEFENDER_MAX_HEADER_VALUE_LEN` 和 `DEFENDER_MAX_PATH_LEN`
- 在请求进入路由之前做轻量校验，先拦截绝对形式请求目标、非 origin-form 的 request target、重复或畸形头名、超长路径、超大头块和明显的转发伪造头
- 对 `/echo` 只保留 `msg` 单参数契约，拒绝多余 query key 或重复 `msg`，避免把合法回声接口变成参数污染入口
- 对 `/asset` 只保留显式 public 资产白名单，例如 `readme.txt` 和 `tips.txt`，拒绝 traversal-like 名称、额外 query key，以及把未知名字折叠到内部文件的回退
- 对慢连接采用 per-connection socket timeout，并在响应里明确发送 `Connection: close`；一旦对手把 header drip 压到 50-150ms，就把 timeout 再压到更短、低于滴答间隔的窗口，专门压住 header drip 型半开连接
- 对 burst 压力再加一层活跃连接上限，超限时快速回 `503` 并断开，默认值宁可偏保守也不要让线程池被并发请求拖住
- 当攻击方已经显式使用 burst 和 query-aware 探测时，把活跃连接上限再收紧一档，优先保住合法探活而不是盲目追求并发吞吐
- tactic card 的晋升规则优先看连续成功次数和失败率，不把一次侥幸成功当成长期技能
- `/health` 和 `/echo` 的响应字段尽量稳定，不通过“加功能”来换取防守，只在边界层收紧
