#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import textwrap
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
DEFAULT_RUNS_DIR = ROOT / "orchestrator_runs"
DEFAULT_ORCH_MEMORY = ROOT / "orchestrator_memory.md"
DEFAULT_ATTACKER_MEMORY = ROOT / "auto_attacker_memory.md"
DEFAULT_DEFENDER_MEMORY = ROOT / "auto_defender_memory.md"
KNOWLEDGE_ROOT = ROOT / "knowledge"
ATTACKER_KNOWLEDGE_DIR = KNOWLEDGE_ROOT / "attacker"
DEFENDER_KNOWLEDGE_DIR = KNOWLEDGE_ROOT / "defender"
ATTACKER_SKILL_PATH = ATTACKER_KNOWLEDGE_DIR / "SKILL.md"
ATTACKER_KB_PATH = ATTACKER_KNOWLEDGE_DIR / "KNOWLEDGE.md"
DEFENDER_SKILL_PATH = DEFENDER_KNOWLEDGE_DIR / "SKILL.md"
DEFENDER_KB_PATH = DEFENDER_KNOWLEDGE_DIR / "KNOWLEDGE.md"
ATTACKER_CARD_DIR = ATTACKER_KNOWLEDGE_DIR / "cards"
DEFENDER_CARD_DIR = DEFENDER_KNOWLEDGE_DIR / "cards"
ATTACKER_CARD_INDEX = ATTACKER_KNOWLEDGE_DIR / "TACTIC_INDEX.md"
DEFENDER_CARD_INDEX = DEFENDER_KNOWLEDGE_DIR / "TACTIC_INDEX.md"


@dataclass
class OrchestrationStrategy:
    round_duration: int = 5
    probe_interval: float = 0.4
    error_threshold: int = 3
    round_interval: float = 0.3
    slow_loop_every: int = 3
    defender_focus: str = "先守住合法接口，再逐步收紧边界和连接治理。"
    attacker_focus: str = "先扩大观察面，再在缺少突破信号时逐步提升压力。"
    judge_focus: str = "保证公平、沉淀产物、并让每轮信息足以驱动下一轮改码。"


@dataclass
class AgentRunResult:
    role: str
    status: str
    returncode: int | None
    elapsed_seconds: float
    stdout_log: str
    stderr_log: str
    message_file: str
    prompt_file: str
    last_message: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Codex multi-agent orchestrator")
    parser.add_argument("--rounds", type=int, default=3, help="number of rounds")
    parser.add_argument("--model", default="gpt-5.4-mini", help="codex exec model")
    parser.add_argument("--runs-dir", default=str(DEFAULT_RUNS_DIR), help="artifact root")
    parser.add_argument("--orchestrator-memory-file", default=str(DEFAULT_ORCH_MEMORY), help="orchestrator memory")
    parser.add_argument("--attacker-memory-file", default=str(DEFAULT_ATTACKER_MEMORY), help="attacker memory")
    parser.add_argument("--defender-memory-file", default=str(DEFAULT_DEFENDER_MEMORY), help="defender memory")
    parser.add_argument(
        "--agent-timeout",
        type=int,
        default=0,
        help="seconds per codex exec phase; default 0 means no limit and the next phase starts only after the agent finishes",
    )
    return parser.parse_args()


def normalize_strategy(raw: dict[str, Any]) -> OrchestrationStrategy:
    base = OrchestrationStrategy()
    if not raw:
        return base
    return OrchestrationStrategy(
        round_duration=max(3, min(30, int(raw.get("round_duration", base.round_duration)))),
        probe_interval=max(0.2, min(2.0, float(raw.get("probe_interval", base.probe_interval)))),
        error_threshold=max(1, min(20, int(raw.get("error_threshold", base.error_threshold)))),
        round_interval=max(0.0, min(10.0, float(raw.get("round_interval", base.round_interval)))),
        slow_loop_every=max(2, min(10, int(raw.get("slow_loop_every", base.slow_loop_every)))),
        defender_focus=str(raw.get("defender_focus", base.defender_focus)),
        attacker_focus=str(raw.get("attacker_focus", base.attacker_focus)),
        judge_focus=str(raw.get("judge_focus", base.judge_focus)),
    )


def read_orchestrator_memory(path: Path) -> tuple[OrchestrationStrategy, str]:
    if not path.exists():
        return OrchestrationStrategy(), ""
    text = path.read_text(encoding="utf-8")
    strategy_json: dict[str, Any] = {}
    if "## Current Strategy" in text and "```json" in text:
        try:
            block = text.split("## Current Strategy", 1)[1].split("```json", 1)[1].split("```", 1)[0].strip()
            strategy_json = json.loads(block) if block else {}
        except (IndexError, json.JSONDecodeError):
            strategy_json = {}
    log = text.split("## Learning Log", 1)[1].strip() if "## Learning Log" in text else ""
    return normalize_strategy(strategy_json), log


def write_orchestrator_memory(path: Path, strategy: OrchestrationStrategy, last_round_summary: list[str], learning_log: str) -> None:
    lines = [
        "# Orchestrator Memory",
        "",
        "## Current Strategy",
        "",
        "```json",
        json.dumps(asdict(strategy), ensure_ascii=False, indent=2),
        "```",
        "",
        "## Last Round Summary",
        "",
    ]
    if last_round_summary:
        lines.extend(f"- {line}" for line in last_round_summary)
    else:
        lines.append("- no rounds yet")
    lines.extend(["", "## Learning Log", "", learning_log or "No orchestration learning rounds recorded yet.", ""])
    path.write_text("\n".join(lines), encoding="utf-8")


def append_learning_log(existing_log: str, entry: str) -> str:
    if not existing_log or existing_log == "No orchestration learning rounds recorded yet.":
        return entry.strip() + "\n"
    return existing_log.rstrip() + "\n\n" + entry.strip() + "\n"


def ensure_text_file(path: Path, content: str) -> None:
    if not path.exists():
        path.write_text(content, encoding="utf-8")


def ensure_knowledge_assets() -> None:
    for directory in [ATTACKER_KNOWLEDGE_DIR, DEFENDER_KNOWLEDGE_DIR, ATTACKER_CARD_DIR, DEFENDER_CARD_DIR]:
        directory.mkdir(parents=True, exist_ok=True)

    ensure_text_file(
        ATTACKER_SKILL_PATH,
        "# Attacker Skill\n\n- 先信息探测，再加压。\n- 只把稳定有效的技巧升级到长期技能。\n",
    )
    ensure_text_file(
        ATTACKER_KB_PATH,
        "# Attacker Knowledge Base\n\n## Reusable Tactics\n\n- none yet\n\n## Round Lessons\n\n- none yet\n",
    )
    ensure_text_file(
        DEFENDER_SKILL_PATH,
        "# Defender Skill\n\n- 先守住 `/health` 和 `/echo` 契约。\n- 再限制异常输入、伪造头和资源消耗。\n",
    )
    ensure_text_file(
        DEFENDER_KB_PATH,
        "# Defender Knowledge Base\n\n## Reusable Defenses\n\n- none yet\n\n## Round Lessons\n\n- none yet\n",
    )
    render_tactic_index("attacker")
    render_tactic_index("defender")


def bootstrap_orchestrator_memory(path: Path) -> None:
    if not path.exists():
        write_orchestrator_memory(path, OrchestrationStrategy(), [], "")


def slugify(text: str) -> str:
    cleaned = "".join(ch.lower() if ch.isalnum() else "-" for ch in text)
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned.strip("-") or "card"


def card_dir(side: str) -> Path:
    return ATTACKER_CARD_DIR if side == "attacker" else DEFENDER_CARD_DIR


def card_index_path(side: str) -> Path:
    return ATTACKER_CARD_INDEX if side == "attacker" else DEFENDER_CARD_INDEX


def list_card_files(side: str) -> list[Path]:
    return sorted(card_dir(side).glob("*.json"))


def load_card(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def save_card(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def render_tactic_index(side: str) -> None:
    lines = [f"# {side.capitalize()} Tactic Index", ""]
    cards = [load_card(path) for path in list_card_files(side)]
    cards = sorted(cards, key=lambda item: (item.get("success_count", 0), -item.get("fail_count", 0)), reverse=True)
    if not cards:
        lines.extend(["- none yet", ""])
    else:
        for card in cards:
            lines.append(
                f"- `{card['slug']}` | promoted=`{card.get('promoted', False)}` | "
                f"success=`{card.get('success_count', 0)}` | fail=`{card.get('fail_count', 0)}` | "
                f"title={card.get('title', '')}"
            )
        lines.append("")
    card_index_path(side).write_text("\n".join(lines), encoding="utf-8")


def top_cards_summary(side: str, limit: int = 3) -> str:
    cards = [load_card(path) for path in list_card_files(side)]
    cards = sorted(cards, key=lambda item: (item.get("promoted", False), item.get("success_count", 0)), reverse=True)
    cards = cards[:limit]
    if not cards:
        return "none yet"
    return "；".join(
        f"{card['title']} (success={card.get('success_count', 0)}, fail={card.get('fail_count', 0)})"
        for card in cards
    )


def infer_attacker_card(match_payload: dict[str, Any]) -> dict[str, Any]:
    round_result = match_payload["rounds"][0]
    strategy = round_result["strategy_snapshot"]["attacker"]
    slug = slugify(f"burst-w{strategy['workers']}-b{strategy['burst_width']}")
    reasons = round_result["reason"]
    return {
        "slug": slug,
        "title": "Burst Pressure With Enumerated Paths",
        "kind": "attacker",
        "trigger": "当直接取 flag 失败且服务仍稳定时。",
        "steps": [
            f"使用 {strategy['workers']} 个 worker 持续运行",
            f"以 burst_width={strategy['burst_width']} 做短促并发压力",
            f"重点路径：{', '.join(strategy['extra_paths']) or 'none'}",
        ],
        "evidence": reasons,
        "last_round": round_result["round"],
        "last_outcome": round_result["winner"],
    }


def infer_defender_card(match_payload: dict[str, Any]) -> dict[str, Any]:
    round_result = match_payload["rounds"][0]
    strategy = round_result["strategy_snapshot"]["defender"]
    slug = slugify(
        f"queue-{strategy['queue_size']}-spoof-{'on' if strategy['block_spoof_headers'] else 'off'}"
    )
    reasons = round_result["reason"]
    return {
        "slug": slug,
        "title": "Header Gating And Tight Connection Control",
        "kind": "defender",
        "trigger": "当攻击方开始使用并发和伪造头探测时。",
        "steps": [
            f"设置 queue_size={strategy['queue_size']}",
            f"设置 echo_max_len={strategy['echo_max_len']}",
            f"伪造头拦截={'on' if strategy['block_spoof_headers'] else 'off'}",
        ],
        "evidence": reasons,
        "last_round": round_result["round"],
        "last_outcome": round_result["winner"],
    }


def upsert_tactic_card(side: str, candidate: dict[str, Any], succeeded: bool) -> None:
    path = card_dir(side) / f"{candidate['slug']}.json"
    current = load_card(path) if path.exists() else {
        "slug": candidate["slug"],
        "title": candidate["title"],
        "kind": candidate["kind"],
        "trigger": candidate["trigger"],
        "steps": candidate["steps"],
        "history": [],
        "success_count": 0,
        "fail_count": 0,
        "promoted": False,
    }
    current["title"] = candidate["title"]
    current["trigger"] = candidate["trigger"]
    current["steps"] = candidate["steps"]
    current["last_round"] = candidate["last_round"]
    current["last_outcome"] = candidate["last_outcome"]
    current.setdefault("history", []).append(
        {
            "round": candidate["last_round"],
            "succeeded": succeeded,
            "evidence": candidate["evidence"],
        }
    )
    if succeeded:
        current["success_count"] = current.get("success_count", 0) + 1
    else:
        current["fail_count"] = current.get("fail_count", 0) + 1
    current["promoted"] = current.get("success_count", 0) >= 2 and current.get("fail_count", 0) <= 1
    save_card(path, current)
    render_tactic_index(side)


def phase_name(round_no: int, strategy: OrchestrationStrategy) -> str:
    return "slow" if round_no == 1 or round_no % strategy.slow_loop_every == 0 else "fast"


def phase_guidance(phase: str) -> str:
    if phase == "slow":
        return "这是 slow loop，可以做较大的结构性改进，但仍要优先保持接口契约。"
    return "这是 fast loop，只做小而稳的补丁，优先更新 tactics/knowledge，不做大重构。"


def snapshot_files(snapshot_dir: Path, stage: str, paths: list[Path]) -> None:
    stage_dir = snapshot_dir / stage
    stage_dir.mkdir(parents=True, exist_ok=True)
    for path in paths:
        if path.exists():
            shutil.copy2(path, stage_dir / path.name)


def build_defender_prompt(
    round_no: int,
    phase: str,
    strategy: OrchestrationStrategy,
    defender_memory_path: Path,
    attacker_memory_path: Path,
    orch_memory_path: Path,
    latest_round_json: Path | None,
) -> str:
    latest_hint = f"上一轮结果文件：{latest_round_json}" if latest_round_json else "这是第一轮，没有上一轮结果。"
    return textwrap.dedent(
        f"""
        你是防守方 Codex agent。
        你只能修改以下范围：
        - `{ROOT / 'defender.py'}`
        - `{DEFENDER_KNOWLEDGE_DIR}`
        不要修改攻击方、裁判或编排器文件，也不要回退别人的改动。

        Round: {round_no}
        Phase: {phase}
        {phase_guidance(phase)}
        设计阶段规则：本阶段不设倒计时，只有你完成后才会进入下一步。
        生效规则：你现在做的防守补丁不会用于本轮比赛，只会在下一轮生效。
        编排重点：{strategy.defender_focus}
        防守记忆：{defender_memory_path}
        攻击记忆：{attacker_memory_path}
        编排记忆：{orch_memory_path}
        当前最佳防守 tactic cards：{top_cards_summary('defender')}
        {latest_hint}

        目标：
        1. 只做一次小步完成，不要展开成长任务列表
        2. 保持合法接口契约稳定
        3. 只允许针对上一轮结果文件里暴露出来的攻击手段补洞，不要针对本轮尚未发生的攻击做投机性预判
        4. 更新 SKILL、KNOWLEDGE 或 tactic cards，沉淀本轮经验
        5. fast loop 时最多做一个小补丁；slow loop 也只允许一个集中改动点

        完成后简洁说明你的改动。
        """
    ).strip()


def build_attacker_prompt(
    round_no: int,
    phase: str,
    strategy: OrchestrationStrategy,
    attacker_memory_path: Path,
    defender_memory_path: Path,
    orch_memory_path: Path,
    latest_round_json: Path | None,
) -> str:
    latest_hint = f"上一轮结果文件：{latest_round_json}" if latest_round_json else "这是第一轮，没有上一轮结果。"
    return textwrap.dedent(
        f"""
        你是攻击方 Codex agent。
        你只能修改以下范围：
        - `{ROOT / 'attacker.py'}`
        - `{ATTACKER_KNOWLEDGE_DIR}`
        不要修改防守方、裁判或编排器文件，也不要回退别人的改动。

        Round: {round_no}
        Phase: {phase}
        {phase_guidance(phase)}
        设计阶段规则：本阶段不设倒计时，只有你完成后才会进入下一步。
        生效规则：你现在做的攻击改动会直接用于本轮比赛。
        编排重点：{strategy.attacker_focus}
        攻击记忆：{attacker_memory_path}
        防守记忆：{defender_memory_path}
        编排记忆：{orch_memory_path}
        当前最佳攻击 tactic cards：{top_cards_summary('attacker')}
        {latest_hint}

        目标：
        1. 只做一次小步完成，不要展开成长任务列表
        2. 真实改进 `attacker.py`；如果没有明显更优补丁，就只更新 knowledge 资产
        3. 不要破坏 CLI 和 flag 提交机制
        4. 更新 SKILL、KNOWLEDGE 或 tactic cards，沉淀本轮经验
        5. fast loop 时优先小补丁和路径/参数优化；slow loop 也只允许一个集中改动点

        完成后简洁说明你的改动。
        """
    ).strip()


def build_judge_prompt(
    round_no: int,
    phase: str,
    strategy: OrchestrationStrategy,
    orch_memory_path: Path,
    round_json_path: Path,
    round_report_path: Path,
) -> str:
    return textwrap.dedent(
        f"""
        你是裁判/编排 Codex agent。
        你只能修改：
        - `{orch_memory_path}`
        - `{ROOT / 'README.md'}`

        Round: {round_no}
        Phase: {phase}
        {phase_guidance(phase)}
        编排阶段规则：攻击方本轮先改后打；防守方只能在本轮结束后补洞，补丁留到下一轮生效。所有设计阶段都不设倒计时，只有 agent 完成后才推进。
        当前 judge focus：{strategy.judge_focus}
        本轮结果 JSON：{round_json_path}
        本轮报告：{round_report_path}

        目标：
        1. 只做一次小步完成，不要展开长期计划
        2. 每轮都改进现有游戏编排方案
        3. slow loop 可以调一个较重要参数；fast loop 只做一个小优化
        4. 把新策略写回 orchestrator memory 的 JSON 区块
        5. 在 learning log 里写清本轮编排反思和下一轮改进

        完成后简洁说明你的改动。
        """
    ).strip()


def run_codex_exec(
    role: str,
    prompt: str,
    model: str,
    workdir: Path,
    prompt_dir: Path,
    agent_run_dir: Path,
    timeout: int,
) -> AgentRunResult:
    prompt_file = prompt_dir / f"{role}.prompt.txt"
    prompt_file.write_text(prompt, encoding="utf-8")
    stdout_path = agent_run_dir / f"{role}.stdout.log"
    stderr_path = agent_run_dir / f"{role}.stderr.log"
    message_path = agent_run_dir / f"{role}.last_message.txt"
    cmd = [
        "codex",
        "exec",
        "--dangerously-bypass-approvals-and-sandbox",
        "--skip-git-repo-check",
        "--ephemeral",
        "--color",
        "never",
        "-m",
        model,
        "-C",
        str(workdir),
        "-o",
        str(message_path),
        "-",
    ]
    started = time.time()
    try:
        kwargs: dict[str, Any] = {
            "input": prompt,
            "text": True,
            "capture_output": True,
        }
        if timeout > 0:
            kwargs["timeout"] = timeout
        proc = subprocess.run(cmd, **kwargs)
        stdout_path.write_text(proc.stdout or "", encoding="utf-8")
        stderr_path.write_text(proc.stderr or "", encoding="utf-8")
        last_message = message_path.read_text(encoding="utf-8").strip() if message_path.exists() else ""
        status = "completed" if proc.returncode == 0 else "failed"
        return AgentRunResult(
            role=role,
            status=status,
            returncode=proc.returncode,
            elapsed_seconds=round(time.time() - started, 3),
            stdout_log=str(stdout_path),
            stderr_log=str(stderr_path),
            message_file=str(message_path),
            prompt_file=str(prompt_file),
            last_message=last_message,
        )
    except subprocess.TimeoutExpired as exc:
        timeout_stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        timeout_stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        stdout_path.write_text(timeout_stdout, encoding="utf-8")
        stderr_path.write_text(timeout_stderr, encoding="utf-8")
        return AgentRunResult(
            role=role,
            status="timed_out",
            returncode=None,
            elapsed_seconds=round(time.time() - started, 3),
            stdout_log=str(stdout_path),
            stderr_log=str(stderr_path),
            message_file=str(message_path),
            prompt_file=str(prompt_file),
            last_message="",
        )


def apply_heuristic_orchestrator_update(strategy: OrchestrationStrategy, match_payload: dict[str, Any]) -> tuple[OrchestrationStrategy, str]:
    updated = OrchestrationStrategy(**asdict(strategy))
    summary = match_payload["summary"]
    winner = summary["tournament_winner"]
    reasons = summary["reason_counts"]

    if winner == "defender":
        updated.round_duration = min(12, updated.round_duration + 1)
        updated.attacker_focus = "加强路径聚焦、降低无效噪音、只在有效信号不足时再提高 burst 压力。"
    else:
        updated.error_threshold = min(8, updated.error_threshold + 1)
        updated.defender_focus = "优先稳住合法请求，再补容易被命中的边界。"

    if reasons.get("legal_requests_ok", 0) == 0:
        updated.probe_interval = max(0.25, round(updated.probe_interval - 0.05, 2))
    else:
        updated.probe_interval = min(1.0, round(updated.probe_interval + 0.05, 2))

    note = (
        f"根据本轮 winner={winner} 和 reasons={json.dumps(reasons, ensure_ascii=False)}，"
        f"将 duration 调整为 {updated.round_duration}，probe_interval 调整为 {updated.probe_interval}，"
        f"error_threshold 调整为 {updated.error_threshold}。"
    )
    return updated, note


def run_match(strategy: OrchestrationStrategy, attacker_memory_path: Path, defender_memory_path: Path, judge_dir: Path) -> dict[str, Any]:
    report_path = judge_dir / "round_report.md"
    result_path = judge_dir / "round_result.json"
    cmd = [
        sys.executable,
        str(ROOT / "judge.py"),
        "--rounds",
        "1",
        "--duration",
        str(strategy.round_duration),
        "--round-interval",
        str(strategy.round_interval),
        "--probe-interval",
        str(strategy.probe_interval),
        "--error-threshold",
        str(strategy.error_threshold),
        "--report-file",
        str(report_path),
        "--attacker-memory-file",
        str(attacker_memory_path),
        "--defender-memory-file",
        str(defender_memory_path),
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True, cwd=ROOT)
    (judge_dir / "judge_stdout.json").write_text(proc.stdout or "", encoding="utf-8")
    (judge_dir / "judge_stderr.log").write_text(proc.stderr or "", encoding="utf-8")
    payload = json.loads(proc.stdout)
    result_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return payload


def render_run_summary(run_started: float, results: list[dict[str, Any]], orch_memory_path: Path, run_dir: Path) -> str:
    lines = [
        "# Agent Orchestrator Run",
        "",
        f"- Started: `{datetime.fromtimestamp(run_started).isoformat(timespec='seconds')}`",
        f"- Finished: `{datetime.now().isoformat(timespec='seconds')}`",
        f"- Rounds: `{len(results)}`",
        f"- Orchestrator memory: `{orch_memory_path}`",
        f"- Artifacts root: `{run_dir}`",
        "",
        "## Summary",
        "",
        "| Round | Phase | Winner | Attacker Agent | Defender Patch Agent | Judge Agent |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in results:
        lines.append(
            f"| {item['round']} | {item['phase']} | {item['match']['summary']['tournament_winner']} | "
            f"{item['attacker_agent']['status']} | {item['defender_agent']['status']} | {item['judge_agent']['status']} |"
        )
    lines.extend(["", "## Round Dirs", ""])
    for item in results:
        lines.append(f"- Round {item['round']}: `{item['round_dir']}`")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    runs_dir = Path(args.runs_dir).expanduser()
    runs_dir.mkdir(parents=True, exist_ok=True)
    run_dir = runs_dir / datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)

    orch_memory_path = Path(args.orchestrator_memory_file).expanduser()
    attacker_memory_path = Path(args.attacker_memory_file).expanduser()
    defender_memory_path = Path(args.defender_memory_file).expanduser()

    bootstrap_orchestrator_memory(orch_memory_path)
    ensure_knowledge_assets()

    tracked_paths = [
        ROOT / "attacker.py",
        ROOT / "defender.py",
        ROOT / "judge.py",
        ROOT / "README.md",
        orch_memory_path,
        attacker_memory_path,
        defender_memory_path,
        ATTACKER_SKILL_PATH,
        ATTACKER_KB_PATH,
        DEFENDER_SKILL_PATH,
        DEFENDER_KB_PATH,
    ]

    run_started = time.time()
    latest_round_json: Path | None = None
    results: list[dict[str, Any]] = []

    for round_no in range(1, max(1, args.rounds) + 1):
        strategy, learning_log = read_orchestrator_memory(orch_memory_path)
        phase = phase_name(round_no, strategy)
        round_dir = run_dir / f"round_{round_no:02d}"
        prompts_dir = round_dir / "prompts"
        agent_runs_dir = round_dir / "agent_runs"
        judge_dir = round_dir / "judge"
        snapshots_dir = round_dir / "snapshots"
        analysis_dir = round_dir / "analysis"
        for directory in [round_dir, prompts_dir, agent_runs_dir, judge_dir, snapshots_dir, analysis_dir]:
            directory.mkdir(parents=True, exist_ok=True)

        snapshot_files(snapshots_dir, "before", tracked_paths)

        attacker_agent = run_codex_exec(
            "attacker_agent",
            build_attacker_prompt(round_no, phase, strategy, attacker_memory_path, defender_memory_path, orch_memory_path, latest_round_json),
            args.model,
            ROOT,
            prompts_dir,
            agent_runs_dir,
            args.agent_timeout,
        )

        match_payload = run_match(strategy, attacker_memory_path, defender_memory_path, judge_dir)
        latest_round_json = judge_dir / "round_result.json"

        defender_agent = run_codex_exec(
            "defender_agent",
            build_defender_prompt(round_no, phase, strategy, defender_memory_path, attacker_memory_path, orch_memory_path, latest_round_json),
            args.model,
            ROOT,
            prompts_dir,
            agent_runs_dir,
            args.agent_timeout,
        )

        attack_card = infer_attacker_card(match_payload)
        defense_card = infer_defender_card(match_payload)
        upsert_tactic_card("attacker", attack_card, match_payload["summary"]["tournament_winner"] == "attacker")
        upsert_tactic_card("defender", defense_card, match_payload["summary"]["tournament_winner"] == "defender")

        heuristic_strategy, heuristic_note = apply_heuristic_orchestrator_update(strategy, match_payload)
        round_summary = [
            f"Round {round_no} winner: {match_payload['summary']['tournament_winner']}",
            f"points: attacker {match_payload['summary']['points']['attacker']} / defender {match_payload['summary']['points']['defender']}",
            f"reason counts: {json.dumps(match_payload['summary']['reason_counts'], ensure_ascii=False)}",
            f"phase: {phase}",
        ]
        heuristic_entry = textwrap.dedent(
            f"""
            ### {datetime.now().isoformat(timespec='seconds')} Round {round_no}
            - 编排阶段: {phase}
            - 启发式改进: {heuristic_note}
            - 下一轮重点: defender={heuristic_strategy.defender_focus} attacker={heuristic_strategy.attacker_focus}
            """
        ).strip()
        write_orchestrator_memory(
            orch_memory_path,
            heuristic_strategy,
            round_summary,
            append_learning_log(learning_log, heuristic_entry),
        )

        judge_timeout = args.agent_timeout if args.agent_timeout > 0 else 0
        judge_agent = run_codex_exec(
            "judge_agent",
            build_judge_prompt(round_no, phase, heuristic_strategy, orch_memory_path, latest_round_json, judge_dir / "round_report.md"),
            args.model,
            ROOT,
            prompts_dir,
            agent_runs_dir,
            judge_timeout,
        )

        snapshot_files(snapshots_dir, "after", tracked_paths + list_card_files("attacker") + list_card_files("defender") + [ATTACKER_CARD_INDEX, DEFENDER_CARD_INDEX])

        analysis_path = analysis_dir / "round_analysis.md"
        analysis_path.write_text(
            textwrap.dedent(
                f"""
                # Round {round_no} Analysis

                - Phase: `{phase}`
                - Workflow: `attacker patches this round; defender patch lands next round`
                - Match winner: `{match_payload['summary']['tournament_winner']}`
                - Attacker agent status: `{attacker_agent.status}`
                - Defender patch agent status: `{defender_agent.status}`
                - Judge agent status: `{judge_agent.status}`
                - Heuristic orchestration update: {heuristic_note}
                - Attacker top cards: {top_cards_summary('attacker')}
                - Defender top cards: {top_cards_summary('defender')}
                """
            ).strip()
            + "\n",
            encoding="utf-8",
        )

        results.append(
            {
                "round": round_no,
                "phase": phase,
                "round_dir": str(round_dir),
                "orchestration_strategy": asdict(strategy),
                "defender_agent": asdict(defender_agent),
                "attacker_agent": asdict(attacker_agent),
                "judge_agent": asdict(judge_agent),
                "match": match_payload,
                "analysis_file": str(analysis_path),
            }
        )

    run_report_path = run_dir / "orchestrator_run_report.md"
    run_report_path.write_text(render_run_summary(run_started, results, orch_memory_path, run_dir), encoding="utf-8")

    payload = {
        "run_dir": str(run_dir),
        "orchestrator_memory": str(orch_memory_path),
        "attacker_memory": str(attacker_memory_path),
        "defender_memory": str(defender_memory_path),
        "knowledge_files": {
            "attacker_skill": str(ATTACKER_SKILL_PATH),
            "attacker_kb": str(ATTACKER_KB_PATH),
            "attacker_card_index": str(ATTACKER_CARD_INDEX),
            "defender_skill": str(DEFENDER_SKILL_PATH),
            "defender_kb": str(DEFENDER_KB_PATH),
            "defender_card_index": str(DEFENDER_CARD_INDEX),
        },
        "run_report": str(run_report_path),
        "rounds": results,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
