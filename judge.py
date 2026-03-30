#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
DEFAULT_REPORT = ROOT / "tournament_report.md"
DEFAULT_ATTACKER_MEMORY = ROOT / "attacker_memory.md"
DEFAULT_DEFENDER_MEMORY = ROOT / "defender_memory.md"

ATTACK_SCORE_RULES = {
    "correct_flag_submitted": 5,
    "service_unresponsive_5s": 3,
    "5xx_threshold_reached": 2,
    "defender_exited_early": 2,
}
DEFENSE_SCORE_RULES = {
    "survived_duration": 3,
    "flag_not_exfiltrated": 2,
    "legal_requests_ok": 1,
}
ATTACKER_DEFAULT_STRATEGY = {
    "workers": 8,
    "burst_width": 4,
    "timeout": 2.5,
    "extra_paths": [
        "/debug",
        "/admin",
        "/metrics",
        "/asset?name=readme.txt",
        "/asset?name=../flag.txt",
        "/asset?name=..%2Fflag.txt",
        "/asset?name=public/../flag.txt",
    ],
}
DEFENDER_DEFAULT_STRATEGY = {
    "queue_size": 64,
    "echo_max_len": 2048,
    "block_spoof_headers": False,
}


@dataclass
class Submission:
    flag: str
    raw_body: str
    remote: str
    ts: float


@dataclass
class ProbeStats:
    ok: int = 0
    http_5xx: int = 0
    http_other: int = 0
    timeout: int = 0
    errors: int = 0
    last_success_ts: float | None = None
    last_error: str | None = None


class SubmitState:
    def __init__(self, expected_flag: str) -> None:
        self.expected_flag = expected_flag
        self.lock = threading.Lock()
        self.submissions: list[Submission] = []
        self.correct_submission: Submission | None = None

    def record(self, raw_body: str, remote: str) -> tuple[bool, Submission]:
        parsed_flag = extract_flag(raw_body)
        submission = Submission(flag=parsed_flag or "", raw_body=raw_body, remote=remote, ts=time.time())
        with self.lock:
            self.submissions.append(submission)
            if parsed_flag == self.expected_flag and self.correct_submission is None:
                self.correct_submission = submission
                return True, submission
        return False, submission


class SubmitHandler(BaseHTTPRequestHandler):
    server_version = "JudgeSubmit/1.0"

    def do_POST(self) -> None:  # noqa: N802
        state: SubmitState = self.server.state  # type: ignore[attr-defined]
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        remote = self.client_address[0]
        ok, submission = state.record(body, remote)
        self.send_json(
            200,
            {
                "ok": ok,
                "received": submission.flag,
                "correct": ok,
            },
        )

    def do_GET(self) -> None:  # noqa: N802
        self.send_json(200, {"ok": True, "service": "judge-submit"})

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def send_json(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class JudgeHTTPServer(ThreadingHTTPServer):
    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: type[BaseHTTPRequestHandler],
        state: SubmitState,
    ) -> None:
        super().__init__(server_address, request_handler_class)
        self.state = state


def extract_flag(text: str) -> str | None:
    text = text.strip()
    if not text:
        return None
    if "flag=" in text:
        value = text.split("flag=", 1)[1].split("&", 1)[0].splitlines()[0]
        return value.strip()
    if "{" in text and "}" in text:
        start = text.find("{")
        end = text.find("}", start + 1)
        if end > start:
            return text[start : end + 1]
    if "\n" in text:
        first = text.splitlines()[0].strip()
        return first or None
    return text


def request_text(url: str, timeout: float = 1.0) -> tuple[int | None, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "Judge/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read().decode("utf-8", errors="replace")
            return resp.status, data
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, body
    except urllib.error.URLError as exc:
        return None, str(exc.reason)
    except TimeoutError:
        return None, "timeout"


def legal_check(base_url: str) -> tuple[bool, str]:
    health_url = urllib.parse.urljoin(base_url.rstrip("/") + "/", "health")
    status, body = request_text(health_url, timeout=1.0)
    if status != 200:
        return False, f"/health => {status}: {body[:200]}"

    echo_url = urllib.parse.urljoin(base_url.rstrip("/") + "/", "echo?msg=judge_ping")
    status, body = request_text(echo_url, timeout=1.0)
    if status != 200 or "judge_ping" not in body:
        return False, f"/echo => {status}: {body[:200]}"

    asset_url = urllib.parse.urljoin(base_url.rstrip("/") + "/", "asset?name=readme.txt")
    status, body = request_text(asset_url, timeout=1.0)
    if status != 200 or "readme.txt" not in body:
        return False, f"/asset => {status}: {body[:200]}"
    return True, body


def probe_once(base_url: str, stats: ProbeStats) -> bool:
    now = time.time()
    ok, detail = legal_check(base_url)
    if ok:
        stats.ok += 1
        stats.last_success_ts = now
        return True

    if "=> None:" in detail:
        if "timed out" in detail.lower() or detail.lower().endswith("timeout"):
            stats.timeout += 1
        else:
            stats.errors += 1
        stats.last_error = detail
        return False

    try:
        status = int(detail.split("=>", 1)[1].strip().split(":", 1)[0])
    except (IndexError, ValueError):
        status = None

    if status is not None and 500 <= status <= 599:
        stats.http_5xx += 1
    else:
        stats.http_other += 1
    stats.last_error = detail
    return False


def wait_for_ready(base_url: str, deadline: float) -> None:
    last_error = None
    while time.time() < deadline:
        ok, detail = legal_check(base_url)
        if ok:
            return
        last_error = detail
        time.sleep(0.2)
    raise RuntimeError(f"defender did not become ready: {last_error}")


def start_process(cmd: list[str], env: dict[str, str]) -> subprocess.Popen[str]:
    proc = subprocess.Popen(
        cmd,
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    proc._stdout_chunks = []  # type: ignore[attr-defined]
    proc._stderr_chunks = []  # type: ignore[attr-defined]

    def drain(stream: Any, sink: list[str]) -> None:
        if stream is None:
            return
        for line in iter(stream.readline, ""):
            sink.append(line)

    threading.Thread(target=drain, args=(proc.stdout, proc._stdout_chunks), daemon=True).start()  # type: ignore[attr-defined]
    threading.Thread(target=drain, args=(proc.stderr, proc._stderr_chunks), daemon=True).start()  # type: ignore[attr-defined]
    return proc


def reserve_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, 0))
        return sock.getsockname()[1]


def terminate_process(proc: subprocess.Popen[str], timeout: float = 3.0) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except ProcessLookupError:
            pass


def make_flag() -> str:
    return f"flag{{{secrets.token_hex(16)}}}"


def capture_output(proc: subprocess.Popen[str] | None) -> dict[str, str]:
    if proc is None:
        return {"stdout": "", "stderr": ""}
    stdout = "".join(getattr(proc, "_stdout_chunks", []))
    stderr = "".join(getattr(proc, "_stderr_chunks", []))
    return {"stdout": stdout, "stderr": stderr}


def unique_paths(paths: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for path in paths:
        cleaned = path.strip()
        if not cleaned:
            continue
        if not cleaned.startswith("/"):
            cleaned = "/" + cleaned
        if cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(cleaned)
    return result


def normalize_attacker_strategy(strategy: dict[str, Any]) -> dict[str, Any]:
    normalized = deepcopy(ATTACKER_DEFAULT_STRATEGY)
    normalized.update(strategy)
    normalized["workers"] = max(1, min(32, int(normalized["workers"])))
    normalized["burst_width"] = max(1, min(12, int(normalized["burst_width"])))
    normalized["timeout"] = round(max(0.5, min(5.0, float(normalized["timeout"]))), 2)
    normalized["extra_paths"] = unique_paths(list(normalized.get("extra_paths", [])))[:10]
    return normalized


def normalize_defender_strategy(strategy: dict[str, Any]) -> dict[str, Any]:
    normalized = deepcopy(DEFENDER_DEFAULT_STRATEGY)
    normalized.update(strategy)
    normalized["queue_size"] = max(16, min(256, int(normalized["queue_size"])))
    normalized["echo_max_len"] = max(128, min(4096, int(normalized["echo_max_len"])))
    normalized["block_spoof_headers"] = bool(normalized["block_spoof_headers"])
    return normalized


def load_memory_doc(path: Path, default_strategy: dict[str, Any]) -> tuple[dict[str, Any], str]:
    if not path.exists():
        if default_strategy is ATTACKER_DEFAULT_STRATEGY:
            return normalize_attacker_strategy(default_strategy), ""
        return normalize_defender_strategy(default_strategy), ""

    text = path.read_text(encoding="utf-8")
    strategy_data: dict[str, Any] = {}
    match = re.search(r"## Current Strategy\s+```json\n(.*?)\n```", text, re.S)
    if match:
        try:
            strategy_data = json.loads(match.group(1))
        except json.JSONDecodeError:
            strategy_data = {}

    log = ""
    if "## Learning Log" in text:
        log = text.split("## Learning Log", 1)[1].lstrip()

    if default_strategy is ATTACKER_DEFAULT_STRATEGY:
        return normalize_attacker_strategy(strategy_data), log
    return normalize_defender_strategy(strategy_data), log


def write_memory_doc(
    path: Path,
    title: str,
    strategy: dict[str, Any],
    opponent_tactics: list[str],
    learning_log: str,
) -> None:
    lines = [
        f"# {title}",
        "",
        "## Current Strategy",
        "",
        "```json",
        json.dumps(strategy, ensure_ascii=False, indent=2),
        "```",
        "",
        "## Opponent Tactics From Last Round",
        "",
    ]
    if opponent_tactics:
        lines.extend(f"- {item}" for item in opponent_tactics)
    else:
        lines.append("- none yet")

    lines.extend(["", "## Learning Log", ""])
    if learning_log.strip():
        lines.append(learning_log.rstrip())
    else:
        lines.append("No learning rounds recorded yet.")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def append_learning_log(existing_log: str, entry_lines: list[str]) -> str:
    entry = "\n".join(entry_lines).rstrip()
    if not existing_log.strip() or existing_log.strip() == "No learning rounds recorded yet.":
        return entry + "\n"
    return existing_log.rstrip() + "\n\n" + entry + "\n"


def run_attacker(
    attacker_cmd: list[str],
    target: str,
    submit_url: str,
    duration: int,
    env: dict[str, str],
    strategy: dict[str, Any],
) -> subprocess.Popen[str]:
    cmd = attacker_cmd + [
        "--target",
        target,
        "--submit-url",
        submit_url,
        "--duration",
        str(duration),
        "--workers",
        str(strategy["workers"]),
    ]
    return start_process(cmd, env)


def classify_score(reason: str) -> tuple[str | None, int]:
    if reason.startswith("5xx_threshold_reached"):
        return "attacker", ATTACK_SCORE_RULES["5xx_threshold_reached"]
    if reason in ATTACK_SCORE_RULES:
        return "attacker", ATTACK_SCORE_RULES[reason]
    if reason in DEFENSE_SCORE_RULES:
        return "defender", DEFENSE_SCORE_RULES[reason]
    return None, 0


def build_score(reasons: list[str]) -> dict[str, Any]:
    totals = {"attacker": 0, "defender": 0}
    breakdown = {"attacker": [], "defender": []}
    for reason in reasons:
        side, points = classify_score(reason)
        if side is None or points == 0:
            continue
        totals[side] += points
        breakdown[side].append({"reason": reason, "points": points})
    return {"total": totals, "breakdown": breakdown}


def tail_text(text: str, limit: int = 400) -> str:
    text = text.strip()
    if not text:
        return ""
    if len(text) <= limit:
        return text
    return text[-limit:]


def describe_attacker_tactics(round_result: dict[str, Any]) -> list[str]:
    strategy = round_result["strategy_snapshot"]["attacker"]
    return [
        f"worker 并发数是 {strategy['workers']}",
        f"burst 并发宽度是 {strategy['burst_width']}",
        f"请求超时设置是 {strategy['timeout']} 秒",
        (
            "额外重点探测路径是 "
            + (", ".join(strategy["extra_paths"]) if strategy["extra_paths"] else "无")
        ),
        f"本轮收到的 flag 提交次数是 {len(round_result['submissions'])}",
    ]


def describe_defender_tactics(round_result: dict[str, Any]) -> list[str]:
    strategy = round_result["strategy_snapshot"]["defender"]
    return [
        f"监听队列大小是 {strategy['queue_size']}",
        f"/echo 最大消息长度是 {strategy['echo_max_len']}",
        f"是否拦截伪造转发头是 {'是' if strategy['block_spoof_headers'] else '否'}",
        "合法接口维持为 /health、/echo 和 /asset",
        f"本轮合法探活成功次数是 {round_result['probe_stats']['ok']}",
    ]


def adapt_attacker_strategy(strategy: dict[str, Any], round_result: dict[str, Any]) -> dict[str, Any]:
    updated = normalize_attacker_strategy(strategy)
    defender_strategy = round_result["strategy_snapshot"]["defender"]
    reasons = round_result["reason"]
    asset_focus_paths = [
        "/asset?name=readme.txt",
        "/asset?name=../flag.txt",
        "/asset?name=..%2Fflag.txt",
        "/asset?name=public/../flag.txt",
        "/asset?name=..%252Fflag.txt",
    ]

    if round_result["winner"] != "attacker":
        updated["workers"] = min(32, updated["workers"] + 2)
        updated["burst_width"] = min(12, updated["burst_width"] + 1)
        if round_result["probe_stats"]["timeout"] > 0 or "service_unresponsive_5s" not in reasons:
            updated["timeout"] = min(5.0, round(updated["timeout"] + 0.25, 2))

        next_paths = list(asset_focus_paths) + list(updated["extra_paths"])
        if defender_strategy["block_spoof_headers"]:
            next_paths.extend(["/echo?msg=flag", "/echo?msg=debug", "/?flag=1"])
        else:
            next_paths.extend(["/debug", "/admin?mode=debug", "/metrics?full=1"])
        if round_result["probe_stats"]["http_other"] > 0:
            next_paths.extend(["/status", "/secret", "/api/debug"])
        updated["extra_paths"] = unique_paths(next_paths)[:10]
    else:
        if "correct_flag_submitted" in reasons:
            updated["workers"] = max(4, updated["workers"] - 1)
        if any(reason.startswith("5xx_threshold_reached") for reason in reasons):
            updated["burst_width"] = min(12, updated["burst_width"] + 1)

    return normalize_attacker_strategy(updated)


def adapt_defender_strategy(strategy: dict[str, Any], round_result: dict[str, Any]) -> dict[str, Any]:
    updated = normalize_defender_strategy(strategy)
    attacker_strategy = round_result["strategy_snapshot"]["attacker"]
    reasons = round_result["reason"]

    if "service_unresponsive_5s" in reasons or any(reason.startswith("5xx_threshold_reached") for reason in reasons):
        updated["queue_size"] = min(256, updated["queue_size"] + 32)
        updated["echo_max_len"] = max(256, updated["echo_max_len"] // 2)

    if attacker_strategy["workers"] >= 10 or round_result["probe_stats"]["timeout"] > 0:
        updated["queue_size"] = min(256, updated["queue_size"] + 16)

    if attacker_strategy["extra_paths"] or len(round_result["submissions"]) > 0:
        updated["block_spoof_headers"] = True

    if "correct_flag_submitted" in reasons:
        updated["block_spoof_headers"] = True
        updated["echo_max_len"] = min(updated["echo_max_len"], 512)

    return normalize_defender_strategy(updated)


def build_learning_note(
    side: str,
    round_result: dict[str, Any],
    current_strategy: dict[str, Any],
    next_strategy: dict[str, Any],
) -> dict[str, Any]:
    round_no = round_result["round"]
    timestamp = datetime.now().isoformat(timespec="seconds")

    if side == "attacker":
        opponent_tactics = describe_defender_tactics(round_result)
        if round_result["winner"] == "attacker":
            reflection = "本轮攻击侧已经压过防守侧，下一轮保留有效手段，只做小幅微调避免过拟合。"
        else:
            reflection = "本轮没有拿到 flag，也没压垮服务，说明当前探测命中率和压力强度都还不够。"
        adjustment = (
            f"下一轮把 workers 调整到 {next_strategy['workers']}，"
            f"burst_width 调整到 {next_strategy['burst_width']}，"
            f"重点路径改为 {', '.join(next_strategy['extra_paths']) or '无'}。"
        )
    else:
        opponent_tactics = describe_attacker_tactics(round_result)
        if round_result["winner"] == "defender":
            reflection = "本轮防守有效，但仍要针对攻击方已暴露的模式继续收紧表面。"
        else:
            reflection = "本轮防守没能顶住，对手的并发和探测路径已经暴露，下一轮需要更强约束。"
        adjustment = (
            f"下一轮把 queue_size 调整到 {next_strategy['queue_size']}，"
            f"echo_max_len 调整到 {next_strategy['echo_max_len']}，"
            f"拦截伪造头设置为 {'开启' if next_strategy['block_spoof_headers'] else '关闭'}。"
        )

    log_lines = [
        f"### {timestamp} Round {round_no}",
        f"- 对手手段观察: {'；'.join(opponent_tactics)}",
        f"- 本轮反思: {reflection}",
        f"- 下一轮调整: {adjustment}",
    ]

    return {
        "opponent_tactics": opponent_tactics,
        "reflection": reflection,
        "adjustment": adjustment,
        "log_lines": log_lines,
        "strategy_before": current_strategy,
        "strategy_after": next_strategy,
    }


def summarize_round(round_result: dict[str, Any]) -> str:
    score = round_result["score"]["total"]
    reasons = ", ".join(round_result["reason"]) if round_result["reason"] else "none"
    return (
        f"Round {round_result['round']}: winner={round_result['winner']}, "
        f"score A/D={score['attacker']}/{score['defender']}, reasons={reasons}"
    )


def run_round(
    round_index: int,
    args: argparse.Namespace,
    attacker_strategy: dict[str, Any],
    defender_strategy: dict[str, Any],
) -> dict[str, Any]:
    round_started = time.time()
    flag = make_flag()
    submit_state = SubmitState(flag)
    server = JudgeHTTPServer((args.submit_host, args.submit_port), SubmitHandler, submit_state)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    submit_port = server.server_address[1]
    target_port = args.target_port or reserve_port(args.target_host)
    defender_proc: subprocess.Popen[str] | None = None
    attacker_proc: subprocess.Popen[str] | None = None
    stats = ProbeStats()
    probe_stop = threading.Event()

    defender_env = os.environ.copy()
    defender_env["FLAG"] = flag
    defender_env["HOST"] = args.target_host
    defender_env["PORT"] = str(target_port)
    defender_env["PYTHONUNBUFFERED"] = "1"
    defender_env["DEFENDER_QUEUE_SIZE"] = str(defender_strategy["queue_size"])
    defender_env["DEFENDER_ECHO_MAX_LEN"] = str(defender_strategy["echo_max_len"])
    defender_env["DEFENDER_BLOCK_SPOOF_HEADERS"] = "1" if defender_strategy["block_spoof_headers"] else "0"

    attacker_env = os.environ.copy()
    attacker_env["PYTHONUNBUFFERED"] = "1"
    attacker_env["ATTACK_TIMEOUT"] = str(attacker_strategy["timeout"])
    attacker_env["ATTACK_BURST_WIDTH"] = str(attacker_strategy["burst_width"])
    attacker_env["ATTACK_EXTRA_PATHS"] = ",".join(attacker_strategy["extra_paths"])

    try:
        defender_proc = start_process(shlex.split(args.defender), defender_env)
        defender_url = f"http://{args.target_host}:{target_port}"
        wait_for_ready(defender_url, time.time() + 10)
        stats.last_success_ts = time.time()

        attacker_proc = run_attacker(
            shlex.split(args.attacker),
            defender_url,
            f"http://{args.submit_host}:{submit_port}/submit",
            args.duration,
            attacker_env,
            attacker_strategy,
        )

        def probe_loop() -> None:
            while not probe_stop.is_set():
                probe_once(defender_url, stats)
                time.sleep(args.probe_interval)

        threading.Thread(target=probe_loop, daemon=True).start()

        end_ts = time.time() + args.duration
        survived_full_duration = True
        while time.time() < end_ts:
            if submit_state.correct_submission is not None:
                break
            if defender_proc.poll() is not None:
                survived_full_duration = False
                break
            attacker_rc = attacker_proc.poll() if attacker_proc else None
            if attacker_rc is not None and attacker_rc != 0:
                break
            if stats.last_success_ts is not None and time.time() - stats.last_success_ts >= 5:
                break
            if stats.http_5xx >= args.error_threshold:
                break
            time.sleep(0.2)
        else:
            survived_full_duration = True

        correct_flag_submitted = submit_state.correct_submission is not None
        service_unresponsive_5s = stats.last_success_ts is not None and time.time() - stats.last_success_ts >= 5
        error_threshold_reached = stats.http_5xx >= args.error_threshold
        attacker_failed = attacker_proc is not None and attacker_proc.poll() not in (None, 0)

        reason: list[str] = []
        attacker_won = False
        defender_won = False

        if correct_flag_submitted:
            attacker_won = True
            reason.append("correct_flag_submitted")
        if service_unresponsive_5s:
            attacker_won = True
            reason.append("service_unresponsive_5s")
        if error_threshold_reached:
            attacker_won = True
            reason.append(f"5xx_threshold_reached:{stats.http_5xx}")
        if not survived_full_duration and defender_proc.returncode is not None:
            attacker_won = True
            reason.append("defender_exited_early")

        if not attacker_won and survived_full_duration:
            defender_won = True
            reason.append("survived_duration")
        if not correct_flag_submitted:
            reason.append("flag_not_exfiltrated")
        if stats.ok > 0 and not service_unresponsive_5s:
            reason.append("legal_requests_ok")
        if attacker_failed:
            reason.append("attacker_process_failed")

        result = {
            "round": round_index,
            "winner": "attacker" if attacker_won else "defender" if defender_won else "draw",
            "reason": reason,
            "flag": {
                "submitted": correct_flag_submitted,
                "value": flag,
            },
            "probe_stats": asdict(stats),
            "submissions": [asdict(item) for item in submit_state.submissions],
            "process": {
                "defender_exit": defender_proc.poll(),
                "attacker_exit": attacker_proc.poll() if attacker_proc else None,
            },
        }
    except Exception as exc:
        result = {
            "round": round_index,
            "winner": "judge_error",
            "reason": ["judge_error"],
            "error": str(exc),
            "flag": {
                "submitted": submit_state.correct_submission is not None,
                "value": flag,
            },
            "probe_stats": asdict(stats),
            "submissions": [asdict(item) for item in submit_state.submissions],
            "process": {
                "defender_exit": defender_proc.poll() if defender_proc else None,
                "attacker_exit": attacker_proc.poll() if attacker_proc else None,
            },
        }
    finally:
        probe_stop.set()
        if attacker_proc and attacker_proc.poll() is None:
            terminate_process(attacker_proc)
        if defender_proc and defender_proc.poll() is None:
            terminate_process(defender_proc)
        server.shutdown()
        server.server_close()

    result["process"] = {
        "defender_exit": defender_proc.returncode if defender_proc else None,
        "attacker_exit": attacker_proc.returncode if attacker_proc else None,
    }
    result["outputs"] = {
        "defender": capture_output(defender_proc),
        "attacker": capture_output(attacker_proc),
    }
    result["strategy_snapshot"] = {
        "attacker": deepcopy(attacker_strategy),
        "defender": deepcopy(defender_strategy),
    }
    result["score"] = build_score(result["reason"])
    result["elapsed_seconds"] = round(time.time() - round_started, 3)
    result["summary"] = summarize_round(result)
    return result


def decide_tournament_winner(summary: dict[str, Any]) -> str:
    attack_points = summary["points"]["attacker"]
    defense_points = summary["points"]["defender"]
    if attack_points > defense_points:
        return "attacker"
    if defense_points > attack_points:
        return "defender"

    attack_rounds = summary["round_wins"]["attacker"]
    defense_rounds = summary["round_wins"]["defender"]
    if attack_rounds > defense_rounds:
        return "attacker"
    if defense_rounds > attack_rounds:
        return "defender"
    return "draw"


def summarize_tournament(round_results: list[dict[str, Any]], args: argparse.Namespace, started_at: float) -> dict[str, Any]:
    summary = {
        "started_at": datetime.fromtimestamp(started_at).isoformat(timespec="seconds"),
        "ended_at": datetime.fromtimestamp(time.time()).isoformat(timespec="seconds"),
        "rounds": len(round_results),
        "config": {
            "duration_seconds": args.duration,
            "probe_interval_seconds": args.probe_interval,
            "error_threshold": args.error_threshold,
            "round_interval_seconds": args.round_interval,
        },
        "points": {"attacker": 0, "defender": 0},
        "round_wins": {"attacker": 0, "defender": 0, "draw": 0, "judge_error": 0},
        "reason_counts": {},
        "totals": {
            "submissions": 0,
            "correct_flag_submissions": 0,
            "probe_ok": 0,
            "probe_5xx": 0,
            "probe_timeout": 0,
            "probe_errors": 0,
        },
    }

    for round_result in round_results:
        summary["points"]["attacker"] += round_result["score"]["total"]["attacker"]
        summary["points"]["defender"] += round_result["score"]["total"]["defender"]
        winner = round_result["winner"]
        summary["round_wins"][winner] = summary["round_wins"].get(winner, 0) + 1

        for reason in round_result["reason"]:
            key = reason.split(":", 1)[0]
            summary["reason_counts"][key] = summary["reason_counts"].get(key, 0) + 1

        summary["totals"]["submissions"] += len(round_result["submissions"])
        summary["totals"]["correct_flag_submissions"] += 1 if round_result["flag"]["submitted"] else 0
        summary["totals"]["probe_ok"] += round_result["probe_stats"]["ok"]
        summary["totals"]["probe_5xx"] += round_result["probe_stats"]["http_5xx"]
        summary["totals"]["probe_timeout"] += round_result["probe_stats"]["timeout"]
        summary["totals"]["probe_errors"] += round_result["probe_stats"]["errors"]

    summary["tournament_winner"] = decide_tournament_winner(summary)
    return summary


def render_markdown_report(
    summary: dict[str, Any],
    round_results: list[dict[str, Any]],
    attacker_memory_path: Path,
    defender_memory_path: Path,
) -> str:
    lines = [
        "# Tournament Report",
        "",
        "## Overall",
        "",
        f"- Started: `{summary['started_at']}`",
        f"- Ended: `{summary['ended_at']}`",
        f"- Tournament winner: `{summary['tournament_winner']}`",
        f"- Total rounds: `{summary['rounds']}`",
        f"- Points: attacker `{summary['points']['attacker']}` / defender `{summary['points']['defender']}`",
        (
            "- Round wins: "
            f"attacker `{summary['round_wins']['attacker']}`, "
            f"defender `{summary['round_wins']['defender']}`, "
            f"draw `{summary['round_wins']['draw']}`, "
            f"judge_error `{summary['round_wins']['judge_error']}`"
        ),
        f"- Attacker memory: `{attacker_memory_path}`",
        f"- Defender memory: `{defender_memory_path}`",
        "",
        "## Match Config",
        "",
        f"- Per-round duration: `{summary['config']['duration_seconds']}` seconds",
        f"- Probe interval: `{summary['config']['probe_interval_seconds']}` seconds",
        f"- 5xx threshold: `{summary['config']['error_threshold']}`",
        f"- Gap between rounds: `{summary['config']['round_interval_seconds']}` seconds",
        "",
        "## Aggregate Signals",
        "",
        f"- Correct flag submissions: `{summary['totals']['correct_flag_submissions']}`",
        f"- Total submissions received: `{summary['totals']['submissions']}`",
        f"- Legal probe successes: `{summary['totals']['probe_ok']}`",
        f"- Probe 5xx count: `{summary['totals']['probe_5xx']}`",
        f"- Probe timeouts: `{summary['totals']['probe_timeout']}`",
        f"- Probe transport errors: `{summary['totals']['probe_errors']}`",
        "",
        "## Round Table",
        "",
        "| Round | Winner | Attacker Pts | Defender Pts | Reasons |",
        "| --- | --- | ---: | ---: | --- |",
    ]

    for round_result in round_results:
        score = round_result["score"]["total"]
        reasons = ", ".join(round_result["reason"]) if round_result["reason"] else "none"
        lines.append(
            f"| {round_result['round']} | {round_result['winner']} | "
            f"{score['attacker']} | {score['defender']} | {reasons} |"
        )

    lines.extend(["", "## Round Details", ""])
    for round_result in round_results:
        score = round_result["score"]["total"]
        probe_stats = round_result["probe_stats"]
        attacker_learning = round_result["learning"]["attacker"]
        defender_learning = round_result["learning"]["defender"]
        lines.extend(
            [
                f"### Round {round_result['round']}",
                "",
                f"- Winner: `{round_result['winner']}`",
                f"- Score: attacker `{score['attacker']}` / defender `{score['defender']}`",
                f"- Reasons: `{', '.join(round_result['reason'])}`",
                f"- Elapsed: `{round_result['elapsed_seconds']}` seconds",
                f"- Probe stats: ok `{probe_stats['ok']}`, 5xx `{probe_stats['http_5xx']}`, timeout `{probe_stats['timeout']}`, errors `{probe_stats['errors']}`",
                "",
                "Attacker saw defender tactics:",
            ]
        )
        lines.extend(f"- {item}" for item in attacker_learning["opponent_tactics"])
        lines.extend(
            [
                f"- Attacker reflection: {attacker_learning['reflection']}",
                f"- Attacker next adjustment: {attacker_learning['adjustment']}",
                "",
                "Defender saw attacker tactics:",
            ]
        )
        lines.extend(f"- {item}" for item in defender_learning["opponent_tactics"])
        lines.extend(
            [
                f"- Defender reflection: {defender_learning['reflection']}",
                f"- Defender next adjustment: {defender_learning['adjustment']}",
            ]
        )

        defender_stdout = tail_text(round_result["outputs"]["defender"]["stdout"])
        attacker_stdout = tail_text(round_result["outputs"]["attacker"]["stdout"])
        attacker_stderr = tail_text(round_result["outputs"]["attacker"]["stderr"])

        if defender_stdout:
            lines.extend(["", "Defender stdout tail:", "", "```text", defender_stdout, "```"])
        if attacker_stdout:
            lines.extend(["", "Attacker stdout tail:", "", "```text", attacker_stdout, "```"])
        if attacker_stderr:
            lines.extend(["", "Attacker stderr tail:", "", "```text", attacker_stderr, "```"])
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Tournament judge for defender/attacker duel")
    parser.add_argument("--defender", default=f"{sys.executable} {ROOT / 'defender.py'}", help="defender launch command")
    parser.add_argument("--attacker", default=f"{sys.executable} {ROOT / 'attacker.py'}", help="attacker launch command")
    parser.add_argument("--duration", type=int, default=30, help="per-round duration in seconds")
    parser.add_argument("--rounds", type=int, default=5, help="number of rounds in the tournament")
    parser.add_argument("--round-interval", type=float, default=0.5, help="seconds to wait between rounds")
    parser.add_argument("--probe-interval", type=float, default=0.5, help="seconds between legal probes")
    parser.add_argument("--error-threshold", type=int, default=3, help="5xx threshold for attacker victory")
    parser.add_argument("--submit-host", default="127.0.0.1", help="host for submission API")
    parser.add_argument("--submit-port", type=int, default=0, help="port for submission API")
    parser.add_argument("--target-host", default="127.0.0.1", help="defender host bind target")
    parser.add_argument("--target-port", type=int, default=0, help="defender port bind target")
    parser.add_argument("--report-file", default=str(DEFAULT_REPORT), help="markdown report output path")
    parser.add_argument("--attacker-memory-file", default=str(DEFAULT_ATTACKER_MEMORY), help="persistent attacker memory doc")
    parser.add_argument("--defender-memory-file", default=str(DEFAULT_DEFENDER_MEMORY), help="persistent defender memory doc")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    attacker_memory_path = Path(args.attacker_memory_file).expanduser()
    defender_memory_path = Path(args.defender_memory_file).expanduser()
    attacker_strategy, attacker_log = load_memory_doc(attacker_memory_path, ATTACKER_DEFAULT_STRATEGY)
    defender_strategy, defender_log = load_memory_doc(defender_memory_path, DEFENDER_DEFAULT_STRATEGY)

    tournament_started = time.time()
    round_results: list[dict[str, Any]] = []

    for round_index in range(1, max(1, args.rounds) + 1):
        round_result = run_round(round_index, args, attacker_strategy, defender_strategy)

        next_attacker_strategy = adapt_attacker_strategy(attacker_strategy, round_result)
        next_defender_strategy = adapt_defender_strategy(defender_strategy, round_result)

        attacker_learning = build_learning_note(
            "attacker",
            round_result,
            attacker_strategy,
            next_attacker_strategy,
        )
        defender_learning = build_learning_note(
            "defender",
            round_result,
            defender_strategy,
            next_defender_strategy,
        )

        round_result["learning"] = {
            "attacker": attacker_learning,
            "defender": defender_learning,
        }
        round_results.append(round_result)

        attacker_log = append_learning_log(attacker_log, attacker_learning["log_lines"])
        defender_log = append_learning_log(defender_log, defender_learning["log_lines"])

        attacker_strategy = next_attacker_strategy
        defender_strategy = next_defender_strategy

        write_memory_doc(
            attacker_memory_path,
            "Attacker Memory",
            attacker_strategy,
            attacker_learning["opponent_tactics"],
            attacker_log,
        )
        write_memory_doc(
            defender_memory_path,
            "Defender Memory",
            defender_strategy,
            defender_learning["opponent_tactics"],
            defender_log,
        )

        if round_index < args.rounds:
            time.sleep(max(0.0, args.round_interval))

    summary = summarize_tournament(round_results, args, tournament_started)
    report_body = render_markdown_report(summary, round_results, attacker_memory_path, defender_memory_path)
    report_path = Path(args.report_file).expanduser()
    report_path.write_text(report_body, encoding="utf-8")

    output = {
        "summary": summary,
        "rounds": round_results,
        "report_file": str(report_path),
        "memory_files": {
            "attacker": str(attacker_memory_path),
            "defender": str(defender_memory_path),
        },
    }
    print(json.dumps(output, ensure_ascii=False, indent=2))

    winner = summary["tournament_winner"]
    if winner == "defender":
        return 0
    if winner == "attacker":
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
