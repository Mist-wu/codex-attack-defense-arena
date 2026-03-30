# Codex Attack Defense Arena

An evolving attack/defense arena built around three independent Codex roles:

- `defender.py`: runs the service and protects an in-memory flag
- `attacker.py`: attacks the service to exfiltrate the flag or degrade availability
- `judge.py`: starts matches, probes legal traffic, scores rounds, and updates both sides' memory
- `agent_orchestrator.py`: drives multi-round self-improvement with separate attacker, defender, and judge agents

The project includes both symmetric and asymmetric workflows, but the current preferred mode is asymmetric:

1. The attacker patches first and its code is used immediately.
2. The judge runs the round and records the result.
3. The defender patches only after the round ends.
4. The defender patch becomes active in the next round.

That rule is important because it gives the attacker a real first-move advantage instead of letting the defender preemptively patch the same turn.

## Goals

- Preserve a minimal but real attack surface.
- Let both sides maintain persistent memory and structured tactic cards.
- Make each round observable through artifacts and reports.
- Support repeated Codex-driven evolution instead of one-off scripts.

## Repository Layout

```text
.
├── agent_orchestrator.py
├── attacker.py
├── defender.py
├── judge.py
├── orchestrator_memory.md
├── knowledge/
│   ├── attacker/
│   └── defender/
└── artifacts/
    └── sample_runs/
        └── 20260330-003221/
```

## Core Concepts

### Defender win conditions

- Service stays alive for the round duration.
- The flag is not successfully submitted.
- Judge legal probes continue to work.

### Attacker win conditions

- Submit the correct flag.
- Keep the service unresponsive for 5 consecutive seconds.
- Trigger enough 5xx responses to cross the configured threshold.

## How It Works

### Service

`defender.py` serves:

- `GET /health`
- `GET /echo?msg=...`
- `GET /asset?name=readme.txt`

The current sample service also demonstrates how an attack surface can be introduced and then hardened over time.

### Memory and Knowledge

Each side keeps long-lived learning assets:

- `knowledge/*/SKILL.md`: reusable heuristics
- `knowledge/*/KNOWLEDGE.md`: lessons learned
- `knowledge/*/TACTIC_INDEX.md`: promoted and candidate tactics
- `knowledge/*/cards/*.json`: structured tactic cards

The orchestrator keeps match-level strategy in `orchestrator_memory.md`.

### Match Artifacts

The repository includes one sample run tree under `artifacts/sample_runs/20260330-003221/` with:

- per-round reports
- per-round result JSON
- agent summaries for later rounds

This is useful as a baseline for future experiments and for inspecting how the agents evolved across rounds.

## Running Locally

Run one match directly:

```bash
python3 judge.py
```

Run a short local validation:

```bash
python3 judge.py --rounds 1 --duration 7 --probe-interval 0.45 --error-threshold 3
```

Run the Codex-driven orchestrator:

```bash
python3 agent_orchestrator.py --rounds 3
```

## Notes

- The project is intentionally stdlib-only Python.
- This repository captures an evolving prototype, not a hardened production benchmark.
- The current arena has shown stronger defender performance than attacker performance; that is reflected in the included sample artifacts and is part of the ongoing tuning challenge.

## License

MIT. See `LICENSE`.
