---
name: zenlog
description: Summarize huge text, JSONL, .gz, and .zst logs into a 30-line flight-recorder root-cause digest, inspect causal context (`zlog around`), or diff good vs bad runs (`zlog diff`) with `zlog` before reading raw log tails.
---

# ZenLog (`zlog`) — Log Flight Recorder for Agents

Use `zlog` **first** whenever inspecting `.log`, `.jsonl`, `.ndjson`, `.out`, `.err`, `.log.gz`, or `.log.zst` files larger than a few hundred lines instead of `tail`, `cat`, `head`, or `grep` loops.

## Core Commands

```bash
# 1. Turn-1 30-line flight-recorder digest (first failure, stack traces, rare anomalies, collapsed noise)
zlog --llm path/to/service.log

# 2. Causal slice around the first failure line, timestamp, or template ID (collapses background heartbeats)
zlog around L14205 path/to/service.log
zlog around T1 path/to/service.log

# 3. Template-level delta between a passing run and a failing run
zlog diff good-run.log bad-run.log

# 4. Jump to exact raw matching lines for template T1 (bridges to `zrg` when installed)
zlog raw T1 path/to/service.log

# 5. Machine-readable JSON v1 output or time/severity filtering
zlog --json --since 15m --level warn path/to/service.log
```

## Routing Rules
- Unstructured / semi-structured logs (`.log`, `.jsonl` traces, CI/test logs, `.gz`/`.zst` streams) -> **`zlog`**
- Structured data files (`.parquet`, `.sqlite`, `.duckdb`, `.arrow`, `.feather`, `.csv`, `.tsv`, tabular `.jsonl`) -> **`zpeek`**
- Exact code or literal regex search across repositories -> **`zrg`**
