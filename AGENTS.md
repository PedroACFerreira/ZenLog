# ZenLog (`zlog`) repository guide

`zlog` turns a huge log into a digest of about 30 lines, with the first failure on top. It is one Rust binary with three small dependencies (plus `libc` on Unix).

## Where things live

- `src/main.rs`, `src/cli.rs`: entry point, argument parsing, and `--help`. `cli.rs` is the source of truth for every flag named in the docs.
- `src/slicer.rs`, `src/stream.rs`, `src/simd.rs`: bounded parallel file reads, gzip/zstd/stdin streaming, and newline scanning.
- `src/multiline.rs`: joins stack traces and wrapped lines into one event.
- `src/drain.rs`, `src/sketch.rs`: groups events into templates and masks changing values.
- `src/rank.rs`, `src/render.rs`: decides what is worth showing, then prints text, `--llm`, or `--json`.
- `src/around_diff.rs`: the `around`, `diff`, and `raw` commands.
- `src/cache.rs`, `src/auth.rs`: `ZLOGIDX1` checkpoints and their keyed authentication.
- `src/agents.rs`, `src/tools.rs`, `src/self_update.rs`, `src/telemetry.rs`: agent skill files, `--doctor`/`--verify`/`--bench`/`--uninstall`, verified `--update` and 24-hour standalone auto-update checks, and opt-in counters.
- `src/sys.rs`: platform calls, private files, and worker limits.
- `tests/`: one file per area. Regressions go in `tests/audit_regressions.rs`.

## Rules

1. Never write to the log being read, or to `/tmp`.
2. A checkpoint may only change speed, never the answer. If a checkpoint looks wrong in any way, ignore it and scan the file.
3. The parallel scan must match a sequential one. `zlog --verify <FILE>` compares them.
4. Keep memory bounded. No `mmap`, and no reading a whole file into memory.
5. Log reading never uses the network; network access is limited to `--update` and the 24-hour standalone background update check (disabled by `--auto-update off`, `ZLOG_NO_AUTO_UPDATE=1`, or `ZLOG_OFFLINE=1`).
6. `skills/zenlog/SKILL.md` and `.agents/skills/zenlog/SKILL.md` must stay identical.
7. When a flag or default changes, update `--help`, `README.md`, `site/index.html`, and the skill files together.
8. `README.md`, `site/`, and the SVGs use no em-dashes or en-dashes, and every "times faster" headline says "up to". See `site/DESIGN.md`.

## Before you finish

```bash
./scripts/set-repo-url.sh --check
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release
```

Tests and manual runs that touch agent files or the cache should set `ZLOG_AGENT_HOME` and `ZLOG_CACHE_DIR` to a scratch folder.
