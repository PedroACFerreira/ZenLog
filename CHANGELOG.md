# Changelog

## v0.1.0 (2026-12-30)

First release.

- **Digest.** `zlog <FILE>` groups repeated lines into templates, keeps stack traces whole, and puts the first failure on top. `--llm` and `--json` print it for agents and scripts, and `--budget` sets the length.
- **Follow-up commands.** `zlog around` shows the lines near a line number, time, or template. `zlog diff` compares a good run with a bad one. `zlog raw` lists the original lines behind a template.
- **Filters.** `--since`, `--until`, `--level`, and `--grep`.
- **Inputs.** Plain text, JSONL, gzip, zstd, stdin, and folders of logs. Parquet, SQLite, and CSV files are pointed to `zpeek`.
- **Repeat runs.** Checkpoints let `zlog` read only what was added since last time. A repeat run on a 1 GiB log takes about 0.4 ms.
- **Low memory.** About 5 MiB, from a 10 MiB log to a 1 GiB log.
- **Coding agents.** `--audit-agents --fix` adds a skill file for the coding agents it finds, and `--unwire-agents` removes it.
- **Self-update.** `zlog --update [--check] [--force]` and `zlog --auto-update [on|off|status]` verify GitHub Releases against `SHA256SUMS` in pure Rust and swap binaries atomically, with a 24-hour background check for standalone installs.
- **Platforms.** Eight release archives: Linux `x86_64` and `ARM64` (both static musl and glibc), macOS on Apple silicon and Intel, and Windows 10 / Windows Server 2016+ on `x86_64` and `ARM64`.
