# Changelog

## v0.1.1 (2026-12-31)

Performance, cross-platform, and edge-case hardening release.

- **SIMD & throughput overhaul.** AVX-512BW, AVX2, and NEON line/hazard scanners with zero-copy parallel `pread` striping (`1.00x` read amplification), load-aware and cgroup-aware worker scaling (`1..=4` auto workers), and `zrg`-accelerated `zlog raw` template extraction.
- **Compressed & streaming inputs.** Multi-frame Zstandard (`<= 64 MiB` window cap, `O(1)` skippable-frame seeking) and multi-member gzip support across files and `stdin` (`-`), plus consistent exit code `3` dataset/binary/archive handoff across `digest`, `around`, `diff`, `raw`, `--bench`, and `--verify`.
- **Multiline & structured logs.** ANSI and JSON-escaped `\u001b` stripping, seamless Python/Rust/Go/Java/Node traceback stitching across parallel chunk boundaries, and full body preservation on `> 4 KiB` `--grep` matches.
- **Cross-OS & dotfile safety.** Static Windows MSVC CRT (`+crt-static`), WOW64 native ARM64/x64 detection, locked `.exe` atomic swap, `\\?\` verbatim path handling, BSD/Illumos/Android/WASI compatibility, Nix `/nix/store` and GNU Stow symlink preservation across `~/.config/zlog` and 9 agent skill directories (including `~/.agents`), and bounded `250 ms` opt-in local telemetry locking.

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
