<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-lockup-dark.svg">
  <img alt="ZenLog" src="assets/brand/logo-lockup-light.svg" height="52">
</picture>

**Turn a huge log into 30 lines, with the first failure on top.**

[![ci](https://github.com/PedroACFerreira/ZenLog/actions/workflows/ci.yml/badge.svg)](https://github.com/PedroACFerreira/ZenLog/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/PedroACFerreira/ZenLog?color=1E6B24)](https://github.com/PedroACFerreira/ZenLog/releases)
[![license](https://img.shields.io/badge/license-MIT%20%2F%20Unlicense-1E6B24)](#credits-and-license)

</div>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/bench-hero-dark.svg">
    <img alt="ZenLog benchmarks: 256 MiB service log in 374.0 ms vs 618.4 ms for gawk and 1,250.1 ms for lnav; 128 MiB JSONL log in 154.7 ms vs 1,031.8 ms for jq and 1,509.7 ms for jaq; 1 GiB tailed log in 0.39 ms from checkpoint vs 357.5 ms cold, using about 3.2 MiB of RAM throughout." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

When a service falls over, the line that explains it is usually buried under thousands of retries. `zlog` reads the whole log, folds the repeated lines together, keeps stack traces in one piece, and shows what broke first. The output is short enough to read at a glance or to hand to a coding agent.

- **The first failure, not the last.** `tail` shows the retry storm at the end. `zlog` points to the line where a healthy log turned bad.
- **Fast, and light on memory.** Up to 22x faster than `lnav` on cold logs and up to 9.8x faster than `jaq` on JSONL, using about 3 to 5 MiB of RAM whether the log is 10 MiB or 1 GiB.
- **Nearly instant the second time.** `zlog` remembers where it stopped and reads only what was added. That is up to 3,000x faster on tailed logs.

This is a real digest of a 50,000-line Node log, cut to the lines that matter:

```text
$ zlog --llm checkout-api.jsonl
zlog checkout-api.jsonl  (4.6 MiB | 50000 lines -> 50000 events -> 8 templates)
first_failure: L14205 @ 2026-12-29T17:45:06.152Z [ERROR] (after 14204 healthy events): RangeError: session cache exceeded 262144 entries
  |1:     at SessionCache.set (/srv/api/cache.js:57:13)
templates (ranked by root-cause signal):
   T2       5x FATAL fatal        L20205  JavaScript heap out of memory: Reached heap limit Allocation failed
   T3       1x WARN rare_anomaly L14204  session eviction disabled, ttl=<NUM>
   T4   20868x WARN retry_storm  L14207  redis ETIMEDOUT, retry <*> in <DUR>
   T6       1x INFO rare_state   L14203  feature flag session_ttl changed from <NUM> to <NUM>
```

A feature flag set the session lifetime to 0, the cache stopped evicting, and the process ran out of memory. The 20,868 Redis timeouts came afterwards.

## Install

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenLog/main/scripts/install.sh | bash
```

Windows 10 / Windows Server 2016 or newer (x86_64 and ARM64), in PowerShell:

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenLog/main/scripts/install.ps1 | iex
```

Both download the latest release, check its SHA-256, and install to `.local/bin` in your home folder. No administrator rights are needed.

Homebrew:

```sh
brew tap pedroacferreira/zenlog https://github.com/PedroACFerreira/ZenLog
brew install pedroacferreira/zenlog/zenlog
```

Cargo (Rust 1.89 or newer) or Nix:

```sh
cargo install --locked --git https://github.com/PedroACFerreira/ZenLog zenlog
nix profile install github:PedroACFerreira/ZenLog
```

**Older or minimal Linux systems.** The Linux installer uses a static musl build of about 1 MiB that needs no system libraries, so the same file runs on old Debian and RHEL or CentOS releases, Alpine, NixOS, and current distributions, on x86_64 and ARM64. You can also copy it from the [releases page](https://github.com/PedroACFerreira/ZenLog/releases) straight onto a server.

To uninstall, run `zlog --uninstall`, or add `--purge` to clear its cache as well.

## Quick tour

```sh
# What went wrong?
zlog service.log
zlog logs/                          # a folder of logs
zlog app.log.gz                     # gzip and zstd work directly
kubectl logs my-pod | zlog -        # or read from a pipe

# Look closer
zlog around L14205 service.log      # the lines near line 14205 (file or folder)
zlog around 03:17:06 service.log    # or near a time or template T1
zlog raw T1 service.log             # original lines behind T1 (file, folder, or -)
zlog diff good.log bad.log          # what is new or missing since the good run

# Narrow it down
zlog --since 15m --level warn service.log
zlog --grep "connection refused" service.log
zlog --budget 60 service.log        # a longer digest (default 36 lines)

# For scripts and coding agents
zlog --llm service.log              # compact text for a prompt
zlog --json service.log             # structured output
zlog --audit-agents --fix           # teach your installed agents to use zlog

# Check it on your own machine or update in place
zlog --doctor
zlog --verify service.log
zlog --bench service.log
zlog --update                       # or zlog --auto-update [on|off|status]
```

`--audit-agents --fix` adds one skill file for each coding agent it finds: Claude Code, Codex, Cursor, Grok Build, Shared Agents (`~/.agents`), Antigravity, OpenCode, Aider, and Raptor. It does not edit your existing settings, and `--unwire-agents` removes the files again.

## Benchmarks

| Workload | `zlog` | Competitor | Speedup | `zlog` RAM | Competitor RAM |
| :--- | ---: | :--- | ---: | ---: | ---: |
| 256 MiB log + stack traces (cold) | **374.0 ms** | `lnav -n -q` 1,250.1 ms | **3.34x** | **3.27 MiB** | 139.18 MiB |
| 256 MiB log + stack traces (cold) | **374.0 ms** | `gawk` 618.4 ms (counts only) | **1.65x** | **3.27 MiB** | 4.86 MiB |
| 128 MiB structured JSONL (cold) | **154.7 ms** (37.2 ms idle) | `jq` 1,031.8 ms / `jaq` 1,509.7 ms | **6.7x / 9.8x** | **3.18 MiB** | 3.98 / 135.8 MiB |
| 64 MiB `.log.gz` (`7.4 MiB`) | **285.5 ms** | `lnav -n -q` 333.9 ms | **1.17x** | **3.13 MiB** | 63.46 MiB |
| 1 GiB production log (cold, idle) | **357.5 ms** (`2.8 GiB/s`) | n/a | n/a | **3.13 to 5.07 MiB** | n/a |
| 1 GiB production log (repeat) | **0.39 to 0.48 ms** | `lnav -n -q` > 1,200 ms | **up to 3,000x** | **3.18 MiB** | > 130 MiB |

`hyperfine 2.0` medians on an AMD Ryzen 9 9950X3D running Fedora Linux. `lnav` is a full interactive log viewer, `jq`/`jaq` are general JSON processors, and `DuckDB` (`111.0 ms` in `207.7 MiB` RAM across 32 threads for a simple `GROUP BY level`) is a SQL engine: treat this as the time and memory to get a root-cause digest from a file. Full CPU, instruction, and competitor tables are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/how-it-works-dark.svg">
    <img alt="Four stages: a parallel read with a SIMD scan, a stitcher that joins stack traces into one event, a ranker that groups lines into templates and puts rare ones first, and a 30-line digest. The next run verifies the saved checkpoint and reads only the appended bytes." src="assets/brand/how-it-works-light.svg" width="760">
  </picture>
</p>

1. **Read.** Load-aware workers (up to 4 by default across Linux, macOS, BSD, and illumos) read the file in small pieces, so memory stays flat however large the log is. Plain text, JSONL/NDJSON (OpenTelemetry, Serilog, Pino/Bunyan, Docker JSON, Mongo `$date`), Kubernetes CRI, RFC 3164 and RFC 5424 syslog, glog, logfmt, CLF, PostgreSQL logs, UTF-8 BOM, UTF-16LE/BE, CRLF and CR-only (`\r`) logs, and multi-member `.gz` or multi-frame `.zst` archives all work directly.
2. **Stitch.** Python tracebacks, Rust panics, Go goroutine dumps, Java and Node stacks, and stacks inside JSON fields each become one event.
3. **Rank.** Lines that differ only in values such as IDs, addresses, and durations become one template with a count. Failures and one-off events rank above retries and heartbeats.
4. **Remember.** An authenticated `ZLOGIDX1` checkpoint in `~/.cache/zlog` records the result. Unchanged logs hit the cache immediately even when they end on a failure; when new lines are appended after a clean tail, the next run reads just the added part. If the file was rewritten or rotated, `zlog` reads it all again.

`zlog` never changes your logs. Direct standalone installs check GitHub Releases for a newer SHA-256-verified release at most once every 24 hours in the background (and when you run `zlog --update`); package-manager installs and local builds never auto-update. Run `zlog --auto-update off` or set `ZLOG_NO_AUTO_UPDATE=1` or `ZLOG_OFFLINE=1` to keep it completely offline. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the details.

## When zlog won't help

- **Short logs.** If it fits on one screen, just read it.
- **You already know the text you want.** Use `grep`, `rg`, or [ZenGrep](https://github.com/PedroACFerreira/ZenGrep).
- **You want to browse or follow a log live.** `lnav` and `tail -f` do that. `zlog` prints a summary and exits.
- **You want to search weeks of logs across many machines.** That is a job for Loki, Elasticsearch, or similar.
- **The failure was never logged.** `zlog` ranks what is there. It cannot see a cause that left no trace, and the first failure is a strong lead rather than proof.
- **The log contains secrets.** Digests quote real lines and nothing is redacted, so check before you paste one somewhere public.
- **Compressed or filtered runs.** They skip the checkpoint, so every run reads the whole file.

## Companion tools

- **[ZenPeek (`zpeek`)](https://github.com/PedroACFerreira/ZenPeek)** shows what is inside a Parquet, SQLite, or CSV file. `zlog` points you there if you give it one.
- **[ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep)** is a faster `rg` for large codebases. `zlog raw` uses it when it is installed.
- **[ZenFind (`zf`)](https://github.com/PedroACFerreira/ZenFind)** finds files almost instantly.
- **[ZenGit (`zgit`)](https://github.com/PedroACFerreira/ZenGit)** speeds up `git` history searches.

## Credits and license

The template grouping follows the idea behind [Drain](https://github.com/logpai/Drain3), the log parsing method by Pinjia He and colleagues. ZenLog is built on the [`memchr`](https://github.com/BurntSushi/memchr), [`flate2`](https://github.com/rust-lang/flate2-rs), and [`ruzstd`](https://github.com/KillingSpark/zstd-rs) crates. [`lnav`](https://lnav.org) is the comparison in the benchmarks, and a very good log viewer.

ZenLog is copyright (c) 2026 Pedro Ferreira and is dual-licensed under the [MIT license](LICENSE-MIT) or [The Unlicense](UNLICENSE), at your option (see [COPYING](COPYING)).
