# Architecture

`zlog` reads a log once, in bounded memory, and prints a short digest. This page explains how, and which guarantees the code keeps.

![Pipeline from file read to digest](../assets/brand/how-it-works-light.svg)

## 1. Reading

Source: `src/slicer.rs`, `src/stream.rs`, `src/simd.rs`.

Plain files of 1 MiB or more probe `Chunk-0` throughput first and split across worker threads when parallel I/O wins. Each worker reads its own stretch of the file with `pread`, 256 KiB at a time, on a 512 KiB stack. Files are never memory-mapped, so a log that is truncated while `zlog` reads it cannot crash the process.

A split can land in the middle of a line or a stack trace. Workers therefore look back up to 100 KiB and read up to 256 KiB past their own section to decide who owns each event. The result must match a sequential scan, and `zlog --verify <FILE|DIR>` checks that it does: total events, event lines, physical lines, severity counts, and first failure.

Newlines, NUL bytes, ANSI escapes (`0x1b`), and non-ASCII bytes are found with AVX-512, AVX2, or NEON, chosen at run time, with a portable fallback. The same pass reports problems such as invalid UTF-8, CRLF line endings, and truncated input. UTF-8 BOM, UTF-16LE, UTF-16BE, CRLF, and CR-only (`\r`) logs are decoded transparently. Structured and semi-structured parsers cover JSONL/NDJSON (OpenTelemetry `severityNumber`/`stringValue`, Serilog `@t`/`@m`/`@mt`/`@l`/`@x`, Docker JSON `log`, Pino/Bunyan numeric levels, Mongo `$date`), Kubernetes CRI (`stdout`/`stderr` `F`/`P`), RFC 3164 and RFC 5424 syslog, glog, logfmt, CLF, and PostgreSQL `+00` timestamps.

Multi-member gzip (`zlib-rs`), multi-frame zstd (`ruzstd`, with a 64 MiB frame window safety cap), and stdin are streamed in bounded memory.

### Worker limits

| Situation | Workers |
| :--- | :--- |
| Default (load under 0.20x CPU count) | up to 4 |
| Explicit `-j`, `ZLOG_THREADS`, or `RAYON_NUM_THREADS` | up to 8 |
| Load average at least 0.20 times the CPU count | at most 3 |
| Load average at least 0.40 times the CPU count | at most 2 |
| Load average at least 0.75 times the CPU count | 1 |
| `ZLOG_SWARM=1` | 1 |

Host load (`getloadavg` across Linux, macOS, FreeBSD, OpenBSD, NetBSD, DragonFly BSD, Solaris, and illumos) and container CPU limits (Linux cgroup v1 and v2) are respected. This keeps many agents running `zlog` at once from overloading a machine.

### Folders

A folder scan goes at most 4 levels deep and reads at most 2,048 files across up to 3 worker batches. It does not follow symlinks, and it skips hidden folders, `node_modules`, and `target`. Folders that hold many projects, such as a home directory or Windows UNC share root, are refused unless `ZLOG_ALLOW_UMBRELLA=1` is set.

Parquet, SQLite, DuckDB, Arrow/Feather, CSV/TSV, and binary files are not logs. `zlog` (including `around`, `diff`, `raw`, `--verify`, and `--bench`) names `zpeek` or refuses binary blobs and exits with code 3.

## 2. Stitching

Source: `src/multiline.rs`.

Continuation lines join the event above them. This covers Python tracebacks, Rust panics, Go goroutine dumps, Java and Node stack frames, and stack traces stored in a JSON field. An event keeps at most 32 KiB and 96 continuation lines, and one line at most 256 KiB, so a malformed log cannot use unlimited memory.

## 3. Grouping

Source: `src/drain.rs`, `src/sketch.rs`.

Each event is split into tokens, and values that change are masked:

`<UUID>` `<HEX>` `<IP>` `<DUR>` `<SIZE>` `<PATH>` `<URL>` `<NUM>`

Events with the same shape become one template with a count, a first and last line, a time histogram, and a sample. Templates that differ in only a few words are merged, and the differing words become `<*>`. This follows the Drain method. Tables have fixed limits, so a log where every line is unique still uses bounded memory.

Masking works on the look of a value. An ID made only of digits becomes `<NUM>` while a mixed one becomes `<HEX>`, so one kind of message can occasionally appear as two templates.

## 4. Ranking

Source: `src/rank.rs`, `src/render.rs`.

The digest starts with `first_failure`: the first error or fatal event, and how many healthy events came before it. Templates follow, ordered by how much they are likely to explain:

1. stack traces, fatal events, and errors
2. new errors, and events seen only a few times
3. retry storms and warnings
4. heartbeats and background activity

A template that appears once just before a failure is often the cause, which is why rare events rank above frequent warnings.

`--budget` sets the target length (36 lines by default, 12 at minimum). `--llm` prints compact text for a prompt, and `--json` prints the same facts as structured data.

## 5. Checkpoints

Source: `src/cache.rs`, `src/auth.rs`.

After an unfiltered scan of any non-empty plain or UTF-16 file (hashing up to its first 64 KiB), `zlog` saves its state to `~/.cache/zlog/v1`, `$XDG_CACHE_HOME/zlog/v1`, or `%LOCALAPPDATA%\zlog\v1` (mixing `CARGO_PKG_VERSION` into the checkpoint filename). On the next run it checks that:

- the file is the same one (Unix device + inode, or Windows volume serial + 64-bit NTFS / 128-bit ReFS file ID) and has not shrunk
- the first 64 KiB still hash to the same value
- the 4 KiB before the saved position still hash to the same value

If the file size matches the saved offset, `zlog` returns the cached state immediately (`hit`), even when the log ended on an error or panic. If the file has grown, `zlog` scans only the added tail (`append_delta`) provided the saved `append_safe` flag is set (meaning the previous EOF ended on a complete delimiter whose ANSI-stripped last line was not a continuation, colon header, `panic:`, or `ERROR`/`FATAL`), the line delimiter mode (`\n` vs bare `\r`) matches, and the first newly appended line is not a continuation. Otherwise, or if any hash differs, the checkpoint is ignored and the whole file is scanned. `--no-cache` forces a full scan on demand.

### File format

A `ZLOGIDX1` file (format version 8) has an 80-byte fixed header, the serialized Drain clusters and sketches, and an 8-byte authentication tag. Files are capped at 4 MiB each. The folder is capped at 512 MiB, or `ZLOG_CACHE_MAX_MB`.

### Integrity

Each file carries a keyed SipHash-2-4 / NH authentication code. The 256-bit key is random and created on first use. It is written to a temporary file and renamed into place under a lock, so processes starting together agree on one key.

On Unix, folders are `0700` and files are `0600`, and they are opened without following symlinks. Shared temporary folders such as `/tmp` and `/dev/shm` are refused. [SECURITY.md](../SECURITY.md) covers what this does and does not protect against.

## Follow-up commands

- **`zlog around <WHERE> <FILE|DIR|->`** prints the events near a line (`L14205`), a time, or a template (`T1`) across a file, log folder, or `stdin`. Long runs of background events are folded.
- **`zlog diff <GOOD> <BAD>`** compares templates: new failures, messages that became much more frequent, expected messages that are missing, and other new messages.
- **`zlog raw <T#|HASH> <FILE|DIR|->`** prints the original lines behind a template across a file, folder (`rel_path:line:raw_line`), or `stdin`, honoring `--since`, `--until`, `--level`, and `--grep`. On unfiltered plain files it uses `zrg` when installed and its own streaming matcher otherwise.

## Exit codes

| Code | Meaning |
| ---: | :--- |
| 0 | Success. A log full of errors still exits with 0. |
| 1 | An error, a failed `--verify`, or no match for `around` or `raw` |
| 2 | Invalid options |
| 3 | The file is a dataset or a binary, not a log |

## Settings

| Variable | Effect |
| :--- | :--- |
| `ZLOG_CACHE_DIR` | Where checkpoints are stored |
| `ZLOG_CACHE_MAX_MB` | Size limit for the checkpoint folder (default 512) |
| `ZLOG_THREADS` | Explicit worker limit, up to 8 |
| `ZLOG_SWARM=1` | One worker per process |
| `ZLOG_TELEMETRY=1` | Keep local usage counts, shown by `--stats` |
| `ZLOG_NO_AUTO_UPDATE=1` | Disable the 24-hour background auto-update check |
| `ZLOG_AUTO_UPDATE` | Override the `autoupdate` config (`on` or `off`) |
| `ZLOG_CONFIG_DIR` | Folder for persistent `autoupdate` config |
| `ZLOG_OFFLINE=1` | Disable `--update` and background auto-update |
| `ZLOG_AGENT_HOME` | Home folder used for agent skill files |
| `ZLOG_ALLOW_UMBRELLA=1` | Allow scanning a folder that holds many projects |
| `NO_COLOR` | Disable colour |

## Platforms

Each release publishes eight archives: Linux `x86_64` (static musl and glibc), Linux `ARM64` (static musl and glibc), macOS on Apple silicon and Intel (`macOS 11+`), and Windows 10 / Windows Server 2016 or newer on `x86_64` and `ARM64`. The static Linux musl builds need no shared libraries and are preferred first by `install.sh` and `zlog --update`.

The code also compiles on stable Rust (`1.89+`) for `wasm32-wasip1`, FreeBSD, OpenBSD, NetBSD, DragonFly BSD, Solaris, illumos, and Android from source.
