# ZenLog Benchmarks

All measurements were recorded on an AMD Ryzen 9 9950X3D (16 cores, 32 threads, 256 GB DDR5-5600, NVMe Btrfs) running Fedora Linux (`x86_64`), using `hyperfine 2.0.0` (`--shell=none`, hardware PMU instruction counters, total user+system CPU time, and kernel `ru_maxrss` peak resident memory).

## 1. Engine Overhaul: Initial `v0.1.0` vs Overhauled SIMD Engine

Replacing per-token stack zeroing (`2,880 B` -> compact `10 B` `u16`-offset `TokPiece` descriptors), runtime substring compilation, `2.25x` overlapping `pread` amplification (`copy_within` sliding window -> `1.00x` read amplification), dead zero-allocation stitcher fast-path state, and `xxh3` token hashing (`rapid_hash64` folded `mulx` + L1 signature cache + AVX-512 pure-ASCII/ANSI chunk flags + stateless `2000..=2099` month-offset lookup) multiplied `zlog` throughput across every format while cutting Peak RSS even further:

| Workload | Initial `v0.1.0` | Overhauled Engine | Speedup | Instructions Retired | Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `256 MiB` plain + stack-trace log (`-j 4`, cold, under host load) | 1,307.2 ms | **374.0 ms** (354.9 ms min) | **3.50x faster** (3.46x less CPU) | 26.79B -> **16.82B** (`-37%`) | **3.27 MiB** |
| `1 GiB` production log (`-j 4`, cold, unloaded host) | 831.4 ms | **357.5 ms** (`2.80 GiB/s`) | **2.33x faster** | — | **3.13–5.07 MiB** |
| `64 MiB` `.log.zst` (`5.5 MiB` compressed) | 614.5 ms | **320.7 ms** (285.7 ms min) | **1.92x faster** | 8.03B -> **5.50B** (`-32%`) | **5.52 MiB** |
| `64 MiB` `.log.gz` (`7.4 MiB` compressed) | 552.5 ms | **285.5 ms** (251.2 ms min) | **1.94x faster** | 7.53B -> **5.03B** (`-33%`) | **3.13 MiB** |
| `32 MiB` single-core in-memory (`zlog --bench`, unloaded) | 228.8 ms (`140 MiB/s`) | **86.1 ms** (`372 MiB/s`) | **2.66x faster** | — | **3.47 MiB** |
| `128 MiB` messageless JSONL (`1.01M` events) | 970 unmerged clusters | **3 exact clusters** | full `<TS>`/`<NUM>` JSON masking | — | **3.29 MiB** |

## 2. Competitor Suite Head-to-Head

All competitor tools below were benchmarked back-to-back in the exact same session against the exact same files (`lnav 0.14.1`, `DuckDB 2.0.1 -no-agent`, `jaq 3.2.0`, `jq 1.8.1`, `GNU Awk 5.3.2`, and `ripgrep` / `zrg 16.2.0` as an unparsed raw-byte lower bound).

### A. `256 MiB` Production Log (`2.96M` lines, multi-line Python stack traces, cold OS cache warm)

| Tool | What it computes | Wall Median (Min) | Total CPU | Instructions | Peak RSS | vs `zlog` |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **`zlog` (warm `ZLOGIDX1` checkpoint)** | Full 30-line root-cause digest (0-byte delta) | **0.48 ms** (0.38 ms) | **0.40 ms** | **0.4M** | **3.18 MiB** | **2,604x faster than `lnav`** |
| **`zlog --no-cache -j 4` (cold)** | Multi-line trace stitching + Drain templates + HLL + sparklines + cliff | **374.00 ms** (354.85 ms) | 1,349.70 ms | 16,815.3M | **3.27 MiB** | **Baseline (`1.00x`)** |
| `gawk 5.3.2` | Naive `/ERROR/ /WARN/ /INFO/` line counters only (no timestamps, no traces, no templates) | 618.41 ms (568.60 ms) | 613.94 ms | 10,535.9M | 4.86 MiB | **1.65x slower**, no clustering |
| `lnav 0.14.1` (`lnav -n -q`) | Headless log index & timestamp scan | 1,250.13 ms (1,125.93 ms) | 1,682.85 ms | 24,565.7M | 139.18 MiB | **3.34x slower, 42.6x more RAM** |
| *`ripgrep` / `zrg 16.2` (`rg -c ERROR`)* | *Unparsed SIMD substring count only (reference lower bound)* | *10.19 ms (8.47 ms)* | *65.76 ms* | *53.0M* | *9.22 MiB* | *Raw grep lower bound* |

*(On an unloaded workstation, `zlog` cold-scans `10 MiB` in `8.69 ms` vs `194.01 ms` and `35.4 MiB` (`35 MiB`) Peak RSS for `lnav -n` — `22.3x` faster, spanning `35–139 MiB` across `10–256 MiB` — and `1 GiB` in `357.5 ms` cold / `0.39 ms` median (`0.34–0.48 ms`) on repeat runs — up to `2,600x–3,000x` faster on tailed logs.)*

### B. `128 MiB` Structured Application JSONL Log (`1.05M` JSON records, cold)

| Tool | What it computes | Wall Median (Min) | Total CPU | Peak RSS | Notes |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **`zlog --no-cache -j 4`** | JSON parse + Drain `<IP>`/`<DUR>`/`<NUM>` templates + HLL + burst cliff (`4` workers max) | **154.70 ms** (130.42 ms; **37.2 ms** unloaded) | 522.10 ms | **3.18 MiB** | **6.7x faster than `jq`, 9.8x faster than `jaq`, 65x less RAM than DuckDB** |
| `DuckDB 2.0.1` (`read_json_auto`) | `SELECT level, count(*), min(ts), max(ts) GROUP BY 1` across all 32 threads (no message templates) | 111.00 ms (94.64 ms) | 336.88 ms | 207.70 MiB | Uses 32 threads & **65.3x more RAM**, without Drain clustering or trace stitching |
| `jq 1.8.1` (`jq -r '.level'`) | Extract `.level` field only | 1,031.77 ms (998.37 ms) | 1,020.24 ms | 3.98 MiB | **6.67x slower** |
| `jaq 3.2.0` (`jaq -r '.level'`) | Extract `.level` field only | 1,509.72 ms (1,426.09 ms) | 1,502.21 ms | 135.82 MiB | **9.76x slower, 42.7x more RAM** |

### C. `64 MiB` Compressed Archives (`5.5 MiB` `.log.zst` & `7.4 MiB` `.log.gz`)

| Archive | Tool | Wall Median (Min) | Total CPU | Peak RSS | Comparison |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `64 MiB` -> `7.4 MiB` `.log.gz` | **`zlog --no-cache`** | **285.46 ms** (251.23 ms) | **282.29 ms** | **3.13 MiB** | **1.17x faster & 20.3x less RAM than `lnav`** (`1.94x` faster than `zlog v0.1.0`) |
| `64 MiB` -> `7.4 MiB` `.log.gz` | `lnav -n -q` | 333.94 ms (312.92 ms) | 443.37 ms | 63.46 MiB | Decompresses + indexes in 63.5 MiB RAM |
| `64 MiB` -> `5.5 MiB` `.log.zst` | **`zlog --no-cache`** | **320.74 ms** (285.67 ms) | **319.69 ms** | **5.52 MiB** | Pure-Rust streaming zstd (`1.92x` faster than `zlog v0.1.0`) |

## 3. Adversarial Peak RSS Verification (`< 12 MiB` Hard Ceiling)

Even on worst-case pathological inputs at the maximum explicit worker count (`-j 8`), `zlog` stays strictly below `12 MiB` Peak RSS:

- `150 MiB` chaos log cycling `900` distinct multi-token templates: **`4.76 MiB` Peak RSS**
- `500`-file directory scan (`60,000` error events across 500 shards): **`2.00–10.48 MiB` Peak RSS**
- `12` × `.log.zst` compressed directory scan (`3.12M` lines): **`5.54–11.98 MiB` Peak RSS**

## 4. Reproduce on Your Own Machine

```bash
# Built-in single-core throughput & differential parallel-vs-sequential verifier
zlog --bench
zlog --verify path/to/service.log

# Head-to-head with hyperfine
hyperfine --shell=none --warmup 2 --runs 11 \
  'zlog --no-cache -j 4 --llm service.log' \
  'lnav -n -q service.log' \
  "gawk '/ERROR/{e++} END{print e,NR}' service.log"
```
