# Benchmarks

## Results

`zlog` 0.1.0 on an AMD Ryzen 9 9950X3D, Fedora Linux. Times are `hyperfine` medians. RAM is the peak resident size of the process.

| Log | Run | Tool | Time | CPU time | Peak RAM |
| :--- | :--- | :--- | ---: | ---: | ---: |
| 10 MiB service log | first | `zlog` | 8.69 ms | 28.3 ms | 4.95 MiB |
| 10 MiB service log | first | `lnav -n` | 194.01 ms | not recorded | 37.26 MiB |
| 100 MiB service log | first | `zlog` | 76.96 ms | 288.5 ms | 5.12 MiB |
| 100 MiB service log | first | `lnav -n` | 1,224.6 ms | not recorded | 80.83 MiB |
| 1 GiB production log | first | `zlog` | 831.4 ms | not recorded | 5.07 MiB |
| 1 GiB production log | repeat | `zlog` | 0.39 ms | not recorded | 3.50 MiB |

From those numbers:

- 10 MiB: 194.01 / 8.69 = 22.3x faster, with 7.5x less RAM.
- 100 MiB: 1,224.6 / 76.96 = 15.9x faster, with 15.8x less RAM.
- 1 GiB first run: about 1.2 GiB/s.
- 1 GiB repeat run: 831.4 / 0.39 = about 2,130x faster than the first run.

## How to read them

- **"First" means no `zlog` checkpoint.** It does not mean the file was missing from the operating system's cache. A log read from a slow disk will take as long as the disk does.
- **"Repeat" means a checkpoint exists.** The log is unchanged, or has only grown. The time then depends on how much was added, not on the size of the file.
- **`lnav` does different work.** It is an interactive viewer that builds an index for browsing and querying. `lnav -n` is its non-interactive mode. The comparison shows how long each tool takes to get through the same file, not that one replaces the other.
- **Wall time uses several cores.** `zlog` uses up to four workers by default, which is why CPU time is higher than elapsed time.
- **Results vary with the log.** Short lines, long stack traces, and very varied messages are slower per byte. A busy machine is slower too, because `zlog` reduces its workers when the load is high.

## Repeat them

You need [`hyperfine`](https://github.com/sharkdp/hyperfine), and `lnav` for the comparison. Use a log of your own.

First run, with checkpoints off:

```bash
hyperfine --shell=none --warmup 3 --runs 30 \
  'zlog --no-cache --llm service.log' \
  'lnav -n service.log'
```

Repeat run. The warm-up writes the checkpoint:

```bash
hyperfine --shell=none --warmup 3 --runs 100 'zlog --llm service.log'
```

A log that has grown since the last run:

```bash
hyperfine --shell=none --warmup 1 --runs 30 \
  --prepare 'sh -c "tail -n 200 sample.log >> service.log"' \
  'zlog --llm service.log'
```

Peak memory on Linux:

```bash
/usr/bin/time -v zlog --no-cache --llm service.log > /dev/null
```

Or let `zlog` measure itself:

```bash
zlog --bench service.log
```

Checkpoints are written only for plain files of at least 64 KiB, read without filters, that do not end in the middle of a failure. If a repeat run is not faster, one of those is the likely reason.

## Check the answer, not only the speed

```bash
zlog --verify service.log
```

This scans the file twice, once in parallel and once in order, and exits with an error if the results differ. Without a file, it runs a built-in self-test.
