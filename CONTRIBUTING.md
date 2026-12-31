# Contributing to ZenLog

Bug reports with a small, redacted log are the most useful contribution. A log that `zlog` summarises badly is a bug, even if nothing crashed.

## Set up

You need Rust 1.89 or newer.

```bash
git clone https://github.com/PedroACFerreira/ZenLog
cd ZenLog
cargo test --release
cargo run --release -- path/to/service.log
```

## Before opening a pull request

```bash
./scripts/set-repo-url.sh --check
cmp skills/zenlog/SKILL.md .agents/skills/zenlog/SKILL.md
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release
```

- Add a test that fails without your change. Regressions go in `tests/audit_regressions.rs` (using `TestScratchDir`, never `/tmp`).
- For a speed change, include before and after numbers from `hyperfine`, using the method in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
- For a ranking change, show the digest before and after on a realistic log.
- New dependencies need a strong reason. There are three crate dependencies today (`flate2` with `zlib-rs`, `memchr`, and `ruzstd`), plus `libc` on Unix.

[AGENTS.md](AGENTS.md) maps the source and lists the rules every change must keep. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the design.

Please read the [AI policy](AI_POLICY.md) if you used an AI tool.

## License

Contributions are dual-licensed under MIT or the Unlicense, like the rest of the project.
