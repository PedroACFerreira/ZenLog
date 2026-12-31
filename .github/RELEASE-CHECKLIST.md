# Release checklist

Replace `0.1.0` with the version being released.

## 1. Before tagging

- [ ] `version` in `Cargo.toml` and the newest heading in `CHANGELOG.md` agree.
- [ ] These pass locally:

  ```bash
  ./scripts/set-repo-url.sh --check
  cmp skills/zenlog/SKILL.md .agents/skills/zenlog/SKILL.md
  lychee --offline --include-fragments README.md SECURITY.md CHANGELOG.md docs/ site/index.html
  cargo fmt --all -- --check
  cargo clippy --locked --all-targets -- -D warnings
  cargo test --locked --release
  ```

- [ ] `ci` is green on `main`.
- [ ] `ci` has been started by hand once for this version (Actions > ci > Run workflow). Pushes only test Linux x86_64; the manual `other-platforms` run adds Linux ARM64 gnu, macOS Intel, and Windows x86_64 (the full 8-target matrix including Linux ARM64 musl, macOS Apple silicon, and Windows ARM64 runs in `release.yml`).

## 2. Tag

```bash
git tag -a v0.1.0 -m "ZenLog 0.1.0"
git push origin v0.1.0
```

`release.yml` builds all eight archives (`fail-fast: false`), checks that the musl binaries are static, writes `SHA256SUMS`, renders and checksum-verifies `zenlog.rb` from `HomebrewFormula/zenlog.rb`, and publishes the release with notes taken from `CHANGELOG.md`.

To rehearse without publishing, run the `release` workflow by hand. It builds and keeps the archives for three days but skips the publish step.

## 3. After the release is live

- [ ] Copy the automatically rendered `zenlog.rb` asset from the GitHub Release into `HomebrewFormula/zenlog.rb` (its `version` and four SHA-256 digests are generated and verified from `SHA256SUMS` during `release.yml`).
- [ ] Run the one-line installer on a clean Linux machine, a Mac, and Windows, then `zlog --version`.
- [ ] Open the site and check the link preview card.
