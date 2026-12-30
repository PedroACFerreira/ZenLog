# Release checklist

Replace `0.1.0` with the version being released.

## 1. Before tagging

- [ ] `version` in `Cargo.toml` and the newest heading in `CHANGELOG.md` agree.
- [ ] These pass locally:

  ```bash
  ./scripts/set-repo-url.sh --check
  cargo fmt --all -- --check
  cargo clippy --locked --all-targets -- -D warnings
  cargo test --locked --release
  ```

- [ ] `ci` is green on `main`.
- [ ] `ci` has been started by hand once for this version (Actions > ci > Run workflow). Pushes only test Linux x86_64; the manual run adds Linux ARM, macOS, and Windows.

## 2. Tag

```bash
git tag -a v0.1.0 -m "ZenLog 0.1.0"
git push origin v0.1.0
```

`release.yml` builds six archives, checks that the musl binaries are static, writes `SHA256SUMS`, and publishes the release with notes taken from `CHANGELOG.md`.

To rehearse without publishing, run the `release` workflow by hand. It builds and keeps the archives for three days but skips the publish step.

## 3. After the release is live

- [ ] Set `version` and the four checksums in `HomebrewFormula/zenlog.rb` from `SHA256SUMS`. The zeros in the file are placeholders, so `brew install` fails until this is done.
- [ ] Run the one-line installer on a clean Linux machine, a Mac, and Windows, then `zlog --version`.
- [ ] Open the site and check the link preview card.
