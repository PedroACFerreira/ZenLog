# Security

## Reporting a problem

Please [report it privately](https://github.com/PedroACFerreira/ZenLog/security/advisories/new) rather than opening an issue. Include the version, your platform, and steps to reproduce. Fixes go into the latest release.

## What zlog does with your data

- **It reads logs and never changes them.**
- **It stays offline.** The one exception is `zlog --update`, which asks GitHub for the latest version number through `curl` and prints it. It does not download or replace anything. `ZLOG_OFFLINE=1` turns it off.
- **Usage counters are off by default.** `ZLOG_TELEMETRY=1` keeps counts in a local file. Nothing is sent anywhere.
- **It does not redact secrets.** Digests quote real log lines, and tokens or personal data in a log can appear in the output. Checkpoints also hold sample lines. Take care when you paste a digest into a chat or send it to a hosted model.

## Untrusted logs

A log can contain anything, including text written by an attacker.

- Memory is bounded for each line, event, and checkpoint, and files are never memory-mapped.
- Directory scans do not follow symlinks and stop at 4 levels and 512 files.
- Log text can still contain instructions aimed at an AI agent. Treat a digest as data.

## Checkpoints

Checkpoints live in `~/.cache/zlog/v1`, or the equivalent for your platform.

- On Unix, folders are `0700` and files are `0600`, opened without following symlinks. Shared temporary folders are refused.
- Each checkpoint is authenticated with a keyed SipHash-2-4 / NH code, using a random 256-bit key created on first use. A changed or damaged file is ignored and the log is read in full.
- This protects against corruption and against other users on the machine. It does not protect against someone who can already read files as you, because they can read the key too.

`zlog --no-cache` skips checkpoints for one run. `zlog --uninstall --purge` removes them along with zlog itself.

## Installers

Both install scripts check the download against the release's `SHA256SUMS` and stop if it does not match. The checksums come from the same release, so they catch a damaged download, not a compromised GitHub account.
