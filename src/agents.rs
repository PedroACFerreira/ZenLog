//! Coding-agent skill discovery, non-destructive wiring (`--audit-agents [--fix]`),
//! and clean removal (`--unwire-agents`) across Claude Code, Codex, Cursor, Grok Build,
//! Antigravity, OpenCode, Aider, and Raptor.
//!
//! Safety rule: ONLY creates/removes standalone `.../skills/zenlog/SKILL.md` files inside
//! already-installed agent config roots. Never touches `AGENTS.md`, `CLAUDE.md`, or `INSTRUCTIONS.md`
//! (preserving hardlinked user rules). Honors `ZLOG_AGENT_HOME` for hermetic testing.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::sys::{JsonOut, atomic_write_private, env_abs_path, is_volatile_tmp_path};

pub const EMBEDDED_SKILL_MD: &str = r#"---
name: zenlog
description: Summarize huge text, JSONL, .gz, and .zst logs into a 30-line flight-recorder root-cause digest, inspect causal context (`zlog around`), or diff good vs bad runs (`zlog diff`) with `zlog` before reading raw log tails.
---

# ZenLog (`zlog`) — Log Flight Recorder for Agents

Use `zlog` **first** whenever inspecting `.log`, `.jsonl`, `.ndjson`, `.out`, `.err`, `.log.gz`, or `.log.zst` files larger than a few hundred lines instead of `tail`, `cat`, `head`, or `grep` loops.

## Core Commands

```bash
# 1. Turn-1 30-line flight-recorder digest (first failure, stack traces, rare anomalies, collapsed noise)
zlog --llm path/to/service.log

# 2. Causal slice around the first failure line, timestamp, or template ID (collapses background heartbeats)
zlog around L14205 path/to/service.log
zlog around T1 path/to/service.log

# 3. Template-level delta between a passing run and a failing run
zlog diff good-run.log bad-run.log

# 4. Jump to exact raw matching lines for template T1 (bridges to `zrg` when installed)
zlog raw T1 path/to/service.log

# 5. Machine-readable JSON v1 output or time/severity filtering
zlog --json --since 15m --level warn path/to/service.log
```

## Routing Rules
- Unstructured / semi-structured logs (`.log`, `.jsonl` traces, CI/test logs, `.gz`/`.zst` streams) -> **`zlog`**
- Structured data files (`.parquet`, `.sqlite`, `.duckdb`, `.arrow`, `.feather`, `.csv`, `.tsv`, tabular `.jsonl`) -> **`zpeek`**
- Exact code or literal regex search across repositories -> **`zrg`**
"#;

#[derive(Clone, Debug)]
pub struct AgentTarget {
    pub name: &'static str,
    pub root_dir: PathBuf,
    pub skill_file: PathBuf,
    pub root_present: bool,
    pub skill_wired: bool,
}

fn agent_home_dir() -> Option<PathBuf> {
    if !crate::sys::is_elevated_setid()
        && let Some(pb) = env_abs_path("ZLOG_AGENT_HOME").filter(|p| !is_volatile_tmp_path(p))
    {
        return Some(pb);
    }
    crate::sys::user_home_dir()
}

pub fn discover_agents() -> Vec<AgentTarget> {
    let Some(home) = agent_home_dir() else { return Vec::new() };
    [
        ("Claude Code", ".claude"),
        ("Codex", ".codex"),
        ("Cursor", ".cursor"),
        ("Grok Build", ".grok"),
        ("Shared Agents", ".agents"),
        ("Antigravity", ".gemini/antigravity"),
        ("OpenCode", ".config/opencode"),
        ("Aider", ".aider"),
        ("Raptor", ".raptor"),
    ]
    .into_iter()
    .map(|(name, rel)| {
        let root_dir = crate::sys::canonicalize_existing_prefix(&home.join(rel));
        let skill_dir = crate::sys::canonicalize_existing_prefix(&root_dir.join("skills/zenlog"));
        let root_present = root_dir.is_dir()
            && !is_volatile_tmp_path(&root_dir)
            && !is_volatile_tmp_path(&skill_dir);
        let skill_file = skill_dir.join("SKILL.md");
        let skill_wired = root_present && is_wired_skill(&skill_file);
        AgentTarget { name, root_dir, skill_file, root_present, skill_wired }
    })
    .collect()
}

fn read_skill_bounded(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let (f, _) = crate::sys::open_private_ro(path)?;
    let mut s = String::new();
    f.take(64 * 1024).read_to_string(&mut s).ok()?;
    Some(s)
}

fn is_wired_skill(path: &Path) -> bool {
    read_skill_bounded(path).is_some_and(|s| s.contains("name: zenlog"))
}

pub fn audit_and_optionally_fix(fix: bool, json: bool, out: &mut dyn Write) -> io::Result<()> {
    let mut targets = discover_agents();
    let mut fixed_count = 0usize;

    if fix {
        for t in &mut targets {
            if t.root_present
                && !t.skill_wired
                && fs::symlink_metadata(&t.skill_file).is_err()
                && atomic_write_private(&t.skill_file, "skill", EMBEDDED_SKILL_MD.as_bytes())
                    .is_ok()
            {
                t.skill_wired = true;
                fixed_count += 1;
            }
        }
    }

    if json {
        let mut j = JsonOut::new();
        j.obj(|o| {
            o.str("tool", "zlog")
                .bool("fix_applied", fix)
                .num("newly_wired", fixed_count)
                .field_arr("agents", |arr| {
                    for t in &targets {
                        arr.obj(|ao| {
                            ao.str("name", t.name)
                                .bool("installed", t.root_present)
                                .bool("wired", t.skill_wired)
                                .str("skill_path", &t.skill_file.display().to_string());
                        });
                    }
                });
        });
        return j.finish_line(out);
    }

    writeln!(out, "zlog --audit-agents{}", if fix { " --fix" } else { "" })?;
    for t in &targets {
        let st = match (t.root_present, t.skill_wired) {
            (false, _) => "not installed",
            (true, true) => "WIRED",
            (true, false) => "missing skill (run `zlog --audit-agents --fix`)",
        };
        let sp = crate::sys::sanitize_tty_str(&t.skill_file.display().to_string(), true);
        writeln!(out, "  {:<16} {st:<44} {sp}", t.name)?;
    }
    if fix {
        writeln!(out, "wired {fixed_count} new agent skill(s).")?;
    }
    Ok(())
}

pub fn unwire_all_agents(json: bool, out: &mut dyn Write) -> io::Result<usize> {
    let mut removed = 0usize;
    for t in discover_agents() {
        if read_skill_bounded(&t.skill_file).is_some_and(|s| s == EMBEDDED_SKILL_MD)
            && fs::remove_file(&t.skill_file).is_ok()
        {
            removed += 1;
            if let Some(skill_dir) = t.skill_file.parent() {
                let _ = fs::remove_dir(skill_dir);
            }
        }
    }
    if json {
        writeln!(out, "{{\"tool\":\"zlog\",\"unwired\":{removed}}}")?;
    } else {
        writeln!(out, "zlog --unwire-agents: removed {removed} skill file(s).")?;
    }
    Ok(removed)
}
