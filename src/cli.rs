//! Zero-dependency CLI parser for `ZenLog` (`zlog`).

use std::{ffi::OsString, path::PathBuf};

use crate::simd::Severity;

#[derive(Clone, Debug)]
pub enum CommandKind {
    Digest { targets: Vec<PathBuf> },
    Around { anchor: String, target: PathBuf, context: usize },
    Diff { good: PathBuf, bad: PathBuf },
    Raw { template_id: String, target: PathBuf, limit: usize },
    Doctor,
    Verify { target: Option<PathBuf> },
    Bench { target: Option<PathBuf> },
    Stats,
    AuditAgents { fix: bool },
    UnwireAgents,
    Update { args: Vec<OsString> },
    AutoUpdate { args: Vec<OsString> },
    Uninstall { purge: bool, dry_run: bool },
    Help,
    Version,
}

#[derive(Clone, Debug)]
pub struct CliOptions {
    pub cmd: CommandKind,
    pub budget: usize,
    pub since_spec: Option<String>,
    pub until_spec: Option<String>,
    pub min_level: Option<Severity>,
    pub grep: Option<String>,
    pub json: bool,
    pub llm: bool,
    pub no_color: bool,
    pub use_cache: bool,
    pub threads: usize,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            cmd: CommandKind::Help,
            budget: 36,
            since_spec: None,
            until_spec: None,
            min_level: None,
            grep: None,
            json: false,
            llm: false,
            no_color: false,
            use_cache: true,
            threads: 0,
        }
    }
}

pub const HELP_TEXT: &str = "\
zlog — Flight-recorder log intelligence for humans and coding agents

USAGE:
  zlog [OPTIONS] <FILE|DIR|->...
  zlog around [OPTIONS] <L<line>|TIMESTAMP|T#> <FILE|DIR|-> [-C <events>]
  zlog diff [OPTIONS] <GOOD.log> <BAD.log>
  zlog raw [OPTIONS] <T#|HASH> <FILE|DIR|-> [-n <limit>]

OPTIONS:
  -b, --budget <LINES>     Target line budget for digest [default: 36]
      --since <TIME>       Filter from ISO-8601 timestamp or relative window (e.g. 15m, 2h)
      --until <TIME>       Filter up to ISO-8601 timestamp or relative window
  -l, --level <SEV>        Minimum severity: debug, info, warn, error, fatal
  -g, --grep <SUBSTR>      Case-insensitive substring pre-filter before clustering
      --llm                Ultra-compact 30-line plain-ASCII block for LLM prompts
      --json               Machine-readable JSON schema v1 output
      --no-color           Disable ANSI colors (also honors NO_COLOR=1)
      --cache / --no-cache Enable/disable ~/.cache/zlog/v1 append checkpoints [default: on]
  -j, --threads <N>        Worker thread cap (0 = adaptive 1..4, explicit up to 8)

MAINTENANCE & AGENTS:
      --audit-agents       Check coding-agent skill wiring (--fix to install SKILL.md)
      --unwire-agents      Remove zlog SKILL.md files from all coding agents
      --doctor             Inspect SIMD backend, cache health, auto-update, and companions
      --verify [FILE|DIR]  Differential check: parallel vs sequential ground truth
      --bench [FILE|DIR]   Run streaming throughput & Peak RSS benchmark
      --stats              Show local opt-in telemetry summary (ZLOG_TELEMETRY=1)
      --update             Upgrade from verified GitHub Releases (--check, --force)
      --auto-update [MODE] Configure 24h background auto-update (on | off | status)
      --uninstall          Unwire agents and remove zlog (--purge, --dry-run)
  -h, --help               Print help
  -V, --version            Print version

EXIT CODES:
  0 success  |  1 error, verify mismatch, or no match  |  2 invalid CLI  |  3 dataset/binary handoff
";

pub fn parse_args<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    parse_args_os(args.into_iter().map(Into::into))
}

pub fn parse_args_os<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = OsString>,
{
    let raw: Vec<OsString> = args.into_iter().collect();
    let mut opts = CliOptions::default();
    let (mut pos, mut extra) = (Vec::<OsString>::new(), Vec::<OsString>::new());
    let mut sub: Option<(&'static str, CommandKind)> = None;
    let (mut fix, mut purge, mut dry_run) = (false, false, false);
    let (mut context_events, mut raw_limit) = (20usize, 25usize);
    let (mut i, mut passthrough, mut first_pos_escaped) = (0usize, false, false);

    while i < raw.len() {
        let a = &raw[i];
        let ab = a.as_encoded_bytes();
        if passthrough || ab == b"-" || !ab.starts_with(b"-") {
            pos.push(a.clone());
            i += 1;
            continue;
        }
        if ab == b"--" {
            first_pos_escaped = pos.is_empty();
            passthrough = true;
            i += 1;
            continue;
        }
        let Some(a_str) = a.to_str() else {
            if matches!(sub, Some((_, CommandKind::Update { .. } | CommandKind::AutoUpdate { .. })))
            {
                extra.push(a.clone());
                i += 1;
                continue;
            }
            return Err(format!("unknown option `{}` (run `zlog --help`)", a.to_string_lossy()));
        };
        let (flag, eq_val) = if a_str.starts_with("--") {
            a_str.split_once('=').map_or((a_str, None), |(k, v)| (k, Some(v)))
        } else if ab.len() > 2 && matches!(&ab[..2], b"-b" | b"-l" | b"-g" | b"-j" | b"-C" | b"-n")
        {
            let rest = &a_str[2..];
            (&a_str[..2], Some(rest.strip_prefix('=').unwrap_or(rest)))
        } else {
            (a_str, None)
        };
        let no_eq = || -> Result<(), String> {
            if eq_val.is_some() {
                Err(format!("option `{flag}` does not take a value"))
            } else {
                Ok(())
            }
        };
        macro_rules! set_sub {
            ($name:literal, $val:expr) => {{
                if let Some((prev, _)) = sub {
                    return Err(format!("cannot combine `{prev}` with `{}`", $name));
                }
                sub = Some(($name, $val));
            }};
        }
        macro_rules! next_val {
            ($msg:literal) => {
                if let Some(v) = eq_val {
                    v.to_string()
                } else {
                    i += 1;
                    raw.get(i).ok_or($msg)?.to_string_lossy().into_owned()
                }
            };
        }
        match flag {
            "-h" | "--help" => {
                no_eq()?;
                return Ok(CliOptions { cmd: CommandKind::Help, ..opts });
            }
            "-V" | "--version" => {
                no_eq()?;
                return Ok(CliOptions { cmd: CommandKind::Version, ..opts });
            }
            "--json" => {
                no_eq()?;
                opts.json = true;
            }
            "--llm" => {
                no_eq()?;
                opts.llm = true;
            }
            "--no-color" => {
                no_eq()?;
                opts.no_color = true;
            }
            "--cache" => {
                no_eq()?;
                opts.use_cache = true;
            }
            "--no-cache" => {
                no_eq()?;
                opts.use_cache = false;
            }
            "--fix" => {
                no_eq()?;
                fix = true;
            }
            "--purge" => {
                no_eq()?;
                purge = true;
            }
            "--dry-run" => {
                no_eq()?;
                dry_run = true;
            }
            "--audit-agents" => {
                no_eq()?;
                set_sub!("--audit-agents", CommandKind::AuditAgents { fix: false });
            }
            "--unwire-agents" => {
                no_eq()?;
                set_sub!("--unwire-agents", CommandKind::UnwireAgents);
            }
            "--doctor" => {
                no_eq()?;
                set_sub!("--doctor", CommandKind::Doctor);
            }
            "--verify" => {
                let inline = match eq_val {
                    Some("") => return Err("--verify requires a non-empty path".into()),
                    Some(v) => Some(PathBuf::from(v)),
                    None => None,
                };
                set_sub!("--verify", CommandKind::Verify { target: inline });
            }
            "--bench" => {
                let inline = match eq_val {
                    Some("") => return Err("--bench requires a non-empty path".into()),
                    Some(v) => Some(PathBuf::from(v)),
                    None => None,
                };
                set_sub!("--bench", CommandKind::Bench { target: inline });
            }
            "--stats" => {
                no_eq()?;
                set_sub!("--stats", CommandKind::Stats);
            }
            "--update" => {
                no_eq()?;
                set_sub!("--update", CommandKind::Update { args: Vec::new() });
            }
            "--auto-update" => {
                set_sub!("--auto-update", CommandKind::AutoUpdate { args: Vec::new() });
                if let Some(v) = eq_val {
                    extra.push(v.into());
                }
            }
            "--uninstall" => {
                no_eq()?;
                set_sub!("--uninstall", CommandKind::Uninstall { purge: false, dry_run: false });
            }
            "--check" | "--force" | "--quiet-auto" => {
                no_eq()?;
                extra.push(a.clone());
            }
            "-b" | "--budget" => {
                let v = next_val!("--budget requires a number");
                opts.budget = v.parse().map_err(|_| format!("invalid --budget `{v}`"))?;
            }
            "--since" => {
                let v = next_val!("--since requires a time value");
                crate::simd::parse_time_spec_ms(&v, 0)
                    .ok_or_else(|| format!("invalid --since timestamp `{v}`"))?;
                opts.since_spec = Some(v);
            }
            "--until" => {
                let v = next_val!("--until requires a time value");
                crate::simd::parse_time_spec_ms(&v, 0)
                    .ok_or_else(|| format!("invalid --until timestamp `{v}`"))?;
                opts.until_spec = Some(v);
            }
            "-l" | "--level" => {
                let v = next_val!("--level requires a severity name");
                opts.min_level = Some(Severity::from_filter_str(&v).ok_or_else(|| {
                    format!("unknown --level `{v}` (use debug|info|warn|error|fatal)")
                })?);
            }
            "-g" | "--grep" => opts.grep = Some(next_val!("--grep requires a pattern")),
            "-j" | "--threads" => {
                let v = next_val!("--threads requires a count");
                opts.threads = v.parse().map_err(|_| format!("invalid --threads `{v}`"))?;
            }
            "-C" | "--context" => {
                let v = next_val!("-C/--context requires an event count");
                context_events = v.parse().map_err(|_| format!("invalid -C `{v}`"))?;
            }
            "-n" | "--limit" => {
                let v = next_val!("-n/--limit requires a count");
                raw_limit = v.parse().map_err(|_| format!("invalid -n `{v}`"))?;
            }
            s if s.starts_with('-') => match sub {
                Some((_, CommandKind::Update { .. } | CommandKind::AutoUpdate { .. })) => {
                    extra.push(s.into())
                }
                _ => return Err(format!("unknown option `{a_str}` (run `zlog --help`)")),
            },
            _ => pos.push(a.clone()),
        }
        i += 1;
    }

    if fix && !matches!(sub, Some((_, CommandKind::AuditAgents { .. }))) {
        return Err("option `--fix` is only valid with `--audit-agents`".into());
    }
    if purge && !matches!(sub, Some((_, CommandKind::Uninstall { .. }))) {
        return Err("option `--purge` is only valid with `--uninstall`".into());
    }
    if dry_run && !matches!(sub, Some((_, CommandKind::Uninstall { .. }))) {
        return Err("option `--dry-run` is only valid with `--uninstall`".into());
    }
    if let Some(bad) = extra.first()
        && !matches!(sub, Some((_, CommandKind::Update { .. } | CommandKind::AutoUpdate { .. })))
    {
        return Err(format!("unknown option `{}` (run `zlog --help`)", bad.to_string_lossy()));
    }

    if let Some((sub_name, cmd)) = sub {
        let reject_pos = |pos: &[OsString]| -> Result<(), String> {
            if let Some(bad) = pos.first() {
                Err(format!("unexpected argument `{}` for `{sub_name}`", bad.to_string_lossy()))
            } else {
                Ok(())
            }
        };
        let take_opt_target =
            |inline: Option<PathBuf>, pos: &[OsString]| -> Result<Option<PathBuf>, String> {
                if inline.is_some() {
                    reject_pos(pos)?;
                    Ok(inline)
                } else if pos.len() > 1 {
                    Err(format!(
                        "unexpected extra argument `{}` for `{sub_name}`",
                        pos[1].to_string_lossy()
                    ))
                } else {
                    Ok(pos.first().map(PathBuf::from))
                }
            };
        opts.cmd = match cmd {
            CommandKind::AuditAgents { .. } => {
                reject_pos(&pos)?;
                CommandKind::AuditAgents { fix }
            }
            CommandKind::Verify { target } => {
                CommandKind::Verify { target: take_opt_target(target, &pos)? }
            }
            CommandKind::Bench { target } => {
                CommandKind::Bench { target: take_opt_target(target, &pos)? }
            }
            CommandKind::Update { .. } => {
                extra.extend(pos);
                CommandKind::Update { args: extra }
            }
            CommandKind::AutoUpdate { .. } => {
                extra.extend(pos);
                CommandKind::AutoUpdate { args: extra }
            }
            CommandKind::Uninstall { .. } => {
                reject_pos(&pos)?;
                CommandKind::Uninstall { purge, dry_run }
            }
            other => {
                reject_pos(&pos)?;
                other
            }
        };
        return Ok(opts);
    }

    if pos.is_empty() {
        opts.cmd = if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            CommandKind::Digest { targets: vec![PathBuf::from("-")] }
        } else {
            CommandKind::Help
        };
        return Ok(opts);
    }

    let digest_targets = |pos: Vec<OsString>| -> Result<CommandKind, String> {
        let targets: Vec<PathBuf> = pos.into_iter().map(PathBuf::from).collect();
        if targets.iter().filter(|p| p.as_os_str() == "-").count() > 1 {
            return Err("cannot read `-` (`stdin`) more than once".into());
        }
        Ok(CommandKind::Digest { targets })
    };

    opts.cmd = if first_pos_escaped {
        digest_targets(pos)?
    } else {
        match pos[0].to_str() {
            Some("around")
                if pos.len() == 3
                    && (passthrough
                        || !PathBuf::from("around").exists()
                        || !PathBuf::from(&pos[1]).exists()) =>
            {
                CommandKind::Around {
                    anchor: pos[1].to_string_lossy().into_owned(),
                    target: PathBuf::from(&pos[2]),
                    context: context_events,
                }
            }
            Some("around") if passthrough || !PathBuf::from("around").exists() => {
                return Err("usage: zlog around <L<line>|TIMESTAMP|T#> <FILE|DIR|->".into());
            }
            Some("diff") if pos.len() == 3 && (passthrough || !PathBuf::from("diff").exists()) => {
                let (good, bad) = (PathBuf::from(&pos[1]), PathBuf::from(&pos[2]));
                if good.as_os_str() == "-" && bad.as_os_str() == "-" {
                    return Err("cannot read both diff inputs from stdin (`-`)".into());
                }
                CommandKind::Diff { good, bad }
            }
            Some("diff") if passthrough || !PathBuf::from("diff").exists() => {
                return Err("usage: zlog diff <GOOD.log> <BAD.log>".into());
            }
            Some("raw")
                if pos.len() == 3
                    && (passthrough
                        || !PathBuf::from("raw").exists()
                        || !PathBuf::from(&pos[1]).exists()) =>
            {
                CommandKind::Raw {
                    template_id: pos[1].to_string_lossy().into_owned(),
                    target: PathBuf::from(&pos[2]),
                    limit: raw_limit,
                }
            }
            Some("raw") if passthrough || !PathBuf::from("raw").exists() => {
                return Err("usage: zlog raw <T#|HASH> <FILE|DIR|->".into());
            }
            _ => digest_targets(pos)?,
        }
    };
    Ok(opts)
}
