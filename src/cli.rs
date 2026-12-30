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
    Uninstall { purge: bool },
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
  zlog around <L<line>|TIMESTAMP|T#> <FILE> [-C <events>]
  zlog diff <GOOD.log> <BAD.log>
  zlog raw <T#|HASH> <FILE> [-n <limit>]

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
  -j, --threads <N>        Worker thread cap (0 = adaptive 1..4)

MAINTENANCE & AGENTS:
      --audit-agents       Check coding-agent skill wiring (--fix to install SKILL.md)
      --unwire-agents      Remove zlog SKILL.md files from all coding agents
      --doctor             Inspect SIMD backend, cache health, auto-update, and companions
      --verify [FILE]      Differential check: parallel pread vs sequential ground truth
      --bench [FILE]       Run streaming throughput & Peak RSS benchmark
      --stats              Show local opt-in telemetry summary (ZLOG_TELEMETRY=1)
      --update             Upgrade from verified GitHub Releases (--check, --force)
      --auto-update [MODE] Configure 24h background auto-update (on | off | status)
      --uninstall          Unwire agents and remove zlog (--purge to clear cache)
  -h, --help               Print help
  -V, --version            Print version
";

pub fn parse_args<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = args.into_iter().map(Into::into).collect();
    let mut opts = CliOptions::default();
    let (mut pos, mut extra) = (Vec::<String>::new(), Vec::<OsString>::new());
    let mut sub: Option<CommandKind> = None;
    let (mut fix, mut purge) = (false, false);
    let (mut context_events, mut raw_limit) = (20usize, 25usize);
    let (mut i, mut passthrough) = (0usize, false);

    while i < raw.len() {
        let a = &raw[i];
        if passthrough || a == "-" {
            pos.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            passthrough = true;
            i += 1;
            continue;
        }
        let (flag, eq_val) = if a.starts_with("--") {
            a.split_once('=').map_or((a.as_str(), None), |(k, v)| (k, Some(v)))
        } else {
            (a.as_str(), None)
        };
        macro_rules! next_val {
            ($msg:literal) => {
                if let Some(v) = eq_val {
                    v
                } else {
                    i += 1;
                    raw.get(i).map(String::as_str).ok_or($msg)?
                }
            };
        }
        match flag {
            "-h" | "--help" => return Ok(CliOptions { cmd: CommandKind::Help, ..opts }),
            "-V" | "--version" => return Ok(CliOptions { cmd: CommandKind::Version, ..opts }),
            "--json" => opts.json = true,
            "--llm" => opts.llm = true,
            "--no-color" => opts.no_color = true,
            "--cache" => opts.use_cache = true,
            "--no-cache" => opts.use_cache = false,
            "--fix" => fix = true,
            "--purge" => purge = true,
            "--audit-agents" => sub = Some(CommandKind::AuditAgents { fix: false }),
            "--unwire-agents" => sub = Some(CommandKind::UnwireAgents),
            "--doctor" => sub = Some(CommandKind::Doctor),
            "--verify" => sub = Some(CommandKind::Verify { target: None }),
            "--bench" => sub = Some(CommandKind::Bench { target: None }),
            "--stats" => sub = Some(CommandKind::Stats),
            "--update" => sub = Some(CommandKind::Update { args: Vec::new() }),
            "--auto-update" => {
                sub = Some(CommandKind::AutoUpdate { args: Vec::new() });
                if let Some(v) = eq_val {
                    extra.push(v.into());
                }
            }
            "--uninstall" => sub = Some(CommandKind::Uninstall { purge: false }),
            "--check" | "--force" | "--quiet-auto" => extra.push(a.as_str().into()),
            "-b" | "--budget" => {
                let v = next_val!("--budget requires a number");
                opts.budget = v.parse().map_err(|_| format!("invalid --budget `{v}`"))?;
            }
            "--since" => opts.since_spec = Some(next_val!("--since requires a time value").into()),
            "--until" => opts.until_spec = Some(next_val!("--until requires a time value").into()),
            "-l" | "--level" => {
                let v = next_val!("--level requires a severity name");
                opts.min_level = Some(Severity::from_filter_str(v).ok_or_else(|| {
                    format!("unknown --level `{v}` (use debug|info|warn|error|fatal)")
                })?);
            }
            "-g" | "--grep" => opts.grep = Some(next_val!("--grep requires a pattern").into()),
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
                Some(CommandKind::Update { .. } | CommandKind::AutoUpdate { .. }) => {
                    extra.push(s.into())
                }
                _ => return Err(format!("unknown option `{a}` (run `zlog --help`)")),
            },
            _ => pos.push(a.clone()),
        }
        i += 1;
    }

    if let Some(cmd) = sub {
        extra.extend(pos.iter().map(OsString::from));
        opts.cmd = match cmd {
            CommandKind::AuditAgents { .. } => CommandKind::AuditAgents { fix },
            CommandKind::Verify { .. } => {
                CommandKind::Verify { target: pos.first().map(PathBuf::from) }
            }
            CommandKind::Bench { .. } => {
                CommandKind::Bench { target: pos.first().map(PathBuf::from) }
            }
            CommandKind::Update { .. } => CommandKind::Update { args: extra },
            CommandKind::AutoUpdate { .. } => CommandKind::AutoUpdate { args: extra },
            CommandKind::Uninstall { .. } => CommandKind::Uninstall { purge },
            other => other,
        };
        return Ok(opts);
    }
    if let Some(bad) = extra.first() {
        return Err(format!("unknown option `{}` (run `zlog --help`)", bad.to_string_lossy()));
    }

    opts.cmd = match pos.first().map(String::as_str) {
        None if !std::io::IsTerminal::is_terminal(&std::io::stdin()) => {
            CommandKind::Digest { targets: vec![PathBuf::from("-")] }
        }
        None => CommandKind::Help,
        Some("around") if pos.len() >= 3 => CommandKind::Around {
            anchor: pos[1].clone(),
            target: PathBuf::from(&pos[2]),
            context: context_events,
        },
        Some("around") if !PathBuf::from("around").exists() => {
            return Err("usage: zlog around <L<line>|TIMESTAMP|T#> <FILE>".into());
        }
        Some("diff") if pos.len() == 3 && !PathBuf::from("diff").exists() => {
            CommandKind::Diff { good: PathBuf::from(&pos[1]), bad: PathBuf::from(&pos[2]) }
        }
        Some("diff") if !PathBuf::from("diff").exists() => {
            return Err("usage: zlog diff <GOOD.log> <BAD.log>".into());
        }
        Some("raw") if pos.len() >= 3 && !PathBuf::from("raw").exists() => CommandKind::Raw {
            template_id: pos[1].clone(),
            target: PathBuf::from(&pos[2]),
            limit: raw_limit,
        },
        Some("raw") if !PathBuf::from("raw").exists() => {
            return Err("usage: zlog raw <T#|HASH> <FILE>".into());
        }
        _ => CommandKind::Digest { targets: pos.into_iter().map(PathBuf::from).collect() },
    };
    Ok(opts)
}
