//! Zero-dependency CLI parser for `ZenLog` (`zlog`).

use std::path::PathBuf;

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
    Update,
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
      --doctor             Inspect SIMD backend, cache health, and Zen companions
      --verify [FILE]      Differential check: parallel pread vs sequential ground truth
      --bench [FILE]       Run streaming throughput & Peak RSS benchmark
      --stats              Show local opt-in telemetry summary (ZLOG_TELEMETRY=1)
      --update             Check for verified GitHub release updates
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
    let mut pos: Vec<String> = Vec::new();
    let mut fix_flag = false;
    let mut purge_flag = false;
    let mut audit_flag = false;
    let mut unwire_flag = false;
    let mut doctor_flag = false;
    let mut verify_flag = false;
    let mut bench_flag = false;
    let mut stats_flag = false;
    let mut update_flag = false;
    let mut uninstall_flag = false;
    let mut context_events = 20usize;
    let mut raw_limit = 25usize;

    let mut i = 0usize;
    let mut passthrough = false;
    while i < raw.len() {
        let a = &raw[i];
        if passthrough {
            pos.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            passthrough = true;
            i += 1;
            continue;
        }
        if a == "-" {
            pos.push(a.clone());
            i += 1;
            continue;
        }
        match a.as_str() {
            "-h" | "--help" => {
                opts.cmd = CommandKind::Help;
                return Ok(opts);
            }
            "-V" | "--version" => {
                opts.cmd = CommandKind::Version;
                return Ok(opts);
            }
            "--json" => opts.json = true,
            "--llm" => opts.llm = true,
            "--no-color" => opts.no_color = true,
            "--cache" => opts.use_cache = true,
            "--no-cache" => opts.use_cache = false,
            "--fix" => fix_flag = true,
            "--purge" => purge_flag = true,
            "--audit-agents" => audit_flag = true,
            "--unwire-agents" => unwire_flag = true,
            "--doctor" => doctor_flag = true,
            "--verify" => verify_flag = true,
            "--bench" => bench_flag = true,
            "--stats" => stats_flag = true,
            "--update" => update_flag = true,
            "--uninstall" => uninstall_flag = true,
            "-b" | "--budget" => {
                i += 1;
                let v = raw.get(i).ok_or_else(|| "--budget requires a number".to_string())?;
                opts.budget = v.parse::<usize>().map_err(|_| format!("invalid --budget `{v}`"))?;
            }
            "--since" => {
                i += 1;
                opts.since_spec = Some(raw.get(i).ok_or("--since requires a time value")?.clone());
            }
            "--until" => {
                i += 1;
                opts.until_spec = Some(raw.get(i).ok_or("--until requires a time value")?.clone());
            }
            "-l" | "--level" => {
                i += 1;
                let v = raw.get(i).ok_or("--level requires a severity name")?;
                opts.min_level = Some(Severity::from_filter_str(v).ok_or_else(|| {
                    format!("unknown --level `{v}` (use debug|info|warn|error|fatal)")
                })?);
            }
            "-g" | "--grep" => {
                i += 1;
                opts.grep = Some(raw.get(i).ok_or("--grep requires a pattern")?.clone());
            }
            "-j" | "--threads" => {
                i += 1;
                let v = raw.get(i).ok_or("--threads requires a count")?;
                opts.threads =
                    v.parse::<usize>().map_err(|_| format!("invalid --threads `{v}`"))?;
            }
            "-C" | "--context" => {
                i += 1;
                let v = raw.get(i).ok_or("-C/--context requires an event count")?;
                context_events = v.parse::<usize>().map_err(|_| format!("invalid -C `{v}`"))?;
            }
            "-n" | "--limit" => {
                i += 1;
                let v = raw.get(i).ok_or("-n/--limit requires a count")?;
                raw_limit = v.parse::<usize>().map_err(|_| format!("invalid -n `{v}`"))?;
            }
            s if s.starts_with("--budget=") => {
                let v = &s["--budget=".len()..];
                opts.budget = v.parse::<usize>().map_err(|_| format!("invalid --budget `{v}`"))?;
            }
            s if s.starts_with("--level=") => {
                let v = &s["--level=".len()..];
                opts.min_level = Some(
                    Severity::from_filter_str(v).ok_or_else(|| format!("unknown --level `{v}`"))?,
                );
            }
            s if s.starts_with("--since=") => {
                opts.since_spec = Some(s["--since=".len()..].to_string());
            }
            s if s.starts_with("--until=") => {
                opts.until_spec = Some(s["--until=".len()..].to_string());
            }
            s if s.starts_with("--grep=") => {
                opts.grep = Some(s["--grep=".len()..].to_string());
            }
            s if s.starts_with('-') => {
                return Err(format!("unknown option `{s}` (run `zlog --help`)"));
            }
            _ => pos.push(a.clone()),
        }
        i += 1;
    }

    if audit_flag {
        opts.cmd = CommandKind::AuditAgents { fix: fix_flag };
        return Ok(opts);
    }
    if unwire_flag {
        opts.cmd = CommandKind::UnwireAgents;
        return Ok(opts);
    }
    if doctor_flag {
        opts.cmd = CommandKind::Doctor;
        return Ok(opts);
    }
    if verify_flag {
        opts.cmd = CommandKind::Verify { target: pos.first().map(PathBuf::from) };
        return Ok(opts);
    }
    if bench_flag {
        opts.cmd = CommandKind::Bench { target: pos.first().map(PathBuf::from) };
        return Ok(opts);
    }
    if stats_flag {
        opts.cmd = CommandKind::Stats;
        return Ok(opts);
    }
    if update_flag {
        opts.cmd = CommandKind::Update;
        return Ok(opts);
    }
    if uninstall_flag {
        opts.cmd = CommandKind::Uninstall { purge: purge_flag };
        return Ok(opts);
    }

    match pos.first().map(String::as_str) {
        None => {
            // If stdin is piped (not a TTY), automatically read from `-`!
            if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                opts.cmd = CommandKind::Digest { targets: vec![PathBuf::from("-")] };
            } else {
                opts.cmd = CommandKind::Help;
            }
        }
        Some("around") if pos.len() >= 3 => {
            opts.cmd = CommandKind::Around {
                anchor: pos[1].clone(),
                target: PathBuf::from(&pos[2]),
                context: context_events,
            };
        }
        Some("around") if pos.len() < 3 && !PathBuf::from("around").exists() => {
            return Err("usage: zlog around <L<line>|TIMESTAMP|T#> <FILE>".to_string());
        }
        Some("diff") if pos.len() == 3 && !PathBuf::from("diff").exists() => {
            opts.cmd =
                CommandKind::Diff { good: PathBuf::from(&pos[1]), bad: PathBuf::from(&pos[2]) };
        }
        Some("diff") if pos.len() != 3 && !PathBuf::from("diff").exists() => {
            return Err("usage: zlog diff <GOOD.log> <BAD.log>".to_string());
        }
        Some("raw") if pos.len() >= 3 && !PathBuf::from("raw").exists() => {
            opts.cmd = CommandKind::Raw {
                template_id: pos[1].clone(),
                target: PathBuf::from(&pos[2]),
                limit: raw_limit,
            };
        }
        Some("raw") if pos.len() < 3 && !PathBuf::from("raw").exists() => {
            return Err("usage: zlog raw <T#|HASH> <FILE>".to_string());
        }
        _ => {
            opts.cmd =
                CommandKind::Digest { targets: pos.into_iter().map(PathBuf::from).collect() };
        }
    }

    Ok(opts)
}
