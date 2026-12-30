use std::{fs, path::Path};

use zenlog::{
    agents::{audit_and_optionally_fix, unwire_all_agents},
    cli::{CommandKind, parse_args},
    sys::{TestScratchDir, check_umbrella_dir, is_volatile_tmp_path},
    telemetry::telemetry_enabled,
};

#[test]
fn agent_wiring_is_hermetic_and_never_touches_agents_md() {
    let scratch = TestScratchDir::new("agents");
    let fake_home = scratch.path().join("home");
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    fs::create_dir_all(fake_home.join(".cursor")).unwrap();
    fs::create_dir_all(fake_home.join(".grok")).unwrap();

    // Create sentinel AGENTS.md to verify `--audit-agents --fix` NEVER edits it!
    let sentinel = fake_home.join(".grok/AGENTS.md");
    let original_bytes = b"CANONICAL GLOBAL INSTRUCTIONS - DO NOT TOUCH\n";
    fs::write(&sentinel, original_bytes).unwrap();

    unsafe {
        std::env::set_var("ZLOG_AGENT_HOME", &fake_home);
    }

    let mut out = Vec::new();
    audit_and_optionally_fix(true, false, &mut out).unwrap();
    assert!(fake_home.join(".claude/skills/zenlog/SKILL.md").is_file());
    assert!(fake_home.join(".cursor/skills/zenlog/SKILL.md").is_file());
    assert!(fake_home.join(".grok/skills/zenlog/SKILL.md").is_file());
    assert!(!fake_home.join(".codex/skills/zenlog/SKILL.md").exists());
    assert_eq!(fs::read(&sentinel).unwrap(), original_bytes);

    out.clear();
    let removed = unwire_all_agents(false, &mut out).unwrap();
    assert_eq!(removed, 3);
    assert!(!fake_home.join(".claude/skills/zenlog/SKILL.md").exists());
    assert_eq!(fs::read(&sentinel).unwrap(), original_bytes);
}

#[test]
fn blocks_umbrella_paths_and_volatile_tmp_and_defaults_telemetry_off() {
    assert!(is_volatile_tmp_path(Path::new("/tmp")));
    assert!(is_volatile_tmp_path(Path::new("/tmp/foo")));
    assert!(is_volatile_tmp_path(Path::new("/dev/shm/bar")));
    assert!(check_umbrella_dir(Path::new("/"), None).is_err());
    assert!(check_umbrella_dir(Path::new("/proc"), None).is_err());
    assert!(!telemetry_enabled());

    let opts = parse_args(["--llm", "--budget", "25", "--level=warn", "service.log"]).unwrap();
    assert!(opts.llm);
    assert_eq!(opts.budget, 25);
    assert!(matches!(opts.cmd, CommandKind::Digest { .. }));
}
