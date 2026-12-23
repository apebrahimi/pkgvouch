use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process;

use serde_json::{json, Value};

use pkgvouch::corpus::{Corpus, MetadataCache};
use pkgvouch::mcp;
use pkgvouch::output::{
    exit_code, to_sarif_json, Envelope, Finding, PackageDecision, Severity, Status,
};
use pkgvouch::parser::{parse_coord, Ecosystem, PackageCoord};
use pkgvouch::policy::{EvalOptions, PolicyEngine, PolicyMode};
use pkgvouch::registry::{RegistryClient, RegistryEndpoints};
use pkgvouch::scanner::{scan_directory, scan_single_file};
use pkgvouch::version::VERSION;
use pkgvouch::wrap::run_wrapped;

const DEFAULT_CORPUS_SYNC_URL: &str =
    "https://github.com/apebrahimi/pkgvouch/releases/latest/download/corpus.bin";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
    Claude,
    Cursor,
    Antigravity,
}

#[derive(Debug, Clone)]
struct GlobalFlags {
    format: OutputFormat,
    quiet: bool,
    hook_mode: bool,
    policy: Option<PolicyMode>,
    offline: bool,
    timeout_ms: Option<u64>,
    cwd: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
}

impl Default for GlobalFlags {
    fn default() -> Self {
        Self {
            format: OutputFormat::Text,
            quiet: false,
            hook_mode: false,
            policy: None,
            offline: false,
            timeout_ms: None,
            cwd: None,
            cache_dir: None,
        }
    }
}

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let code = dispatch(&raw_args).await;
    process::exit(code);
}

async fn dispatch(raw_args: &[String]) -> i32 {
    if raw_args.is_empty() {
        print_usage();
        return 0;
    }

    let mut flags = GlobalFlags::default();
    let mut positional: Vec<String> = Vec::new();
    let mut after_double_dash: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            after_double_dash.extend_from_slice(&raw_args[i + 1..]);
            break;
        }
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "-V" | "--version" => {
                println!("pkgvouch {VERSION}");
                return 0;
            }
            "--json" => flags.format = OutputFormat::Json,
            "--sarif" => flags.format = OutputFormat::Sarif,
            "--quiet" | "-q" => flags.quiet = true,
            "--hook-mode" => flags.hook_mode = true,
            "--offline" => flags.offline = true,
            "--format" => {
                i += 1;
                let Some(v) = raw_args.get(i) else {
                    return fail_arg("missing value for --format", &flags);
                };
                flags.format = match v.to_ascii_lowercase().as_str() {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    "sarif" => OutputFormat::Sarif,
                    "claude" => OutputFormat::Claude,
                    "cursor" => OutputFormat::Cursor,
                    "antigravity" | "agy" | "agent-plugins" => OutputFormat::Antigravity,
                    _ => return fail_arg(&format!("unknown --format: {v}"), &flags),
                };
            }
            "--policy" => {
                i += 1;
                let Some(v) = raw_args.get(i) else {
                    return fail_arg("missing value for --policy", &flags);
                };
                match PolicyMode::parse(v) {
                    Some(m) => flags.policy = Some(m),
                    None => return fail_arg(&format!("unknown --policy: {v}"), &flags),
                }
            }
            "--timeout-ms" => {
                i += 1;
                let Some(v) = raw_args.get(i) else {
                    return fail_arg("missing value for --timeout-ms", &flags);
                };
                match v.parse::<u64>() {
                    Ok(ms) => flags.timeout_ms = Some(ms),
                    Err(_) => return fail_arg(&format!("invalid --timeout-ms: {v}"), &flags),
                }
            }
            "--cwd" => {
                i += 1;
                let Some(v) = raw_args.get(i) else {
                    return fail_arg("missing value for --cwd", &flags);
                };
                flags.cwd = Some(PathBuf::from(v));
            }
            "--cache-dir" => {
                i += 1;
                let Some(v) = raw_args.get(i) else {
                    return fail_arg("missing value for --cache-dir", &flags);
                };
                flags.cache_dir = Some(PathBuf::from(v));
            }
            _ => positional.push(arg.clone()),
        }
        i += 1;
    }

    if positional.is_empty() {
        print_usage();
        return 0;
    }

    let subcmd = positional[0].as_str();
    let sub_args = &positional[1..];
    let opts = build_eval_options(&flags);

    match subcmd {
        "version" => {
            if flags.format == OutputFormat::Json {
                println!("{}", json!({ "tool": "pkgvouch", "version": VERSION }));
            } else {
                println!("pkgvouch {VERSION}");
            }
            0
        }
        "help" => {
            print_usage();
            0
        }
        "check" => cmd_check(sub_args, opts, &flags).await,
        "exec-check" => cmd_exec_check(sub_args, opts, &flags).await,
        "wrap" => cmd_wrap(sub_args, &after_double_dash, opts, &flags).await,
        "scan" => cmd_scan(sub_args, opts, &flags).await,
        "cache" => cmd_cache(sub_args, opts, &flags).await,
        "doctor" => cmd_doctor(opts, &flags),
        "mcp" => mcp::run_stdio_server(opts).await,
        _ => fail_arg(&format!("unknown subcommand: {subcmd}"), &flags),
    }
}

fn build_eval_options(flags: &GlobalFlags) -> EvalOptions {
    EvalOptions {
        workspace_dir: flags
            .cwd
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
        policy_override: flags.policy,
        offline: flags.offline,
        timeout_ms: flags.timeout_ms,
        cache_dir: flags.cache_dir.clone(),
        endpoints: RegistryEndpoints::from_env(),
    }
}

async fn cmd_check(args: &[String], opts: EvalOptions, flags: &GlobalFlags) -> i32 {
    let mut default_eco: Option<Ecosystem> = None;
    let mut specs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--eco" || args[i] == "-e" {
            i += 1;
            if let Some(val) = args.get(i) {
                default_eco = Ecosystem::parse(val);
            }
        } else {
            specs.push(args[i].clone());
        }
        i += 1;
    }

    if specs.is_empty() {
        return fail_arg(
            "check requires at least one package spec (e.g. pypi:requests)",
            flags,
        );
    }

    let mut coords: Vec<PackageCoord> = Vec::new();
    for spec in &specs {
        if let Some((prefix, rest)) = spec.split_once(':') {
            if let Some(eco) = Ecosystem::parse(prefix) {
                if let Some(c) = parse_coord(eco, rest, None) {
                    coords.push(c);
                    continue;
                }
            }
        }
        if let Some(eco) = default_eco {
            if let Some(c) = parse_coord(eco, spec, None) {
                coords.push(c);
                continue;
            }
        }
        return fail_arg(
            &format!(
                "cannot determine ecosystem for '{spec}'; prefix with npm:, pypi:, cargo:, or go:"
            ),
            flags,
        );
    }

    let engine = match PolicyEngine::build(opts) {
        Ok(e) => e,
        Err(err) => {
            let env = Envelope::new(Status::Error, err);
            return emit_and_exit(&env, flags);
        }
    };

    let env = engine.evaluate_coords(&coords).await;
    emit_and_exit(&env, flags)
}

async fn cmd_exec_check(args: &[String], mut opts: EvalOptions, flags: &GlobalFlags) -> i32 {
    let mut cmd_str: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--cmd" || args[i] == "-c" {
            i += 1;
            if let Some(val) = args.get(i) {
                cmd_str = Some(val.clone());
            }
        } else if !args[i].starts_with('-') && cmd_str.is_none() {
            cmd_str = Some(args[i].clone());
        }
        i += 1;
    }

    let resolved_cmd = match cmd_str {
        Some(c) => c,
        None => {
            let mut stdin_buf = String::new();
            if let Err(err) = io::stdin().read_to_string(&mut stdin_buf) {
                let mut env = Envelope::new(
                    Status::Error,
                    format!("Failed to read hook payload from stdin: {err}"),
                );
                env.findings.push(Finding {
                    id: "HOOK_STDIN_ERROR".to_string(),
                    severity: Severity::High,
                    title: "Unable to read hook stdin payload".to_string(),
                    location: None,
                    remediation: Some(
                        "Verify hook wiring passes JSON payload on stdin.".to_string(),
                    ),
                });
                return emit_and_exit(&env, flags);
            }
            match extract_hook_stdin(&stdin_buf) {
                Ok(payload) => {
                    if flags.cwd.is_none() {
                        if let Some(dir) = payload.cwd {
                            if dir.is_dir() {
                                opts.workspace_dir = dir;
                            }
                        }
                    }
                    match payload.command {
                        Some(c) => c,
                        None => {
                            let env = Envelope::new(
                                Status::Ok,
                                "Hook payload does not contain a shell command.",
                            );
                            return emit_and_exit(&env, flags);
                        }
                    }
                }
                Err(reason) => {
                    let mut env = Envelope::new(
                        Status::Error,
                        format!("Malformed hook JSON payload ({reason})"),
                    );
                    env.findings.push(Finding {
                        id: "HOOK_MALFORMED_JSON".to_string(),
                        severity: Severity::High,
                        title: "Hook stdin JSON could not be parsed (fail-closed)".to_string(),
                        location: None,
                        remediation: Some(
                            "Ensure Claude Code, Cursor, or Antigravity sends valid PreToolUse JSON to stdin."
                                .to_string(),
                        ),
                    });
                    return emit_and_exit(&env, flags);
                }
            }
        }
    };

    // Fast path: lex shell command before loading the offline corpus or HTTP/TLS
    // client so non-install commands (`git status`, `pytest`, `cargo test`) pass
    // through in a few milliseconds.
    let pre_parse = pkgvouch::parser::parse_command(&resolved_cmd);
    if !pre_parse.has_install_activity() {
        let env = Envelope::new(
            Status::Ok,
            "No package installation or supply-chain activity detected.",
        );
        return emit_and_exit(&env, flags);
    }

    let engine = match PolicyEngine::build(opts) {
        Ok(e) => e,
        Err(err) => {
            let env = Envelope::new(Status::Error, err);
            return emit_and_exit(&env, flags);
        }
    };

    let env = engine.evaluate_shell_command(&resolved_cmd).await;
    emit_and_exit(&env, flags)
}

struct HookStdinPayload {
    command: Option<String>,
    cwd: Option<PathBuf>,
}

fn extract_hook_stdin(raw: &str) -> Result<HookStdinPayload, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty stdin".to_string());
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| e.to_string())?;

    let cwd = [
        val.get("cwd").and_then(Value::as_str),
        val.pointer("/workspacePaths/0").and_then(Value::as_str),
        val.pointer("/workspace_roots/0").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .find(|s| !s.is_empty())
    .map(PathBuf::from);

    // Support all major coding-agent PreToolUse / shell-hook JSON shapes:
    // - Native Antigravity: { "toolCall": { "name": "run_command", "args": { "CommandLine": "..." } } }
    // - Agent Plugins 1.1.0 / Antigravity portable: { "tool_input": { "CommandLine": "..." } }
    // - Claude Code: { "tool_name": "Bash", "tool_input": { "command": "..." } }
    // - Cursor beforeShellExecution: { "command": "..." }
    // - Generic hook wrapper: { "input": { "command": "..." } }
    let command = [
        val.pointer("/toolCall/args/CommandLine")
            .and_then(Value::as_str),
        val.pointer("/toolCall/args/command")
            .and_then(Value::as_str),
        val.pointer("/tool_input/CommandLine")
            .and_then(Value::as_str),
        val.pointer("/tool_input/command").and_then(Value::as_str),
        val.pointer("/toolInput/CommandLine")
            .and_then(Value::as_str),
        val.pointer("/toolInput/command").and_then(Value::as_str),
        val.get("command").and_then(Value::as_str),
        val.pointer("/input/command").and_then(Value::as_str),
        val.pointer("/input/CommandLine").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    .map(ToString::to_string)
    .next();

    Ok(HookStdinPayload { command, cwd })
}

async fn cmd_wrap(
    sub_args: &[String],
    after_dd: &[String],
    opts: EvalOptions,
    flags: &GlobalFlags,
) -> i32 {
    let cmd_args: Vec<String> = if !after_dd.is_empty() {
        after_dd.to_vec()
    } else {
        sub_args.to_vec()
    };

    let engine = match PolicyEngine::build(opts) {
        Ok(e) => e,
        Err(err) => {
            let env = Envelope::new(Status::Error, err);
            return emit_and_exit(&env, flags);
        }
    };

    let (env, code) = run_wrapped(&engine, &cmd_args, flags.quiet).await;
    if matches!(env.status, Status::Fail | Status::Error) {
        return emit_and_exit(&env, flags);
    }
    if flags.format == OutputFormat::Json {
        if let Ok(j) = env.to_json_pretty() {
            println!("{j}");
        }
    }
    code
}

async fn cmd_scan(args: &[String], opts: EvalOptions, flags: &GlobalFlags) -> i32 {
    let mut manifests_diff = false;
    let mut target_path: Option<PathBuf> = None;
    for a in args {
        match a.as_str() {
            "--manifests-diff" | "--staged" => manifests_diff = true,
            _ if !a.starts_with('-') => target_path = Some(PathBuf::from(a)),
            _ => {}
        }
    }

    let engine = match PolicyEngine::build(opts) {
        Ok(e) => e,
        Err(err) => {
            let env = Envelope::new(Status::Error, err);
            return emit_and_exit(&env, flags);
        }
    };

    let target = target_path.unwrap_or_else(|| engine.workspace.root.clone());
    let coords = if target.is_file() {
        scan_single_file(&target)
    } else {
        scan_directory(&target, manifests_diff)
    };

    let env = engine.evaluate_coords(&coords).await;
    emit_and_exit(&env, flags)
}

async fn cmd_cache(args: &[String], opts: EvalOptions, flags: &GlobalFlags) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let cache_dir = opts
        .cache_dir
        .clone()
        .unwrap_or_else(MetadataCache::default_cache_dir);

    match sub {
        "status" => {
            let override_path = cache_dir.join("corpus.bin");
            let corpus = match Corpus::load_default(Some(&override_path)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("pkgvouch cache error: {e}");
                    return 2;
                }
            };
            let st = corpus.stats();
            let cache_stats = MetadataCache::open_in_dir(&cache_dir)
                .ok()
                .map(|c| c.stats());
            if flags.format == OutputFormat::Json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "corpus": {
                            "built_at": st.built_at,
                            "source": st.source,
                            "sha256_prefix": st.sha256_prefix,
                            "top_pypi": st.top_pypi,
                            "top_npm": st.top_npm,
                            "top_cargo": st.top_cargo,
                            "top_go": st.top_go,
                            "mal_total": st.mal_total,
                            "slop_total": st.slop_total
                        },
                        "cache": cache_stats
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "corpus: source={} built_at={} sha256={}...",
                    st.source, st.built_at, st.sha256_prefix
                );
                println!(
                    "records: top(pypi={}, npm={}, cargo={}, go={}) mal={} slopsquat={}",
                    st.top_pypi, st.top_npm, st.top_cargo, st.top_go, st.mal_total, st.slop_total
                );
                if let Some(cs) = cache_stats {
                    println!("sqlite: {} ({} entries)", cs.db_path, cs.entries);
                }
            }
            0
        }
        "sync" => {
            let mut url = DEFAULT_CORPUS_SYNC_URL.to_string();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--url" {
                    i += 1;
                    if let Some(v) = args.get(i) {
                        url = v.clone();
                    }
                }
                i += 1;
            }
            let client =
                match RegistryClient::new(opts.endpoints, opts.timeout_ms.unwrap_or(15_000)) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("pkgvouch cache sync failed: {e}");
                        return 2;
                    }
                };
            let bytes = match client.fetch_archive_bytes(&url, 16 * 1024 * 1024).await {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("pkgvouch cache sync download failed: {e}");
                    return 2;
                }
            };
            let verified = match Corpus::from_bytes(&bytes, url.clone()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("pkgvouch cache sync integrity check failed: {e}");
                    return 2;
                }
            };
            if let Err(e) = fs::create_dir_all(&cache_dir) {
                eprintln!("pkgvouch cache dir error: {e}");
                return 2;
            }
            let dest = cache_dir.join("corpus.bin");
            let tmp = cache_dir.join("corpus.bin.tmp");
            if let Err(e) = fs::write(&tmp, &bytes).and_then(|_| fs::rename(&tmp, &dest)) {
                eprintln!("pkgvouch cache write error: {e}");
                return 2;
            }
            let st = verified.stats();
            println!(
                "Synced verified corpus (sha256={}..., built_at={}, top={}, mal={}, slop={}) -> {}",
                st.sha256_prefix,
                st.built_at,
                st.top_pypi + st.top_npm + st.top_cargo + st.top_go,
                st.mal_total,
                st.slop_total,
                dest.display()
            );
            0
        }
        _ => fail_arg(&format!("unknown cache subcommand: {sub}"), flags),
    }
}

fn detect_agent_hook_posture(workspace_root: &Path) -> Value {
    let home = std::env::var("HOME").ok().map(PathBuf::from);
    let file_mentions_pkgvouch = |p: &Path| -> bool {
        fs::read_to_string(p)
            .map(|s| s.contains("pkgvouch"))
            .unwrap_or(false)
    };

    let claude = file_mentions_pkgvouch(&workspace_root.join(".claude/settings.json"))
        || file_mentions_pkgvouch(&workspace_root.join(".claude/settings.local.json"))
        || home
            .as_ref()
            .map(|h| file_mentions_pkgvouch(&h.join(".claude/settings.json")))
            .unwrap_or(false);

    let antigravity = file_mentions_pkgvouch(&workspace_root.join(".agents/hooks.json"))
        || workspace_root.join(".agents/plugins/pkgvouch").is_dir()
        || home
            .as_ref()
            .map(|h| {
                file_mentions_pkgvouch(&h.join(".gemini/config/hooks.json"))
                    || h.join(".gemini/config/plugins/pkgvouch").is_dir()
            })
            .unwrap_or(false);

    let cursor = file_mentions_pkgvouch(&workspace_root.join(".cursor/hooks.json"))
        || home
            .as_ref()
            .map(|h| file_mentions_pkgvouch(&h.join(".cursor/hooks.json")))
            .unwrap_or(false);

    let policy_file = workspace_root.join(".pkgvouch.toml").is_file()
        || workspace_root.join("pkgvouch.toml").is_file();

    json!({
        "claude_code_hook": claude,
        "antigravity_hook": antigravity,
        "cursor_hook": cursor,
        "policy_file": policy_file
    })
}

fn cmd_doctor(opts: EvalOptions, flags: &GlobalFlags) -> i32 {
    let engine = match PolicyEngine::build(opts) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("pkgvouch doctor error: {err}");
            return 2;
        }
    };
    let st = engine.corpus.stats();
    let cache_stats = MetadataCache::open_in_dir(&engine.cache_dir)
        .ok()
        .map(|c| c.stats());
    let posture = detect_agent_hook_posture(&engine.workspace.root);

    if flags.format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "tool": "pkgvouch",
                "version": VERSION,
                "policy": engine.config,
                "workspace_root": engine.workspace.root.display().to_string(),
                "workspace_members": {
                    "npm": engine.workspace.npm_packages.len(),
                    "pypi": engine.workspace.pypi_packages.len(),
                    "cargo": engine.workspace.cargo_packages.len(),
                    "go": engine.workspace.go_modules.len()
                },
                "agent_posture": posture,
                "corpus": {
                    "built_at": st.built_at,
                    "source": st.source,
                    "sha256_prefix": st.sha256_prefix,
                    "top_total": st.top_pypi + st.top_npm + st.top_cargo + st.top_go,
                    "mal_total": st.mal_total,
                    "slop_total": st.slop_total
                },
                "cache": cache_stats
            }))
            .unwrap_or_default()
        );
        return 0;
    }

    println!("pkgvouch {VERSION} doctor");
    println!("  workspace : {}", engine.workspace.root.display());
    println!(
        "  members   : npm={} pypi={} cargo={} go={}",
        engine.workspace.npm_packages.len(),
        engine.workspace.pypi_packages.len(),
        engine.workspace.cargo_packages.len(),
        engine.workspace.go_modules.len()
    );
    println!(
        "  policy    : mode={} min_age={}h offline={} timeout={}ms",
        engine.config.mode.as_str(),
        engine.config.effective_min_age_hours(),
        engine.config.offline,
        engine.config.timeout_ms
    );
    println!(
        "  corpus    : {} (built {}, sha256 {}..., top={}, mal={}, slop={})",
        st.source,
        st.built_at,
        st.sha256_prefix,
        st.top_pypi + st.top_npm + st.top_cargo + st.top_go,
        st.mal_total,
        st.slop_total
    );
    if let Some(cs) = cache_stats {
        println!(
            "  cache     : {} ({} cached entries)",
            cs.db_path, cs.entries
        );
    }
    let yn = |b: bool| if b { "active" } else { "not configured" };
    println!(
        "  hooks     : claude-code={} antigravity={} cursor={}",
        yn(posture["claude_code_hook"].as_bool().unwrap_or(false)),
        yn(posture["antigravity_hook"].as_bool().unwrap_or(false)),
        yn(posture["cursor_hook"].as_bool().unwrap_or(false))
    );
    let _ = Path::new(".");
    0
}

fn emit_and_exit(env: &Envelope, flags: &GlobalFlags) -> i32 {
    let code = exit_code(env.status, flags.hook_mode);

    match flags.format {
        OutputFormat::Json => {
            if let Ok(j) = env.to_json_pretty() {
                println!("{j}");
            }
        }
        OutputFormat::Sarif => {
            if let Ok(s) = to_sarif_json(env) {
                println!("{s}");
            }
        }
        OutputFormat::Cursor => {
            if matches!(env.status, Status::Fail | Status::Error) {
                let msg = env.format_hook_stderr();
                println!(
                    "{}",
                    json!({
                        "permission": "deny",
                        "user_message": env.summary,
                        "agent_message": msg
                    })
                );
            } else {
                println!("{}", json!({ "permission": "allow" }));
            }
        }
        OutputFormat::Antigravity => {
            // Antigravity and Agent Plugins 1.1.0 PreToolUse hooks treat non-zero
            // exits as execution failures (fail-open). Safety gates must exit 0
            // and emit `{"decision": "deny", "reason": "..."}` on stdout.
            if matches!(env.status, Status::Fail | Status::Error) {
                let msg = env.format_hook_stderr();
                println!(
                    "{}",
                    json!({
                        "decision": "deny",
                        "reason": msg.trim_end()
                    })
                );
            } else {
                println!("{}", json!({ "decision": "allow" }));
            }
            return 0;
        }
        OutputFormat::Claude => {
            if matches!(env.status, Status::Fail | Status::Error) {
                eprint!("{}", env.format_hook_stderr());
            }
        }
        OutputFormat::Text => {
            if flags.hook_mode {
                if matches!(env.status, Status::Fail | Status::Error) {
                    eprint!("{}", env.format_hook_stderr());
                }
            } else if !flags.quiet {
                println!("[pkgvouch] {}", env.summary);
                for pkg in &env.packages {
                    let dec = match pkg.decision {
                        PackageDecision::Allow => "ALLOW",
                        PackageDecision::Warn => "WARN ",
                        PackageDecision::Block => "BLOCK",
                    };
                    let age = pkg
                        .signals
                        .age_hours
                        .map(|h| format!("{}d", h / 24))
                        .unwrap_or_else(|| "-".to_string());
                    let prov = if pkg.signals.provenance_verified {
                        "prov:ok"
                    } else if pkg.signals.workspace_local {
                        "workspace"
                    } else if pkg.signals.private_registry {
                        "private"
                    } else {
                        "prov:none"
                    };
                    println!(
                        "  {dec} {:<6} {:<20} {:<8} age={:<5} {:<9} risk={}",
                        pkg.ecosystem,
                        pkg.name,
                        pkg.version_spec,
                        age,
                        prov,
                        pkg.signals.install_script_risk
                    );
                }
                for f in &env.findings {
                    eprintln!("  ! [{}] {}", f.id, f.title);
                    if let Some(ref rem) = f.remediation {
                        eprintln!("    remediation: {rem}");
                    }
                }
            }
        }
    }

    code
}

fn fail_arg(msg: &str, flags: &GlobalFlags) -> i32 {
    if flags.format == OutputFormat::Antigravity {
        println!(
            "{}",
            json!({
                "decision": "deny",
                "reason": format!("BLOCKED [pkgvouch]: invalid hook invocation ({msg})")
            })
        );
        return 0;
    }
    eprintln!("pkgvouch: {msg}");
    2
}

fn print_usage() {
    println!(
        "pkgvouch {VERSION} - polyglot pre-install package integrity and slopsquatting firewall\n\
         \n\
         USAGE:\n\
           pkgvouch [FLAGS] <COMMAND> [ARGS]\n\
         \n\
         COMMANDS:\n\
           check <eco:pkg[@ver]>...       Verify explicit package coordinates (npm, pypi, cargo, go)\n\
           exec-check [--cmd <CMD>]       Inspect a shell command or PreToolUse hook JSON on stdin\n\
           wrap -- <CMD...>               Verify package targets before executing native package manager\n\
           scan [PATH] [--manifests-diff] Audit lockfiles, manifests, or git-diffed dependency additions\n\
           cache <status|sync>            Inspect or refresh the SHA-256 verified offline corpus\n\
           doctor                         Show active policy, workspace graph, registries, and cache\n\
           mcp                            Start stdio JSON-RPC 2.0 MCP server\n\
           version                        Print version\n\
         \n\
         FLAGS:\n\
           --policy <strict|balanced|audit>   Policy profile (default: balanced)\n\
           --hook-mode                        Fail closed with exit code 2 on Fail or Error\n\
           --format <text|json|sarif|claude|cursor|antigravity>\n\
           --json | --sarif | --quiet | --offline\n\
           --timeout-ms <MS>                  Per-request network budget (default: 4000)\n\
           --cwd <DIR> | --cache-dir <DIR>"
    );
}
