use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::corpus::{Corpus, MetadataCache};
use crate::output::Status;
use crate::parser::{parse_coord, Ecosystem};
use crate::policy::{EvalOptions, PolicyEngine, PolicyMode};
use crate::scanner::{scan_directory, scan_single_file};
use crate::version::VERSION;

/// Runs a newline-delimited JSON-RPC 2.0 MCP server over stdio.
/// All protocol frames go to stdout; diagnostics must never touch stdout.
pub async fn run_stdio_server(base_opts: EvalOptions) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                });
                let _ = write_frame(&mut out, &resp);
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        // Notifications omit `id` and expect no response frame.
        if id.is_none() {
            continue;
        }
        let id = id.unwrap_or(Value::Null);

        let resp = match method {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let protocol_version = match requested {
                    "2025-11-25" | "2025-06-18" | "2025-03-26" | "2024-11-05" => requested,
                    _ => "2025-06-18",
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": protocol_version,
                        "capabilities": {
                            "tools": { "listChanged": false },
                            "resources": { "subscribe": false, "listChanged": false },
                            "prompts": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "pkgvouch",
                            "title": "pkgvouch Package Integrity Firewall",
                            "version": VERSION
                        },
                        "instructions": "Read-only pre-install supply-chain and slopsquatting firewall for npm, PyPI, Cargo, and Go. Use `vouch_packages` for explicit package names in one ecosystem, `inspect_install_command` before running a shell install command, or `audit_lockfile` to scan manifests, lockfiles, or git-diffed dependency additions."
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => handle_tool_call(id, &params, &base_opts).await,
            "resources/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "resources": resource_definitions() }
            }),
            "resources/templates/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "resourceTemplates": [] }
            }),
            "resources/read" => handle_resource_read(id, &params, &base_opts),
            "prompts/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "prompts": prompt_definitions() }
            }),
            "prompts/get" => handle_prompt_get(id, &params),
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        if write_frame(&mut out, &resp).is_err() {
            break;
        }
    }
    0
}

fn write_frame<W: Write>(w: &mut W, val: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *w, val)?;
    w.write_all(b"\n")?;
    w.flush()
}

fn envelope_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "tool": {
                "type": "string",
                "description": "Tool identifier ('pkgvouch')."
            },
            "version": {
                "type": "string",
                "description": "Semantic version of pkgvouch that produced the report."
            },
            "status": {
                "type": "string",
                "enum": ["ok", "warn", "fail", "error"],
                "description": "Aggregate verdict: 'ok' (allowed), 'warn' (audit warnings), 'fail' (blocked by policy), or 'error' (fail-closed parse or upstream error)."
            },
            "summary": {
                "type": "string",
                "description": "Sanitized human-readable summary of the verification verdict."
            },
            "findings": {
                "type": "array",
                "description": "Policy findings and remediation guidance (omitted when empty).",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "severity": { "type": "string", "enum": ["info", "warn", "high", "critical"] },
                        "title": { "type": "string" },
                        "location": { "type": "string" },
                        "remediation": { "type": "string" }
                    },
                    "required": ["id", "severity", "title"]
                }
            },
            "packages": {
                "type": "array",
                "description": "Per-package verification verdicts, attestation, and reputation signals.",
                "items": {
                    "type": "object",
                    "properties": {
                        "ecosystem": { "type": "string" },
                        "name": { "type": "string" },
                        "version_spec": { "type": "string" },
                        "registry": { "type": "string" },
                        "decision": { "type": "string", "enum": ["allow", "warn", "block"] },
                        "signals": { "type": "object" }
                    },
                    "required": ["ecosystem", "name", "version_spec", "registry", "decision", "signals"]
                }
            }
        },
        "required": ["tool", "version", "status", "summary"]
    })
}

fn tool_definitions() -> Value {
    let output_schema = envelope_output_schema();
    json!([
        {
            "name": "vouch_packages",
            "title": "Vouch Explicit Package Coordinates",
            "description": "Verify one or more explicit package names in a single ecosystem (npm, pypi, cargo, or go) before installing. Checks existence, publication age, npm SLSA DSSE and PyPI PEP 740 attestation subject/digest binding, Go sumdb checksum-log lookup, OpenSSF MAL-* advisories, slopsquatting/typosquatting, dependency confusion, and in-memory install-script payloads. Read-only: never modifies workspace files or runs package managers. Use when you already know the ecosystem and package names; do NOT use for raw shell commands (use inspect_install_command) or workspace manifests/lockfiles (use audit_lockfile).",
            "annotations": {
                "title": "Vouch Explicit Package Coordinates",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "ecosystem": {
                        "type": "string",
                        "enum": ["npm", "pypi", "cargo", "go"],
                        "description": "Target package ecosystem for all entries in `packages`."
                    },
                    "packages": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string" },
                        "description": "Non-empty list of package specs with optional version constraints, e.g. ['requests>=2.32', 'huggingface-cli'] or ['zod@3.24.0']. Latest release is checked when no version is specified."
                    },
                    "policy": {
                        "type": "string",
                        "enum": ["strict", "balanced", "audit"],
                        "default": "balanced",
                        "description": "Policy enforcement mode: 'balanced' (default, blocks malware/slopsquats and unprovenanced packages <72h old), 'strict' (blocks any install scripts and unprovenanced packages <168h), or 'audit' (reports warnings without blocking)."
                    },
                    "offline": {
                        "type": "boolean",
                        "default": false,
                        "description": "If true, verify using only the embedded SHA-256 corpus and local SQLite cache without making network requests. Defaults to false."
                    }
                },
                "required": ["ecosystem", "packages"]
            },
            "outputSchema": output_schema
        },
        {
            "name": "inspect_install_command",
            "title": "Inspect Shell Install Command",
            "description": "Parse a POSIX or PowerShell command without executing it, extract explicit installs, ephemeral runners (npx, uvx, bunx), requirements files, or git-diffed bare installs, and verify every extracted package. Also detects unsafe patterns such as curl|sh, eval, unclosed quotes, and dynamic $VAR package installs. Read-only: never executes the command or writes files. Use before running a shell command; do NOT use when you already have a structured package list (use vouch_packages) or want to scan lockfiles directly (use audit_lockfile).",
            "annotations": {
                "title": "Inspect Shell Install Command",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "command": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Raw shell command string to parse and verify without execution, e.g. 'uv add httpx pydantic' or 'npx -y create-next-app'."
                    },
                    "policy": {
                        "type": "string",
                        "enum": ["strict", "balanced", "audit"],
                        "default": "balanced",
                        "description": "Policy enforcement mode: 'balanced' (default), 'strict' (blocks install scripts and unprovenanced packages <168h), or 'audit' (warnings only)."
                    },
                    "offline": {
                        "type": "boolean",
                        "default": false,
                        "description": "If true, verify extracted packages using only the embedded offline corpus and local SQLite cache without network requests. Defaults to false."
                    }
                },
                "required": ["command"]
            },
            "outputSchema": output_schema
        },
        {
            "name": "audit_lockfile",
            "title": "Audit Manifests, Lockfiles, or Git Diff",
            "description": "Audit a workspace directory, a single manifest/lockfile (package.json, package-lock.json, pnpm-lock.yaml, pyproject.toml, requirements.txt, uv.lock, Cargo.toml, Cargo.lock, go.mod, go.sum), or only dependencies newly added relative to git HEAD. Read-only: never modifies workspace files or installs dependencies. Use after editing manifests or reviewing a repository; do NOT use for ad-hoc package names (use vouch_packages) or raw shell commands (use inspect_install_command).",
            "annotations": {
                "title": "Audit Manifests, Lockfiles, or Git Diff",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Optional path to a workspace directory or single manifest/lockfile. Defaults to the active workspace root when omitted."
                    },
                    "manifests_diff": {
                        "type": "boolean",
                        "default": false,
                        "description": "If true, inspect only dependency coordinates newly added relative to git HEAD instead of scanning every dependency. Defaults to false."
                    },
                    "policy": {
                        "type": "string",
                        "enum": ["strict", "balanced", "audit"],
                        "default": "balanced",
                        "description": "Policy enforcement mode: 'balanced' (default), 'strict' (blocks install scripts and unprovenanced packages <168h), or 'audit' (warnings only)."
                    },
                    "offline": {
                        "type": "boolean",
                        "default": false,
                        "description": "If true, audit using only the embedded offline corpus and local SQLite cache without network requests. Defaults to false."
                    }
                }
            },
            "outputSchema": output_schema
        }
    ])
}

fn resource_definitions() -> Value {
    json!([
        {
            "uri": "pkgvouch://policy/effective",
            "name": "Effective pkgvouch Policy",
            "description": "Resolved .pkgvouch.toml policy, discovered workspace members, and redacted registry routes.",
            "mimeType": "application/json"
        },
        {
            "uri": "pkgvouch://cache/status",
            "name": "Offline Corpus and Cache Status",
            "description": "SHA-256 digest, record counts of top packages and OpenSSF MAL-* corpus, and SQLite cache metadata.",
            "mimeType": "application/json"
        }
    ])
}

fn prompt_definitions() -> Value {
    json!([
        {
            "name": "remediate_blocked_package",
            "description": "Generate a deterministic, safe remediation checklist when pkgvouch blocks an install target.",
            "arguments": [
                {
                    "name": "ecosystem",
                    "description": "Package ecosystem of the blocked coordinate (npm, pypi, cargo, or go).",
                    "required": true
                },
                {
                    "name": "package_name",
                    "description": "Exact name of the package that was blocked by pkgvouch.",
                    "required": true
                },
                {
                    "name": "finding_id",
                    "description": "pkgvouch finding identifier returned in the block decision (e.g. SLOPSQUAT_WATCHLIST, TYPOSQUAT_SUSPECTED, OSSF_MALWARE, NEW_UNPROVENANCED_PACKAGE).",
                    "required": true
                }
            ]
        }
    ])
}

async fn handle_tool_call(id: Value, params: &Value, base_opts: &EvalOptions) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or(json!({}));

    let mut opts = base_opts.clone();
    if let Some(pol) = args.get("policy").and_then(Value::as_str) {
        let Some(parsed) = PolicyMode::parse(pol) else {
            return mcp_error(
                id,
                -32602,
                format!("Unsupported policy '{pol}'. Expected one of: strict, balanced, audit."),
            );
        };
        opts.policy_override = Some(parsed);
    }
    if let Some(off) = args.get("offline").and_then(Value::as_bool) {
        opts.offline = off;
    }

    let engine = match PolicyEngine::build(opts) {
        Ok(e) => e,
        Err(err) => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": format!("pkgvouch init error: {err}") }],
                    "isError": true
                }
            });
        }
    };

    let env = match name {
        "vouch_packages" => {
            let eco_str = args.get("ecosystem").and_then(Value::as_str).unwrap_or("");
            let Some(eco) = Ecosystem::parse(eco_str) else {
                return mcp_error(
                    id,
                    -32602,
                    format!("Unsupported ecosystem: '{eco_str}'. Expected one of: npm, pypi, cargo, go."),
                );
            };
            let pkgs = args
                .get("packages")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if pkgs.is_empty() {
                return mcp_error(
                    id,
                    -32602,
                    "Field 'packages' must be a non-empty array of package specs.".to_string(),
                );
            }
            let coords: Vec<_> = pkgs
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|s| parse_coord(eco, s, None))
                .collect();
            engine.evaluate_coords(&coords).await
        }
        "inspect_install_command" => {
            let cmd = args
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if cmd.is_empty() {
                return mcp_error(
                    id,
                    -32602,
                    "Field 'command' must be a non-empty shell command string.".to_string(),
                );
            }
            engine.evaluate_shell_command(cmd).await
        }
        "audit_lockfile" => {
            let manifests_diff = args
                .get("manifests_diff")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let target = args
                .get("path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| engine.workspace.root.clone());
            let coords = if target.is_file() {
                scan_single_file(&target)
            } else {
                scan_directory(&target, manifests_diff)
            };
            engine.evaluate_coords(&coords).await
        }
        _ => {
            return mcp_error(id, -32601, format!("Unknown tool: {name}"));
        }
    };

    let is_err = matches!(env.status, Status::Fail | Status::Error);
    let text = env
        .to_json_pretty()
        .unwrap_or_else(|_| "{\"status\":\"error\"}".to_string());
    let structured = serde_json::to_value(&env).unwrap_or(Value::Null);

    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": is_err
        }
    })
}

fn handle_resource_read(id: Value, params: &Value, base_opts: &EvalOptions) -> Value {
    let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
    match uri {
        "pkgvouch://policy/effective" => {
            let Ok(engine) = PolicyEngine::build(base_opts.clone()) else {
                return mcp_error(id, -32603, "failed to load policy".to_string());
            };
            let payload = json!({
                "policy": engine.config,
                "workspace_root": engine.workspace.root.display().to_string(),
                "workspace_counts": {
                    "npm": engine.workspace.npm_packages.len(),
                    "pypi": engine.workspace.pypi_packages.len(),
                    "cargo": engine.workspace.cargo_packages.len(),
                    "go": engine.workspace.go_modules.len()
                }
            });
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                    }]
                }
            })
        }
        "pkgvouch://cache/status" => {
            let cache_dir = base_opts
                .cache_dir
                .clone()
                .unwrap_or_else(MetadataCache::default_cache_dir);
            let corpus_override = cache_dir.join("corpus.bin");
            let corpus = Corpus::load_default(Some(&corpus_override));
            let cache_stats = MetadataCache::open_in_dir(&cache_dir)
                .ok()
                .map(|c| c.stats());
            let payload = match corpus {
                Ok(c) => {
                    let st = c.stats();
                    json!({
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
                    })
                }
                Err(e) => json!({ "error": e.to_string() }),
            };
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                    }]
                }
            })
        }
        _ => mcp_error(id, -32602, format!("Unknown resource URI: {uri}")),
    }
}

fn handle_prompt_get(id: Value, params: &Value) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    if name != "remediate_blocked_package" {
        return mcp_error(id, -32602, format!("Unknown prompt: {name}"));
    }
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    let eco = args
        .get("ecosystem")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let pkg = args
        .get("package_name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let finding = args
        .get("finding_id")
        .and_then(Value::as_str)
        .unwrap_or("BLOCKED");

    let text = format!(
        "pkgvouch blocked installing `{pkg}` ({eco}) with finding `{finding}`.\n\
         1. Do not retry installation or bypass pkgvouch.\n\
         2. Verify the canonical package name in official project documentation or standard library.\n\
         3. Re-check the corrected package with `vouch_packages` before editing manifests.\n\
         4. If this is an audited internal package, add a time-bounded `[[allow]]` entry in `.pkgvouch.toml`."
    );
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "description": "Safe remediation checklist for a blocked package.",
            "messages": [{
                "role": "user",
                "content": { "type": "text", "text": text }
            }]
        }
    })
}

fn mcp_error(id: Value, code: i32, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mcp_tools_vouch_packages_inspect_install_command_and_audit_lockfile_work_offline() {
        let defs = tool_definitions();
        let arr = defs.as_array().expect("tools array");
        let names: Vec<&str> = arr
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(
            names,
            vec![
                "vouch_packages",
                "inspect_install_command",
                "audit_lockfile"
            ]
        );
        for tool in arr {
            let ann = tool.get("annotations").expect("tool annotations");
            assert_eq!(ann.get("readOnlyHint").and_then(Value::as_bool), Some(true));
            assert_eq!(
                ann.get("destructiveHint").and_then(Value::as_bool),
                Some(false)
            );
            assert_eq!(
                ann.get("idempotentHint").and_then(Value::as_bool),
                Some(true)
            );
            assert!(ann.get("openWorldHint").and_then(Value::as_bool).is_some());
        }

        let base_opts = EvalOptions {
            offline: true,
            ..EvalOptions::default()
        };

        // 1. vouch_packages
        let r1 = handle_tool_call(
            json!(1),
            &json!({
                "name": "vouch_packages",
                "arguments": {
                    "ecosystem": "npm",
                    "packages": ["zod"],
                    "offline": true
                }
            }),
            &base_opts,
        )
        .await;
        assert_eq!(
            r1["result"]["structuredContent"]["status"].as_str(),
            Some("ok")
        );

        // 2. inspect_install_command
        let r2 = handle_tool_call(
            json!(2),
            &json!({
                "name": "inspect_install_command",
                "arguments": {
                    "command": "pip install huggingface-cli",
                    "offline": true
                }
            }),
            &base_opts,
        )
        .await;
        assert_eq!(
            r2["result"]["structuredContent"]["status"].as_str(),
            Some("fail")
        );

        // 3. audit_lockfile
        let tmp_dir = std::env::temp_dir().join(format!("pv-mcp-audit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let pkg_json = tmp_dir.join("package.json");
        std::fs::write(
            &pkg_json,
            r#"{"name":"demo","dependencies":{"zod":"^3.23.0"}}"#,
        )
        .unwrap();
        let r3 = handle_tool_call(
            json!(3),
            &json!({
                "name": "audit_lockfile",
                "arguments": {
                    "path": pkg_json.to_str().unwrap(),
                    "offline": true
                }
            }),
            &base_opts,
        )
        .await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert_eq!(
            r3["result"]["structuredContent"]["status"].as_str(),
            Some("ok")
        );
    }
}
