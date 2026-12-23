use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::archive::{
    inspect_archive_bytes, inspect_inline_npm_scripts, ArchiveInspection, ScriptRisk,
    MAX_ARCHIVE_BYTES,
};
use crate::corpus::{now_epoch_secs, CachedPackageMeta, Corpus, MetadataCache};
use crate::output::{
    redact_url_credentials, sanitize_identifier, Envelope, Finding, PackageDecision, PackageReport,
    PackageSignals, Severity, Status,
};
use crate::parser::{parse_command, PackageCoord, ShellHazard, SourceKind};
use crate::policy::{PolicyConfig, PolicyMode};
use crate::registry::{RegistryClient, RegistryEndpoints, RegistryMetadata};
use crate::workspace::{
    extract_diffed_manifest_packages, extract_requirements_registry_overrides,
    parse_requirements_file, RegistryConfig, WorkspaceGraph,
};

#[derive(Debug, Clone)]
pub struct EvalOptions {
    pub workspace_dir: PathBuf,
    pub policy_override: Option<PolicyMode>,
    pub offline: bool,
    pub timeout_ms: Option<u64>,
    pub cache_dir: Option<PathBuf>,
    pub endpoints: RegistryEndpoints,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            workspace_dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            policy_override: None,
            offline: false,
            timeout_ms: None,
            cache_dir: None,
            endpoints: RegistryEndpoints::from_env(),
        }
    }
}

pub struct PolicyEngine {
    pub config: PolicyConfig,
    pub workspace: WorkspaceGraph,
    pub registries: RegistryConfig,
    pub corpus: Arc<Corpus>,
    pub client: Arc<RegistryClient>,
    pub cache_dir: PathBuf,
}

impl PolicyEngine {
    pub fn build(opts: EvalOptions) -> Result<Self, String> {
        let workspace = WorkspaceGraph::discover(&opts.workspace_dir);
        let mut config = PolicyConfig::load(&workspace.root);
        if let Some(mode) = opts.policy_override {
            config.apply_mode_override(mode);
        }
        if opts.offline {
            config.offline = true;
        }
        if let Some(ms) = opts.timeout_ms {
            config.timeout_ms = ms;
        }

        let cache_dir = opts
            .cache_dir
            .unwrap_or_else(MetadataCache::default_cache_dir);
        let corpus_override = cache_dir.join("corpus.bin");
        let corpus = Corpus::load_default(Some(&corpus_override)).map_err(|e| e.to_string())?;
        let registries = RegistryConfig::load(&workspace.root);
        let client =
            RegistryClient::new(opts.endpoints, config.timeout_ms).map_err(|e| e.to_string())?;

        Ok(Self {
            config,
            workspace,
            registries,
            corpus: Arc::new(corpus),
            client: Arc::new(client),
            cache_dir,
        })
    }

    /// Evaluates a raw shell command string without executing or evaluating it.
    pub async fn evaluate_shell_command(&self, raw_cmd: &str) -> Envelope {
        let outcome = parse_command(raw_cmd);
        if !outcome.has_install_activity() {
            return Envelope::new(
                Status::Ok,
                "No package installation or supply-chain activity detected.",
            );
        }

        let mut findings = Vec::new();
        for hazard in &outcome.hazards {
            let (id, sev, title, rem) = match hazard {
                ShellHazard::UnverifiedRemoteExec(detail) => (
                    "UNVERIFIED_REMOTE_EXEC",
                    Severity::Critical,
                    format!("Remote script piped into interpreter ({detail})"),
                    "Download, inspect, and verify checksums before executing remote scripts.",
                ),
                ShellHazard::DynamicExpansion(detail) => (
                    "DYNAMIC_PACKAGE_EXPANSION",
                    Severity::High,
                    format!("Unverifiable dynamic variable in package install ({detail})"),
                    "Pass literal package coordinates or run via `pkgvouch wrap -- <cmd>` after expansion.",
                ),
                ShellHazard::ObfuscatedEval(detail) => (
                    "OBFUSCATED_SHELL_EVAL",
                    Severity::Critical,
                    format!("Obfuscated or eval-based shell execution ({detail})"),
                    "Replace eval/command substitution with explicit package install commands.",
                ),
                ShellHazard::UnparsableShell(detail) => (
                    "UNPARSABLE_SHELL_COMMAND",
                    Severity::High,
                    format!("Shell command could not be safely parsed ({detail})"),
                    "Fix shell quoting or invoke package manager directly without malformed syntax.",
                ),
            };
            findings.push(Finding {
                id: id.to_string(),
                severity: sev,
                title,
                location: None,
                remediation: Some(rem.to_string()),
            });
        }

        let mut coords = outcome.packages;
        let mut custom_registries = outcome.custom_registries;

        // Expand `-r requirements.txt` / `-c constraints.txt` references safely.
        for req_file in &outcome.requirements_files {
            let p = Path::new(req_file);
            let full = if p.is_absolute() {
                p.to_path_buf()
            } else {
                self.workspace.root.join(p)
            };
            if full.is_file() {
                coords.extend(parse_requirements_file(&full));
                for reg_u in extract_requirements_registry_overrides(&full) {
                    if !custom_registries.contains(&reg_u) {
                        custom_registries.push(reg_u);
                    }
                }
            } else {
                findings.push(Finding {
                    id: "REQUIREMENTS_FILE_MISSING".to_string(),
                    severity: Severity::High,
                    title: format!(
                        "Referenced requirements file not found: {}",
                        sanitize_identifier(req_file)
                    ),
                    location: Some(sanitize_identifier(req_file)),
                    remediation: Some(
                        "Ensure the requirements file exists inside the workspace before installing."
                            .to_string(),
                    ),
                });
            }
        }

        for reg_url in &custom_registries {
            if !self.registries.is_configured_registry_url(reg_url)
                && !self.config.is_trusted_registry_url(reg_url)
            {
                let safe_reg = sanitize_identifier(&redact_url_credentials(reg_url));
                findings.push(Finding {
                    id: "UNTRUSTED_REGISTRY_OVERRIDE".to_string(),
                    severity: Severity::High,
                    title: format!(
                        "Command redirects package resolution to untrusted registry: {safe_reg}"
                    ),
                    location: Some(safe_reg),
                    remediation: Some(
                        "Use official public registries or declare internal mirrors in `.npmrc`, `pip.conf`, or `.pkgvouch.toml` (`trusted_registries`)."
                            .to_string(),
                    ),
                });
            }
        }

        // Defeat manifest-edit + bare-install bypass (`npm install`, `uv sync`, `cargo build`)
        // by inspecting git-diffed manifest additions in the workspace.
        if !outcome.bare_installs.is_empty() {
            let diffed =
                extract_diffed_manifest_packages(&self.workspace.root, &outcome.bare_installs);
            for (_, coord) in diffed {
                coords.push(coord);
            }
        }

        let mut env = self.evaluate_coords(&coords).await;
        if !findings.is_empty() {
            let mut combined = findings;
            combined.extend(env.findings);
            env.findings = combined;
            if self.config.mode == PolicyMode::Audit {
                if env.status == Status::Ok {
                    env.status = Status::Warn;
                }
            } else if env.status != Status::Error {
                env.status = Status::Fail;
            }
            env.summary = build_summary(&env.packages, &env.findings, self.config.mode);
        }
        env
    }

    /// Evaluates a list of parsed package coordinates with bounded concurrency.
    pub async fn evaluate_coords(&self, raw_coords: &[PackageCoord]) -> Envelope {
        if raw_coords.is_empty() {
            return Envelope::new(Status::Ok, "Verified 0 package targets.");
        }

        // Deduplicate by (ecosystem, normalized_name, version_spec, source_kind).
        let mut seen = HashSet::new();
        let mut coords = Vec::new();
        for c in raw_coords {
            let key = (
                c.ecosystem,
                c.normalized_name.clone(),
                c.version_spec.clone(),
            );
            if seen.insert(key) {
                coords.push(c.clone());
            }
        }

        type OsvBatchHandle =
            tokio::task::JoinHandle<Result<Vec<Vec<String>>, crate::registry::RegistryError>>;

        // Launch OSV batch lookup concurrently with per-package registry checks
        // so live cold verification pays max(OSV, registry) instead of their sum.
        let mut osv_task: Option<(Vec<usize>, OsvBatchHandle)> = None;
        if !self.config.offline {
            let cache_probe = MetadataCache::open_in_dir(&self.cache_dir).ok();
            let public_indices: Vec<usize> = coords
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    if c.source_kind != SourceKind::Registry
                        || self
                            .workspace
                            .is_local_workspace_package(c.ecosystem, &c.normalized_name)
                        || self.is_private_target(c)
                        || self
                            .corpus
                            .lookup_malicious(c.ecosystem, &c.normalized_name)
                            .is_some()
                        || self
                            .corpus
                            .lookup_slopsquat(c.ecosystem, &c.normalized_name)
                            .is_some()
                        || self
                            .corpus
                            .find_typosquat(c.ecosystem, &c.normalized_name)
                            .is_some()
                    {
                        return false;
                    }
                    if let Some(ref cp) = cache_probe {
                        let reg_url = redact_url_credentials(
                            self.client.endpoints.public_base_for(c.ecosystem),
                        );
                        if cp
                            .get(
                                c.ecosystem,
                                &c.normalized_name,
                                &c.version_spec,
                                &reg_url,
                                false,
                            )
                            .is_some()
                        {
                            return false;
                        }
                    }
                    true
                })
                .map(|(i, _)| i)
                .collect();

            if !public_indices.is_empty() {
                let batch_coords: Vec<PackageCoord> =
                    public_indices.iter().map(|&i| coords[i].clone()).collect();
                let client_for_osv = self.client.clone();
                let handle =
                    tokio::spawn(
                        async move { client_for_osv.query_osv_batch(&batch_coords).await },
                    );
                osv_task = Some((public_indices, handle));
            }
        }

        // Pre-fetch registry metadata concurrently while OSV is already in flight.
        let mut pre_meta: Vec<Option<Result<RegistryMetadata, crate::registry::RegistryError>>> =
            (0..coords.len()).map(|_| None).collect();
        if let Some((ref indices, _)) = osv_task {
            let sem = Arc::new(Semaphore::new(8));
            let mut reg_set = JoinSet::new();
            for &idx in indices {
                let permit = sem.clone().acquire_owned().await.expect("semaphore open");
                let client = self.client.clone();
                let coord = coords[idx].clone();
                let is_top = self
                    .corpus
                    .is_top_package(coord.ecosystem, &coord.normalized_name);
                reg_set.spawn(async move {
                    let _permit = permit;
                    let res = client.fetch_metadata_with_hint(&coord, None, is_top).await;
                    (idx, res)
                });
            }
            while let Some(joined) = reg_set.join_next().await {
                if let Ok((idx, res)) = joined {
                    pre_meta[idx] = Some(res);
                }
            }
        }

        let mut osv_map: Vec<Vec<String>> = vec![Vec::new(); coords.len()];
        let mut osv_error: Option<String> = None;
        if let Some((public_indices, handle)) = osv_task {
            match handle.await {
                Ok(Ok(results)) => {
                    for (pos, idx) in public_indices.into_iter().enumerate() {
                        if let Some(ids) = results.get(pos) {
                            osv_map[idx] = ids.clone();
                        }
                    }
                }
                Ok(Err(err)) => osv_error = Some(err.to_string()),
                Err(err) => osv_error = Some(err.to_string()),
            }
        }

        let sem = Arc::new(Semaphore::new(8));
        let mut join_set = JoinSet::new();
        for ((idx, coord), prefetched) in coords.into_iter().enumerate().zip(pre_meta) {
            let permit = sem.clone().acquire_owned().await.expect("semaphore open");
            let corpus = self.corpus.clone();
            let client = self.client.clone();
            let config = self.config.clone();
            let workspace = self.workspace.clone();
            let registries = self.registries.clone();
            let cache_dir = self.cache_dir.clone();
            let osv_ids = osv_map[idx].clone();
            let osv_err = osv_error.clone();

            join_set.spawn(async move {
                let _permit = permit;
                let res = evaluate_single(
                    &coord,
                    &config,
                    &workspace,
                    &registries,
                    &corpus,
                    &client,
                    &cache_dir,
                    osv_ids,
                    osv_err.as_deref(),
                    prefetched,
                )
                .await;
                (idx, res)
            });
        }

        let mut ordered: Vec<(usize, SingleOutcome)> = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(item) = res {
                ordered.push(item);
            }
        }
        ordered.sort_by_key(|(idx, _)| *idx);

        let mut packages = Vec::with_capacity(ordered.len());
        let mut findings = Vec::new();
        let mut any_error = false;
        let mut any_block = false;
        let mut any_warn = false;

        for (_, mut item) in ordered {
            if self.config.mode == PolicyMode::Audit
                && item.report.decision == PackageDecision::Block
            {
                item.report.decision = PackageDecision::Warn;
            }
            match item.report.decision {
                PackageDecision::Block => any_block = true,
                PackageDecision::Warn => any_warn = true,
                PackageDecision::Allow => {}
            }
            if item.is_error {
                any_error = true;
            }
            packages.push(item.report);
            findings.extend(item.findings);
        }

        let status = if any_error {
            Status::Error
        } else if any_block {
            Status::Fail
        } else if any_warn || !findings.is_empty() {
            Status::Warn
        } else {
            Status::Ok
        };

        let summary = build_summary(&packages, &findings, self.config.mode);
        let mut env = Envelope::new(status, summary);
        env.packages = packages;
        env.findings = findings;
        env
    }

    fn is_private_target(&self, coord: &PackageCoord) -> bool {
        let route = self.registries.resolve(coord.ecosystem, &coord.name);
        route.is_private || self.config.matches_private_scope(&coord.name)
    }
}

struct SingleOutcome {
    report: PackageReport,
    findings: Vec<Finding>,
    is_error: bool,
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_single(
    coord: &PackageCoord,
    config: &PolicyConfig,
    workspace: &WorkspaceGraph,
    registries: &RegistryConfig,
    corpus: &Corpus,
    client: &RegistryClient,
    cache_dir: &Path,
    osv_ids: Vec<String>,
    osv_err: Option<&str>,
    prefetched_meta: Option<Result<RegistryMetadata, crate::registry::RegistryError>>,
) -> SingleOutcome {
    let safe_name = sanitize_identifier(&coord.name);
    let safe_ver = sanitize_identifier(&coord.version_spec);
    let eco_str = coord.ecosystem.as_str().to_string();
    let route = registries.resolve(coord.ecosystem, &coord.name);
    let registry_display = if route.is_private {
        redact_url_credentials(&route.registry_url)
    } else {
        redact_url_credentials(client.endpoints.public_base_for(coord.ecosystem))
    };

    let mut signals = PackageSignals {
        install_script_risk: "none".to_string(),
        ..Default::default()
    };
    let mut findings = Vec::new();

    // 1. Local path or monorepo workspace member -> immediate allow (0% FP).
    if coord.source_kind == SourceKind::LocalPath
        || workspace.is_local_workspace_package(coord.ecosystem, &coord.normalized_name)
    {
        signals.exists = true;
        signals.workspace_local = true;
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: "workspace:local".to_string(),
                decision: PackageDecision::Allow,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 2. Unpinned Git URLs or direct HTTP archive URLs bypass registry provenance
    // unless pointing to a trusted internal registry host configured for the workspace.
    if matches!(
        coord.source_kind,
        SourceKind::GitUrl | SourceKind::DirectUrl
    ) {
        let trusted_host = coord.source_kind == SourceKind::DirectUrl
            && (registries.is_configured_registry_url(&coord.name)
                || config.is_trusted_registry_url(&coord.name));
        if trusted_host
            || config
                .is_allowlisted(coord.ecosystem, &coord.normalized_name)
                .is_some()
        {
            signals.exists = true;
            signals.private_registry = trusted_host;
            return SingleOutcome {
                report: PackageReport {
                    ecosystem: eco_str,
                    name: sanitize_identifier(&redact_url_credentials(&coord.name)),
                    version_spec: safe_ver,
                    registry: if trusted_host {
                        sanitize_identifier(&redact_url_credentials(&coord.name))
                    } else {
                        "direct-url".to_string()
                    },
                    decision: PackageDecision::Allow,
                    signals,
                },
                findings,
                is_error: false,
            };
        }
        let safe_target = sanitize_identifier(&redact_url_credentials(&coord.name));
        findings.push(Finding {
            id: "UNPINNED_REMOTE_SOURCE".to_string(),
            severity: Severity::High,
            title: format!("Direct or unpinned remote package URL blocked: {safe_target}"),
            location: Some(format!("{eco_str}:{safe_target}")),
            remediation: Some(
                "Install from a verified package registry or add a time-bounded allow rule / trusted_registries entry in .pkgvouch.toml."
                    .to_string(),
            ),
        });
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_target,
                version_spec: safe_ver,
                registry: "direct-url".to_string(),
                decision: PackageDecision::Block,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 3. Private registry / enterprise scope handling + Dependency Confusion check.
    let is_private = route.is_private || config.matches_private_scope(&coord.name);
    if is_private {
        signals.private_registry = true;
        signals.exists = true;

        if !config.offline && route.check_dependency_confusion {
            if let Ok(true) = client.exists_on_public(coord).await {
                signals.dependency_confusion = true;
                findings.push(Finding {
                    id: "DEPENDENCY_CONFUSION".to_string(),
                    severity: Severity::Critical,
                    title: format!(
                        "Private package '{safe_name}' also exists on public {} registry",
                        eco_str
                    ),
                    location: Some(format!("{eco_str}:{safe_name}")),
                    remediation: Some(
                        "Pin explicit scope-to-registry mapping and claim or remove the public name collision."
                            .to_string(),
                    ),
                });
                return SingleOutcome {
                    report: PackageReport {
                        ecosystem: eco_str,
                        name: safe_name,
                        version_spec: safe_ver,
                        registry: registry_display,
                        decision: PackageDecision::Block,
                        signals,
                    },
                    findings,
                    is_error: false,
                };
            }
        }

        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: registry_display,
                decision: PackageDecision::Allow,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 4. Offline embedded/cached corpus: OpenSSF MAL-* hard block.
    if let Some(adv_id) = corpus.lookup_malicious(coord.ecosystem, &coord.normalized_name) {
        signals.known_malicious = true;
        signals.advisory_ids.push(adv_id.to_string());
        findings.push(Finding {
            id: "KNOWN_MALICIOUS".to_string(),
            severity: Severity::Critical,
            title: format!("Known malicious package '{safe_name}' ({adv_id})"),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "Do not install this package. It is listed in the OpenSSF malicious-packages corpus."
                    .to_string(),
            ),
        });
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: registry_display,
                decision: PackageDecision::Block,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 5. Explicit unexpired allowlist rule in `.pkgvouch.toml`.
    if config
        .is_allowlisted(coord.ecosystem, &coord.normalized_name)
        .is_some()
    {
        signals.exists = true;
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: registry_display,
                decision: PackageDecision::Allow,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 6. Offline corpus: Published LLM Slopsquatting Watchlist.
    if let Some(intended) = corpus.lookup_slopsquat(coord.ecosystem, &coord.normalized_name) {
        signals.slopsquat_match = true;
        signals.typosquat_of = Some(intended.to_string());
        findings.push(Finding {
            id: "SLOPSQUAT_WATCHLIST".to_string(),
            severity: Severity::Critical,
            title: format!(
                "Known LLM-hallucinated slopsquat package '{safe_name}' (intended: {intended})"
            ),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(format!(
                "Replace '{safe_name}' with the canonical package '{intended}'."
            )),
        });
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: registry_display,
                decision: PackageDecision::Block,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 7. Offline corpus: BK-tree Damerau-Levenshtein typosquat detection against Top Packages.
    if let Some((target, dist)) = corpus.find_typosquat(coord.ecosystem, &coord.normalized_name) {
        signals.typosquat_of = Some(target.clone());
        findings.push(Finding {
            id: "TYPOSQUAT_SUSPECT".to_string(),
            severity: Severity::High,
            title: format!(
                "Suspected typosquat '{safe_name}' (edit distance {dist} from popular package '{target}')"
            ),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(format!(
                "Verify spelling. Did you mean '{target}'? Add a temporary allow rule in .pkgvouch.toml if intentional."
            )),
        });
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: registry_display,
                decision: PackageDecision::Block,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 8. Check local SQLite WAL cache.
    let cache = MetadataCache::open_in_dir(cache_dir).ok();
    if let Some(ref c) = cache {
        if let Some(hit) = c.get(
            coord.ecosystem,
            &coord.normalized_name,
            &coord.version_spec,
            &registry_display,
            config.offline,
        ) {
            signals.cached = true;
            return finalize_from_cached(
                coord,
                &safe_name,
                &safe_ver,
                &eco_str,
                &registry_display,
                hit,
                signals,
                config,
            );
        }
    }

    // 9. Offline mode handling when cache misses.
    if config.offline {
        if corpus.is_top_package(coord.ecosystem, &coord.normalized_name) {
            signals.exists = true;
            return SingleOutcome {
                report: PackageReport {
                    ecosystem: eco_str,
                    name: safe_name,
                    version_spec: safe_ver,
                    registry: "corpus:offline".to_string(),
                    decision: PackageDecision::Allow,
                    signals,
                },
                findings,
                is_error: false,
            };
        }
        findings.push(Finding {
            id: "OFFLINE_UNVERIFIED".to_string(),
            severity: Severity::High,
            title: format!(
                "Package '{safe_name}' is not in offline corpus or cache (--offline fail-closed)"
            ),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "Run online once to populate the metadata cache or add an explicit allow rule."
                    .to_string(),
            ),
        });
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: "corpus:offline".to_string(),
                decision: PackageDecision::Block,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 10. Live upstream registry lookup (fail closed on timeout/5xx/parse error).
    let is_top = corpus.is_top_package(coord.ecosystem, &coord.normalized_name);
    let meta_result = match prefetched_meta {
        Some(res) => res,
        None => client.fetch_metadata_with_hint(coord, None, is_top).await,
    };
    let meta: RegistryMetadata = match meta_result {
        Ok(m) => m,
        Err(err) => {
            findings.push(Finding {
                id: "REGISTRY_UNAVAILABLE".to_string(),
                severity: Severity::High,
                title: format!(
                    "Unable to verify '{safe_name}' against upstream registry ({err})"
                ),
                location: Some(format!("{eco_str}:{safe_name}")),
                remediation: Some(
                    "Retry with network connectivity, increase --timeout-ms, or use --offline for top-corpus packages."
                        .to_string(),
                ),
            });
            return SingleOutcome {
                report: PackageReport {
                    ecosystem: eco_str,
                    name: safe_name,
                    version_spec: safe_ver,
                    registry: registry_display,
                    decision: PackageDecision::Block,
                    signals,
                },
                findings,
                is_error: true,
            };
        }
    };

    signals.exists = meta.exists;
    signals.age_hours = meta.age_hours;
    signals.provenance_verified = meta.provenance_verified;
    signals.provenance_repo = meta.provenance_repo.clone();
    signals.yanked_or_security_holding = meta.yanked_or_security_holding;
    signals.provenance_regressed = meta.provenance_regressed;
    signals.install_script_newly_added = meta.install_script_newly_added;

    if !meta.exists {
        findings.push(Finding {
            id: "PACKAGE_NOT_FOUND".to_string(),
            severity: Severity::Critical,
            title: format!("Package '{safe_name}' does not exist on {eco_str} registry"),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "This package name may be hallucinated. Verify the exact package name in official documentation."
                    .to_string(),
            ),
        });
        persist_cache(cache.as_ref(), coord, &registry_display, &meta, "none", &[]);
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: registry_display,
                decision: PackageDecision::Block,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    if meta.yanked_or_security_holding {
        findings.push(Finding {
            id: "YANKED_OR_PLACEHOLDER_RELEASE".to_string(),
            severity: Severity::Critical,
            title: format!(
                "Release '{safe_name}@{safe_ver}' is yanked, unpublished, or a registry `-security` takedown placeholder"
            ),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "Do not install yanked or security-holding releases; select an active supported version."
                    .to_string(),
            ),
        });
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: registry_display,
                decision: PackageDecision::Block,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 11. Live OSV Malware / Advisory check.
    let mut mal_ids: Vec<String> = osv_ids
        .iter()
        .filter(|id| id.starts_with("MAL-"))
        .cloned()
        .collect();
    signals.advisory_ids = osv_ids.clone();
    if !mal_ids.is_empty() {
        mal_ids.sort();
        signals.known_malicious = true;
        findings.push(Finding {
            id: "KNOWN_MALICIOUS".to_string(),
            severity: Severity::Critical,
            title: format!(
                "OSV reports active malware advisory for '{safe_name}': {}",
                mal_ids.join(", ")
            ),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "Do not install this package; remove it from manifests immediately.".to_string(),
            ),
        });
        persist_cache(
            cache.as_ref(),
            coord,
            &registry_display,
            &meta,
            "none",
            &osv_ids,
        );
        return SingleOutcome {
            report: PackageReport {
                ecosystem: eco_str,
                name: safe_name,
                version_spec: safe_ver,
                registry: registry_display,
                decision: PackageDecision::Block,
                signals,
            },
            findings,
            is_error: false,
        };
    }

    // 12. In-memory install-script / archive static inspection.
    let mut inspection = ArchiveInspection::default();
    if !meta.inline_install_scripts.is_empty() {
        inspection.merge(inspect_inline_npm_scripts(&meta.inline_install_scripts));
    }
    let should_fetch_archive = config.inspect_archives
        && (meta.has_install_script || meta.sdist_only)
        && inspection.risk < ScriptRisk::Critical;
    if should_fetch_archive {
        if let Some(ref url) = meta.artifact_url {
            if let Ok(bytes) = client.fetch_archive_bytes(url, MAX_ARCHIVE_BYTES).await {
                inspection.merge(inspect_archive_bytes(&bytes));
            }
        }
    }
    signals.install_script_risk = inspection.risk.as_str().to_string();

    let mut decision = PackageDecision::Allow;
    let mut is_error = false;

    if inspection.risk >= ScriptRisk::High {
        decision = PackageDecision::Block;
        let sev = if inspection.risk == ScriptRisk::Critical {
            Severity::Critical
        } else {
            Severity::High
        };
        let detail = inspection
            .reasons
            .first()
            .cloned()
            .unwrap_or_else(|| "high-risk install hook".to_string());
        findings.push(Finding {
            id: "MALICIOUS_INSTALL_SCRIPT".to_string(),
            severity: sev,
            title: format!("High-risk install hook in '{safe_name}': {detail}"),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "Inspect the package archive or use --ignore-scripts / a wheel-only release."
                    .to_string(),
            ),
        });
    } else if inspection.risk == ScriptRisk::Low && config.block_install_scripts {
        decision = PackageDecision::Block;
        findings.push(Finding {
            id: "INSTALL_SCRIPT_BLOCKED".to_string(),
            severity: Severity::High,
            title: format!("Strict policy blocks install script in '{safe_name}'"),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "Add a time-bounded allow rule in .pkgvouch.toml or switch to balanced policy."
                    .to_string(),
            ),
        });
    }

    // 13. Compromised-release signals on established packages (provenance loss & sudden script injection).
    if meta.provenance_regressed {
        decision = PackageDecision::Block;
        findings.push(Finding {
            id: "PROVENANCE_REGRESSION".to_string(),
            severity: Severity::High,
            title: format!(
                "Package '{safe_name}' dropped SLSA/PEP 740 build provenance present on its preceding release"
            ),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "Suspected maintainer token takeover. Pin the previous provenanced version until upstream confirms the release."
                    .to_string(),
            ),
        });
    }

    if meta.install_script_newly_added && !meta.provenance_verified {
        decision = PackageDecision::Block;
        findings.push(Finding {
            id: "INSTALL_SCRIPT_INJECTED".to_string(),
            severity: Severity::High,
            title: format!(
                "Package '{safe_name}' newly introduced an install lifecycle script absent from its preceding release without verified provenance"
            ),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "Inspect the release diff or pin the previous script-free version before installing."
                    .to_string(),
            ),
        });
    }

    // 14. Non-MAL OSV vulnerability advisories (blocked in strict/block_vulnerabilities, warned in audit).
    let vuln_ids: Vec<String> = osv_ids
        .iter()
        .filter(|id| !id.starts_with("MAL-"))
        .cloned()
        .collect();
    if !vuln_ids.is_empty() {
        if config.block_vulnerabilities {
            decision = PackageDecision::Block;
            findings.push(Finding {
                id: "KNOWN_VULNERABILITY".to_string(),
                severity: Severity::High,
                title: format!(
                    "OSV reports known security advisory for '{safe_name}': {}",
                    vuln_ids.join(", ")
                ),
                location: Some(format!("{eco_str}:{safe_name}")),
                remediation: Some(
                    "Upgrade to a patched release or disable `block_vulnerabilities` in .pkgvouch.toml."
                        .to_string(),
                ),
            });
        } else if config.mode == PolicyMode::Audit {
            if decision == PackageDecision::Allow {
                decision = PackageDecision::Warn;
            }
            findings.push(Finding {
                id: "KNOWN_VULNERABILITY".to_string(),
                severity: Severity::Warn,
                title: format!(
                    "OSV reports security advisory for '{safe_name}': {}",
                    vuln_ids.join(", ")
                ),
                location: Some(format!("{eco_str}:{safe_name}")),
                remediation: Some("Upgrade to a patched release when available.".to_string()),
            });
        }
    }

    // 15. Graduated freshness policy (brand-new unprovenanced package name vs established pkg).
    let min_age = config.effective_min_age_hours();
    if let Some(age_h) = meta.age_hours {
        if age_h < min_age
            && !(meta.provenance_verified && config.mode != PolicyMode::Strict)
            && !corpus.is_top_package(coord.ecosystem, &coord.normalized_name)
        {
            decision = PackageDecision::Block;
            findings.push(Finding {
                id: "NEW_UNPROVENANCED_PACKAGE".to_string(),
                severity: Severity::High,
                title: format!(
                    "Package '{safe_name}' was first published {age_h}h ago (< {min_age}h threshold) without verified provenance"
                ),
                location: Some(format!("{eco_str}:{safe_name}")),
                remediation: Some(
                    "Wait for the freshness window to pass, verify SLSA/PEP 740 provenance, or add an allow rule in .pkgvouch.toml."
                        .to_string(),
                ),
            });
        }
    }

    // If OSV was unreachable for a non-top, unprovenanced package, surface fail-closed error.
    if let Some(err) = osv_err {
        if decision == PackageDecision::Allow
            && !meta.provenance_verified
            && !corpus.is_top_package(coord.ecosystem, &coord.normalized_name)
        {
            decision = PackageDecision::Block;
            is_error = true;
            findings.push(Finding {
                id: "OSV_UNAVAILABLE".to_string(),
                severity: Severity::High,
                title: format!("OSV malware check failed for '{safe_name}' ({err})"),
                location: Some(format!("{eco_str}:{safe_name}")),
                remediation: Some(
                    "Retry when api.osv.dev is reachable or run with --offline for cached checks."
                        .to_string(),
                ),
            });
        }
    }

    if !is_error {
        persist_cache(
            cache.as_ref(),
            coord,
            &registry_display,
            &meta,
            inspection.risk.as_str(),
            &osv_ids,
        );
    }

    SingleOutcome {
        report: PackageReport {
            ecosystem: eco_str,
            name: safe_name,
            version_spec: safe_ver,
            registry: registry_display,
            decision,
            signals,
        },
        findings,
        is_error,
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_from_cached(
    _coord: &PackageCoord,
    safe_name: &str,
    safe_ver: &str,
    eco_str: &str,
    registry_display: &str,
    hit: CachedPackageMeta,
    mut signals: PackageSignals,
    config: &PolicyConfig,
) -> SingleOutcome {
    signals.exists = hit.exists;
    signals.age_hours = hit.age_hours;
    signals.provenance_verified = hit.provenance_verified;
    signals.provenance_repo = hit.provenance_repo;
    signals.install_script_risk = hit.install_script_risk.clone();
    signals.advisory_ids = hit.advisory_ids.clone();

    let mut findings = Vec::new();
    let mut decision = PackageDecision::Allow;

    if !hit.exists {
        decision = PackageDecision::Block;
        findings.push(Finding {
            id: "PACKAGE_NOT_FOUND".to_string(),
            severity: Severity::Critical,
            title: format!("Package '{safe_name}' does not exist on {eco_str} registry (cached)"),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some(
                "Verify the exact package name in official documentation.".to_string(),
            ),
        });
    } else if hit.advisory_ids.iter().any(|id| id.starts_with("MAL-")) {
        signals.known_malicious = true;
        decision = PackageDecision::Block;
        findings.push(Finding {
            id: "KNOWN_MALICIOUS".to_string(),
            severity: Severity::Critical,
            title: format!("Cached malware advisory for '{safe_name}'"),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some("Do not install this package.".to_string()),
        });
    } else if matches!(hit.install_script_risk.as_str(), "high" | "critical") {
        decision = PackageDecision::Block;
        findings.push(Finding {
            id: "MALICIOUS_INSTALL_SCRIPT".to_string(),
            severity: Severity::High,
            title: format!("High-risk install hook recorded for '{safe_name}' (cached)"),
            location: Some(format!("{eco_str}:{safe_name}")),
            remediation: Some("Inspect package install scripts before installing.".to_string()),
        });
    } else if let Some(age_h) = hit.age_hours {
        let min_age = config.effective_min_age_hours();
        if age_h < min_age && !(hit.provenance_verified && config.mode != PolicyMode::Strict) {
            decision = PackageDecision::Block;
            findings.push(Finding {
                id: "NEW_UNPROVENANCED_PACKAGE".to_string(),
                severity: Severity::High,
                title: format!(
                    "Package '{safe_name}' age {age_h}h < {min_age}h threshold without provenance (cached)"
                ),
                location: Some(format!("{eco_str}:{safe_name}")),
                remediation: Some("Add an allow rule in .pkgvouch.toml if verified.".to_string()),
            });
        }
    }

    SingleOutcome {
        report: PackageReport {
            ecosystem: eco_str.to_string(),
            name: safe_name.to_string(),
            version_spec: safe_ver.to_string(),
            registry: registry_display.to_string(),
            decision,
            signals,
        },
        findings,
        is_error: false,
    }
}

fn persist_cache(
    cache: Option<&MetadataCache>,
    coord: &PackageCoord,
    registry_display: &str,
    meta: &RegistryMetadata,
    script_risk: &str,
    advisory_ids: &[String],
) {
    let Some(c) = cache else {
        return;
    };
    let ttl = CachedPackageMeta::recommended_ttl(meta.exists, meta.age_hours);
    let entry = CachedPackageMeta {
        exists: meta.exists,
        age_hours: meta.age_hours,
        latest_version: meta.latest_version.clone(),
        provenance_verified: meta.provenance_verified,
        provenance_repo: meta.provenance_repo.clone(),
        install_script_risk: script_risk.to_string(),
        advisory_ids: advisory_ids.to_vec(),
        etag: meta.etag.clone(),
        fetched_at_epoch: now_epoch_secs(),
        ttl_secs: ttl,
    };
    let _ = c.put(
        coord.ecosystem,
        &coord.normalized_name,
        &coord.version_spec,
        registry_display,
        &entry,
    );
}

fn build_summary(packages: &[PackageReport], findings: &[Finding], mode: PolicyMode) -> String {
    let total = packages.len();
    let blocked = packages
        .iter()
        .filter(|p| p.decision == PackageDecision::Block)
        .count();
    let warned = packages
        .iter()
        .filter(|p| p.decision == PackageDecision::Warn)
        .count();

    if blocked > 0 {
        format!(
            "Blocked {blocked} of {total} package(s) ({} finding(s), policy={}).",
            findings.len(),
            mode.as_str()
        )
    } else if !findings.is_empty() {
        format!(
            "{} finding(s) across {total} package(s) ({warned} warning(s), policy={}).",
            findings.len(),
            mode.as_str()
        )
    } else {
        format!(
            "Vouched {total} package(s) with 0 policy violations (policy={}).",
            mode.as_str()
        )
    }
}
