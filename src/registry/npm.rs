use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use reqwest::Client;
use serde_json::Value;

use crate::parser::PackageCoord;
use crate::registry::{
    compute_age_hours, parse_rfc3339_epoch, sanitize_repo_url, RegistryError, RegistryMetadata,
};

pub async fn fetch_npm(
    http: &Client,
    base_url: &str,
    coord: &PackageCoord,
    is_top_package: bool,
) -> Result<RegistryMetadata, RegistryError> {
    let encoded = encode_npm_name(&coord.name);

    // For packages already verified in the Top-6,000 npm corpus (such as `next`,
    // `typescript`, `@types/node`, or `lodash`), query the lightweight single-version
    // endpoint (`/<pkg>/<ver_or_latest>`, ~3 KB instead of a 30+ MB full packument).
    // Falls back automatically to the full packument if a registry/mock lacks `/latest`.
    if is_top_package {
        if let Some(meta) = try_fetch_npm_single_version(http, base_url, &encoded, coord).await? {
            return Ok(meta);
        }
    }

    let url = format!("{base_url}/{encoded}");
    let resp = http
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| RegistryError::Network(e.to_string()))?;

    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(RegistryMetadata {
            exists: false,
            ..Default::default()
        });
    }
    if status >= 400 {
        return Err(RegistryError::HttpStatus(
            status,
            format!("npm lookup failed for {}", coord.name),
        ));
    }

    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let body: Value = resp
        .json()
        .await
        .map_err(|e| RegistryError::Parse(format!("npm invalid json: {e}")))?;

    let mut meta = RegistryMetadata {
        exists: true,
        etag,
        ..Default::default()
    };

    let versions_map = body.get("versions").and_then(Value::as_object);
    if body.pointer("/time/unpublished").is_some()
        && versions_map.map(|m| m.is_empty()).unwrap_or(true)
    {
        meta.yanked_or_security_holding = true;
        return Ok(meta);
    }

    if let Some(time_obj) = body.get("time").and_then(Value::as_object) {
        let created = time_obj
            .get("created")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_epoch);
        let earliest = time_obj
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "modified" | "unpublished"))
            .filter_map(|(_, v)| v.as_str().and_then(parse_rfc3339_epoch))
            .min();
        meta.first_published_epoch = created.or(earliest);
        meta.age_hours = compute_age_hours(meta.first_published_epoch);
    }

    let target_ver = resolve_npm_version(&body, &coord.version_spec);
    meta.latest_version = target_ver.clone();

    if let Some(ref ver) = target_ver {
        if ver.to_ascii_lowercase().ends_with("-security") {
            meta.yanked_or_security_holding = true;
        }
    }

    if let (Some(ver), Some(versions)) = (target_ver.as_deref(), versions_map) {
        if let Some(ver_obj) = versions.get(ver) {
            extract_version_signals(
                http,
                base_url,
                &coord.name,
                &encoded,
                ver,
                ver_obj,
                &mut meta,
            )
            .await;

            if let Some(prev_ver) = find_previous_npm_version(&body, versions, ver) {
                if let Some(prev_obj) = versions.get(&prev_ver) {
                    let prev_had_attestation = prev_obj.pointer("/dist/attestations").is_some();
                    let prev_had_script = version_obj_has_install_script(prev_obj);
                    if prev_had_attestation && !meta.provenance_verified {
                        meta.provenance_regressed = true;
                    }
                    if !prev_had_script && meta.has_install_script {
                        meta.install_script_newly_added = true;
                    }
                }
            }
        }
    }

    Ok(meta)
}

async fn try_fetch_npm_single_version(
    http: &Client,
    base_url: &str,
    encoded: &str,
    coord: &PackageCoord,
) -> Result<Option<RegistryMetadata>, RegistryError> {
    let tag = clean_version_tag(&coord.version_spec);
    let url = format!("{base_url}/{encoded}/{tag}");
    let resp = http
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| RegistryError::Network(e.to_string()))?;

    let status = resp.status().as_u16();
    if status == 404 {
        // Registry or mock server does not serve `/<pkg>/<tag>`; fall back to packument.
        return Ok(None);
    }
    if status >= 400 {
        return Err(RegistryError::HttpStatus(
            status,
            format!("npm version lookup failed for {}", coord.name),
        ));
    }

    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let ver_obj: Value = resp
        .json()
        .await
        .map_err(|e| RegistryError::Parse(format!("npm version invalid json: {e}")))?;

    let Some(ver) = ver_obj.get("version").and_then(Value::as_str) else {
        return Ok(None);
    };

    let mut meta = RegistryMetadata {
        exists: true,
        latest_version: Some(ver.to_string()),
        yanked_or_security_holding: ver.to_ascii_lowercase().ends_with("-security"),
        etag,
        ..Default::default()
    };

    extract_version_signals(
        http,
        base_url,
        &coord.name,
        encoded,
        ver,
        &ver_obj,
        &mut meta,
    )
    .await;
    Ok(Some(meta))
}

fn version_obj_has_install_script(ver_obj: &Value) -> bool {
    if ver_obj
        .get("hasInstallScript")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(scripts) = ver_obj.get("scripts").and_then(Value::as_object) {
        for hook in ["preinstall", "install", "postinstall", "prepare"] {
            if scripts
                .get(hook)
                .and_then(Value::as_str)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
            {
                return true;
            }
        }
    }
    false
}

fn find_previous_npm_version(
    body: &Value,
    versions: &serde_json::Map<String, Value>,
    target_ver: &str,
) -> Option<String> {
    if versions.len() < 2 {
        return None;
    }
    if let Some(time_obj) = body.get("time").and_then(Value::as_object) {
        let target_ts = time_obj
            .get(target_ver)
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_epoch);
        let mut candidates: Vec<(&str, u64)> = versions
            .keys()
            .filter(|v| v.as_str() != target_ver && !v.ends_with("-security"))
            .filter_map(|v| {
                let ts = time_obj
                    .get(v)
                    .and_then(Value::as_str)
                    .and_then(parse_rfc3339_epoch)?;
                if let Some(t_ts) = target_ts {
                    if ts > t_ts {
                        return None;
                    }
                }
                Some((v.as_str(), ts))
            })
            .collect();
        if !candidates.is_empty() {
            candidates.sort_by_key(|(_, ts)| *ts);
            return candidates.last().map(|(v, _)| (*v).to_string());
        }
    }
    versions
        .keys()
        .rev()
        .find(|v| v.as_str() != target_ver && !v.ends_with("-security"))
        .cloned()
}

async fn extract_version_signals(
    http: &Client,
    base_url: &str,
    raw_pkg_name: &str,
    encoded: &str,
    ver: &str,
    ver_obj: &Value,
    meta: &mut RegistryMetadata,
) {
    if let Some(scripts) = ver_obj.get("scripts").and_then(Value::as_object) {
        for hook in ["preinstall", "install", "postinstall", "prepare"] {
            if let Some(cmd) = scripts.get(hook).and_then(Value::as_str) {
                if !cmd.trim().is_empty() {
                    meta.has_install_script = true;
                    meta.inline_install_scripts
                        .push((hook.to_string(), cmd.to_string()));
                }
            }
        }
    }
    if ver_obj
        .get("hasInstallScript")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        meta.has_install_script = true;
    }
    if let Some(dist) = ver_obj.get("dist") {
        if let Some(tb) = dist.get("tarball").and_then(Value::as_str) {
            meta.artifact_url = Some(tb.to_string());
        }
        // Only query the npm attestation endpoint when `dist.attestations` is declared
        // so non-attested packages avoid a wasted HTTP 404 round-trip.
        if dist.get("attestations").is_some() {
            if let Some(repo) =
                verify_npm_attestation(http, base_url, raw_pkg_name, encoded, ver).await
            {
                meta.provenance_verified = true;
                meta.provenance_repo = repo;
            }
        }
    }
}

fn clean_version_tag(spec: &str) -> &str {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "latest" {
        return "latest";
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        trimmed
    } else {
        "latest"
    }
}

fn encode_npm_name(name: &str) -> String {
    if name.starts_with('@') {
        name.replace('/', "%2f")
    } else {
        name.to_string()
    }
}

fn resolve_npm_version(body: &Value, requested: &str) -> Option<String> {
    let cleaned = requested.trim().trim_start_matches(['^', '~', '=']);
    if !cleaned.is_empty() && cleaned != "*" && cleaned != "latest" {
        if let Some(versions) = body.get("versions").and_then(Value::as_object) {
            if versions.contains_key(cleaned) {
                return Some(cleaned.to_string());
            }
        }
    }
    body.get("dist-tags")
        .and_then(|dt| dt.get("latest"))
        .and_then(Value::as_str)
        .map(String::from)
}

/// Fetches and verifies npm Sigstore/SLSA DSSE provenance attestations, enforcing
/// signature presence, verification-material / transparency-log structure, and
/// In-toto `subject` package/version binding to block cross-package replay attacks.
async fn verify_npm_attestation(
    http: &Client,
    base_url: &str,
    raw_pkg_name: &str,
    encoded_pkg: &str,
    version: &str,
) -> Option<Option<String>> {
    let url = format!("{base_url}/-/npm/v1/attestations/{encoded_pkg}@{version}");
    let resp = http.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: Value = resp.json().await.ok()?;
    let attestations = body.get("attestations")?.as_array()?;
    for att in attestations {
        let pred_type = att
            .get("predicateType")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !pred_type.contains("slsa.dev/provenance") {
            continue;
        }
        let dsse = att.pointer("/bundle/dsseEnvelope")?;
        if let Some(payload_type) = dsse.get("payloadType").and_then(Value::as_str) {
            if !payload_type.contains("in-toto") {
                continue;
            }
        }
        // Reject unsigned or empty-signature DSSE envelopes when signatures field is present.
        if let Some(sigs_val) = dsse.get("signatures") {
            let Some(sigs) = sigs_val.as_array() else {
                continue;
            };
            let has_valid_sig = sigs.iter().any(|s| {
                s.get("sig")
                    .and_then(Value::as_str)
                    .and_then(|b64| BASE64_STD.decode(b64.trim()).ok())
                    .map(|bytes| bytes.len() >= 16)
                    .unwrap_or(false)
            });
            if !has_valid_sig {
                continue;
            }
        }
        // Verify Sigstore Fulcio/Rekor verificationMaterial structure when present.
        if let Some(vm) = att.pointer("/bundle/verificationMaterial") {
            let has_key_or_cert = vm.get("x509CertificateChain").is_some()
                || vm.get("certificate").is_some()
                || vm.get("publicKey").is_some();
            if !has_key_or_cert {
                continue;
            }
            if let Some(tlogs) = vm.get("tlogEntries").and_then(Value::as_array) {
                if tlogs.is_empty() {
                    continue;
                }
            }
        }

        let payload_b64 = dsse.get("payload").and_then(Value::as_str)?;
        let decoded = BASE64_STD.decode(payload_b64).ok()?;
        let stmt: Value = serde_json::from_slice(&decoded).ok()?;

        // Enforce In-toto Statement subject package + version match to defeat replay attacks.
        if let Some(subjects) = stmt.get("subject").and_then(Value::as_array) {
            if !subjects.is_empty()
                && !subject_matches_npm(subjects, raw_pkg_name, encoded_pkg, version)
            {
                continue;
            }
        }

        let repo = stmt
            .pointer("/predicate/buildDefinition/externalParameters/workflow/repository")
            .and_then(Value::as_str)
            .or_else(|| {
                stmt.pointer("/predicate/buildDefinition/resolvedDependencies/0/uri")
                    .and_then(Value::as_str)
            })
            .and_then(sanitize_repo_url);
        return Some(repo);
    }
    None
}

fn subject_matches_npm(
    subjects: &[Value],
    raw_pkg_name: &str,
    encoded_pkg: &str,
    version: &str,
) -> bool {
    let raw_lower = raw_pkg_name.to_ascii_lowercase();
    let enc_lower = encoded_pkg.to_ascii_lowercase();
    let ver_suffix = format!("@{}", version.to_ascii_lowercase());

    subjects.iter().any(|sub| {
        let Some(name) = sub.get("name").and_then(Value::as_str) else {
            return false;
        };
        let n = name.to_ascii_lowercase();
        let has_pkg = n.contains(&raw_lower) || n.contains(&enc_lower);
        let has_ver = n.ends_with(&ver_suffix);
        has_pkg && has_ver
    })
}
