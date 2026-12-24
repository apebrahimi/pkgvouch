use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use reqwest::Client;
use serde_json::Value;

use crate::parser::PackageCoord;
use crate::registry::{
    compute_age_hours, format_reqwest_err, parse_rfc3339_epoch, sanitize_repo_url, RegistryError,
    RegistryMetadata,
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
        .map_err(|e| RegistryError::Network(format_reqwest_err(&e)))?;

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
                    apply_previous_version_diff(prev_obj, &mut meta);
                }
            }
        }
    }

    Ok(meta)
}

const MAX_ABBREV_PACKUMENT_BYTES: usize = 4 * 1024 * 1024;

fn apply_previous_version_diff(prev_obj: &Value, meta: &mut RegistryMetadata) {
    let prev_had_attestation = prev_obj.pointer("/dist/attestations").is_some();
    let prev_had_script = version_obj_has_install_script(prev_obj);
    if prev_had_attestation && !meta.provenance_verified {
        meta.provenance_regressed = true;
    }
    if !prev_had_script && meta.has_install_script {
        meta.install_script_newly_added = true;
    }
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
        .map_err(|e| RegistryError::Network(format_reqwest_err(&e)))?;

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

    // If a top-corpus package lacks verified build attestations or declares an install
    // script, compare against the immediately preceding release so maintainer-takeover
    // regressions (`PROVENANCE_REGRESSION`, `INSTALL_SCRIPT_INJECTED`) still fire on
    // Top-6,000 npm packages without fetching 30+ MB full packuments.
    if !meta.provenance_verified || meta.has_install_script {
        inspect_top_npm_previous_version(http, base_url, encoded, ver, &mut meta).await;
    }

    Ok(Some(meta))
}

async fn inspect_top_npm_previous_version(
    http: &Client,
    base_url: &str,
    encoded: &str,
    target_ver: &str,
    meta: &mut RegistryMetadata,
) {
    // Fast Path A (~3 KB): probe `major.minor.(patch - 1)` directly for stable patch bumps.
    if let Some((maj, min, patch)) = parse_stable_semver(target_ver) {
        if patch > 0 {
            let prev_tag = format!("{maj}.{min}.{}", patch - 1);
            let prev_url = format!("{base_url}/{encoded}/{prev_tag}");
            if let Ok(resp) = http
                .get(&prev_url)
                .header("Accept", "application/json")
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(prev_obj) = resp.json::<Value>().await {
                        apply_previous_version_diff(&prev_obj, meta);
                        return;
                    }
                }
            }
        }
    }

    // Fast Path B: fetch bounded abbreviated metadata (`application/vnd.npm.install-v1+json`),
    // which includes `versions.*.hasInstallScript` and `versions.*.dist.attestations` while
    // omitting READMEs and full packument bloat.
    let url = format!("{base_url}/{encoded}");
    let Ok(mut resp) = http
        .get(&url)
        .header("Accept", "application/vnd.npm.install-v1+json")
        .send()
        .await
    else {
        return;
    };
    if !resp.status().is_success() {
        return;
    }
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_ABBREV_PACKUMENT_BYTES {
            return;
        }
    }
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len() + chunk.len() > MAX_ABBREV_PACKUMENT_BYTES {
            return;
        }
        buf.extend_from_slice(&chunk);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&buf) else {
        return;
    };
    let Some(versions) = body.get("versions").and_then(Value::as_object) else {
        return;
    };
    let prev_key = if body.get("time").is_some() {
        find_previous_npm_version(&body, versions, target_ver)
            .or_else(|| find_previous_semver_key(versions, target_ver))
    } else {
        find_previous_semver_key(versions, target_ver)
            .or_else(|| find_previous_npm_version(&body, versions, target_ver))
    };
    if let Some(pk) = prev_key {
        if let Some(prev_obj) = versions.get(&pk) {
            apply_previous_version_diff(prev_obj, meta);
        }
    }
}

fn parse_stable_semver(v: &str) -> Option<(u64, u64, u64)> {
    let trimmed = v.trim();
    if trimmed.contains('-') || trimmed.contains('+') {
        return None;
    }
    let mut parts = trimmed.split('.');
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next()?.parse::<u64>().ok()?;
    let pat = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((maj, min, pat))
}

fn find_previous_semver_key(
    versions: &serde_json::Map<String, Value>,
    target_ver: &str,
) -> Option<String> {
    let target_tuple = parse_stable_semver(target_ver)?;
    let mut best: Option<((u64, u64, u64), &str)> = None;
    for k in versions.keys() {
        if k == target_ver || k.ends_with("-security") {
            continue;
        }
        if let Some(t) = parse_stable_semver(k) {
            if t < target_tuple && best.map(|(bt, _)| t > bt).unwrap_or(true) {
                best = Some((t, k.as_str()));
            }
        }
    }
    best.map(|(_, k)| k.to_string())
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
        let expected_sha512_hex = dist
            .get("integrity")
            .and_then(Value::as_str)
            .and_then(parse_sri_sha512_hex);
        // Only query the npm attestation endpoint when `dist.attestations` is declared
        // so non-attested packages avoid a wasted HTTP 404 round-trip.
        if dist.get("attestations").is_some() {
            if let Some(repo) = verify_npm_attestation(
                http,
                base_url,
                raw_pkg_name,
                encoded,
                ver,
                expected_sha512_hex.as_deref(),
            )
            .await
            {
                meta.provenance_verified = true;
                meta.provenance_repo = repo;
            }
        }
    }
}

fn parse_sri_sha512_hex(integrity: &str) -> Option<String> {
    let b64 = integrity.trim().strip_prefix("sha512-")?;
    let bytes = BASE64_STD.decode(b64.trim()).ok()?;
    if bytes.len() != 64 {
        return None;
    }
    Some(hex::encode(bytes))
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

/// Fetches and inspects npm SLSA DSSE provenance attestations, enforcing
/// signature presence, verification-material / transparency-log structure, and
/// exact In-toto `subject` PURL + optional SHA-512 tarball digest binding to
/// block cross-package replay attacks. Note: offline X.509 certificate-chain
/// validation against pinned Fulcio TUF roots is not performed here.
async fn verify_npm_attestation(
    http: &Client,
    base_url: &str,
    raw_pkg_name: &str,
    encoded_pkg: &str,
    version: &str,
    expected_sha512_hex: Option<&str>,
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
        // Require non-empty DSSE signatures with decoded signature bytes.
        let Some(sigs) = dsse.get("signatures").and_then(Value::as_array) else {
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

        // Require a non-empty In-toto Statement `subject` bound to the exact requested
        // npm PURL (and tarball SHA-512 when available) to defeat replay attacks.
        let Some(subjects) = stmt.get("subject").and_then(Value::as_array) else {
            continue;
        };
        if subjects.is_empty()
            || !subject_matches_npm(
                subjects,
                raw_pkg_name,
                encoded_pkg,
                version,
                expected_sha512_hex,
            )
        {
            continue;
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
    expected_sha512_hex: Option<&str>,
) -> bool {
    let raw_lower = raw_pkg_name.to_ascii_lowercase();
    let enc_lower = encoded_pkg.to_ascii_lowercase();
    let ver_lower = version.to_ascii_lowercase();

    let mut allowed: Vec<String> = vec![
        format!("pkg:npm/{raw_lower}@{ver_lower}"),
        format!("pkg:npm/{enc_lower}@{ver_lower}"),
    ];
    if let Some(rest) = raw_lower.strip_prefix('@') {
        allowed.push(format!("pkg:npm/%40{rest}@{ver_lower}"));
        allowed.push(format!(
            "pkg:npm/%40{}@{ver_lower}",
            rest.replace('/', "%2f")
        ));
    }

    subjects.iter().any(|sub| {
        let Some(name) = sub.get("name").and_then(Value::as_str) else {
            return false;
        };
        // Strip optional PURL qualifiers/subpath (`?` / `#`) and match exact coordinate.
        let base_name = name
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !allowed.iter().any(|cand| cand == &base_name) {
            return false;
        }
        if let Some(expected_hex) = expected_sha512_hex {
            if let Some(sub_sha512) = sub.pointer("/digest/sha512").and_then(Value::as_str) {
                if !sub_sha512.trim().eq_ignore_ascii_case(expected_hex) {
                    return false;
                }
            } else {
                return false;
            }
        }
        true
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_purl_subject_rejects_substring_spoofing() {
        let evil_sub = vec![json!({ "name": "pkg:npm/evil-zod@1.0.0" })];
        assert!(!subject_matches_npm(&evil_sub, "zod", "zod", "1.0.0", None));

        let suffix_sub = vec![json!({ "name": "pkg:npm/zod-extra@1.0.0" })];
        assert!(!subject_matches_npm(
            &suffix_sub,
            "zod",
            "zod",
            "1.0.0",
            None
        ));

        let exact_sub = vec![json!({ "name": "pkg:npm/zod@1.0.0" })];
        assert!(subject_matches_npm(&exact_sub, "zod", "zod", "1.0.0", None));

        let scoped_purl = vec![json!({ "name": "pkg:npm/%40types/node@22.0.0" })];
        assert!(subject_matches_npm(
            &scoped_purl,
            "@types/node",
            "@types%2fnode",
            "22.0.0",
            None
        ));
        assert!(!subject_matches_npm(
            &scoped_purl,
            "node",
            "node",
            "22.0.0",
            None
        ));
    }

    #[test]
    fn tarball_sha512_digest_mismatch_rejected() {
        let digest_ok = "a".repeat(128);
        let digest_bad = "b".repeat(128);
        let sub = vec![json!({
            "name": "pkg:npm/zod@1.0.0",
            "digest": { "sha512": digest_bad }
        })];
        assert!(!subject_matches_npm(
            &sub,
            "zod",
            "zod",
            "1.0.0",
            Some(&digest_ok)
        ));
        assert!(subject_matches_npm(
            &sub,
            "zod",
            "zod",
            "1.0.0",
            Some(&digest_bad)
        ));
    }
}
