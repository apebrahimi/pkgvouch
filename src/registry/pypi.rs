use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use reqwest::Client;
use serde_json::Value;

use crate::parser::PackageCoord;
use crate::registry::{
    compute_age_hours, parse_rfc3339_epoch, sanitize_repo_url, RegistryError, RegistryMetadata,
};

pub async fn fetch_pypi(
    http: &Client,
    base_url: &str,
    coord: &PackageCoord,
) -> Result<RegistryMetadata, RegistryError> {
    let url = format!("{base_url}/pypi/{}/json", coord.normalized_name);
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
            format!("PyPI lookup failed for {}", coord.normalized_name),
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
        .map_err(|e| RegistryError::Parse(format!("pypi invalid json: {e}")))?;

    let mut meta = RegistryMetadata {
        exists: true,
        etag,
        ..Default::default()
    };

    // Intentionally read ONLY version, release upload timestamps, and artifact URLs;
    // ignore `info.summary` and `info.description` to prevent prompt injection.
    let pinned_ver = extract_exact_pypi_pin(&coord.version_spec);
    let target_ver = pinned_ver.clone().or_else(|| {
        body.pointer("/info/version")
            .and_then(Value::as_str)
            .map(String::from)
    });
    meta.latest_version = target_ver.clone();

    let mut earliest_epoch: Option<u64> = None;
    let mut prev_candidate: Option<(String, String, Option<String>, u64)> = None;
    let mut target_epoch: Option<u64> = None;

    if let Some(releases) = body.get("releases").and_then(Value::as_object) {
        for (ver_key, files) in releases {
            if let Some(arr) = files.as_array() {
                let mut rel_ep: Option<u64> = None;
                let mut rel_fname: Option<String> = None;
                let mut rel_sha256: Option<String> = None;
                let mut all_yanked = !arr.is_empty();
                for f in arr {
                    if !f.get("yanked").and_then(Value::as_bool).unwrap_or(false) {
                        all_yanked = false;
                    }
                    if rel_fname.is_none() {
                        rel_fname = f.get("filename").and_then(Value::as_str).map(String::from);
                        rel_sha256 = f
                            .pointer("/digests/sha256")
                            .and_then(Value::as_str)
                            .map(String::from);
                    }
                    let ts = f
                        .get("upload_time_iso_8601")
                        .and_then(Value::as_str)
                        .or_else(|| f.get("upload_time").and_then(Value::as_str));
                    if let Some(ep) = ts.and_then(parse_rfc3339_epoch) {
                        earliest_epoch = Some(match earliest_epoch {
                            Some(cur) => cur.min(ep),
                            None => ep,
                        });
                        rel_ep = Some(match rel_ep {
                            Some(cur) => cur.min(ep),
                            None => ep,
                        });
                    }
                }
                if Some(ver_key.as_str()) == target_ver.as_deref() {
                    target_epoch = rel_ep;
                    if all_yanked {
                        meta.yanked_or_security_holding = true;
                    }
                } else if !all_yanked {
                    if let (Some(ep), Some(fname)) = (rel_ep, rel_fname) {
                        let take = prev_candidate
                            .as_ref()
                            .map(|(_, _, _, best_ep)| ep > *best_ep)
                            .unwrap_or(true);
                        if take {
                            prev_candidate = Some((ver_key.clone(), fname, rel_sha256, ep));
                        }
                    }
                }
            }
        }
    }
    meta.first_published_epoch = earliest_epoch;
    meta.age_hours = compute_age_hours(earliest_epoch);

    let mut has_wheel = false;
    let mut sdist_url: Option<String> = None;
    let mut pure_wheel: Option<(String, Option<String>)> = None;
    let mut any_wheel: Option<(String, Option<String>)> = None;
    let mut sdist_file: Option<(String, Option<String>)> = None;

    let target_files = pinned_ver
        .as_deref()
        .and_then(|pv| body.get("releases")?.get(pv)?.as_array())
        .or_else(|| body.get("urls").and_then(Value::as_array));

    if let Some(urls) = target_files {
        let mut non_empty = false;
        let mut all_yanked = true;
        for item in urls {
            non_empty = true;
            if !item.get("yanked").and_then(Value::as_bool).unwrap_or(false) {
                all_yanked = false;
            }
            let ptype = item
                .get("packagetype")
                .and_then(Value::as_str)
                .unwrap_or("");
            let fname = item.get("filename").and_then(Value::as_str);
            let sha256 = item
                .pointer("/digests/sha256")
                .and_then(Value::as_str)
                .map(String::from);
            if ptype == "bdist_wheel" {
                has_wheel = true;
                if let Some(f) = fname {
                    if pure_wheel.is_none() && f.ends_with("py3-none-any.whl") {
                        pure_wheel = Some((f.to_string(), sha256.clone()));
                    }
                    if any_wheel.is_none() {
                        any_wheel = Some((f.to_string(), sha256));
                    }
                }
            } else if ptype == "sdist" {
                if let Some(u) = item.get("url").and_then(Value::as_str) {
                    sdist_url = Some(u.to_string());
                }
                if let Some(f) = fname {
                    sdist_file = Some((f.to_string(), sha256));
                }
            }
        }
        if non_empty && all_yanked {
            meta.yanked_or_security_holding = true;
        }
    }

    meta.sdist_only = !has_wheel && sdist_url.is_some();
    if meta.sdist_only {
        meta.has_install_script = true;
    }
    meta.artifact_url = sdist_url;

    // Inspect PEP 740 attestation bundles via the official PyPI integrity endpoint:
    // `GET /integrity/<project>/<version>/<filename>/provenance`.
    let mut candidates: Vec<(String, Option<String>)> = Vec::new();
    for cand in [pure_wheel, any_wheel, sdist_file].into_iter().flatten() {
        if !candidates.iter().any(|(n, _)| n == &cand.0) {
            candidates.push(cand);
        }
    }
    if let Some(ver) = target_ver.as_deref() {
        for (fname, sha256) in candidates.into_iter().take(2) {
            if let Some(repo) = verify_pep740(
                http,
                base_url,
                &coord.normalized_name,
                ver,
                &fname,
                sha256.as_deref(),
            )
            .await
            {
                meta.provenance_verified = true;
                meta.provenance_repo = repo;
                break;
            }
        }
    }

    // Detect PEP 740 provenance regression on fresh releases (`<= 168h` old): if the
    // immediately preceding release carried PEP 740 attestations and this fresh release
    // dropped them, flag a suspected maintainer-token compromise.
    if !meta.provenance_verified {
        let target_age_h = compute_age_hours(target_epoch).unwrap_or(0);
        if target_age_h <= 168 {
            if let Some((prev_ver, prev_fname, prev_sha256, prev_ep)) = prev_candidate {
                if target_epoch.map(|te| prev_ep <= te).unwrap_or(true)
                    && verify_pep740(
                        http,
                        base_url,
                        &coord.normalized_name,
                        &prev_ver,
                        &prev_fname,
                        prev_sha256.as_deref(),
                    )
                    .await
                    .is_some()
                {
                    meta.provenance_regressed = true;
                }
            }
        }
    }

    Ok(meta)
}

fn extract_exact_pypi_pin(spec: &str) -> Option<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }
    if let Some(ver) = trimmed.strip_prefix("==") {
        let v = ver.trim();
        if !v.is_empty() && !v.contains(',') && !v.contains('*') {
            return Some(v.to_string());
        }
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        return Some(trimmed.to_string());
    }
    None
}

/// Fetches and inspects PyPI PEP 740 integrity bundles, validating bundle structure,
/// non-empty signature and certificate/transparency material, and exact In-toto
/// `subject` filename + SHA-256 binding against PyPI's release metadata. Note: offline
/// X.509 certificate-chain verification against pinned Fulcio TUF roots is not performed here.
async fn verify_pep740(
    http: &Client,
    base_url: &str,
    norm_name: &str,
    version: &str,
    filename: &str,
    expected_sha256: Option<&str>,
) -> Option<Option<String>> {
    let url = format!("{base_url}/integrity/{norm_name}/{version}/{filename}/provenance");
    let resp = http
        .get(&url)
        .header("Accept", "application/vnd.pypi.integrity.v1+json")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: Value = resp.json().await.ok()?;
    let bundles = body.get("attestation_bundles")?.as_array()?;
    for b in bundles {
        let publisher = b.get("publisher")?;
        let kind = publisher.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind.is_empty() {
            continue;
        }
        let Some(atts) = b.get("attestations").and_then(Value::as_array) else {
            continue;
        };
        let has_matching_att = atts
            .iter()
            .any(|att| pep740_attestation_matches(att, filename, expected_sha256));
        if !has_matching_att {
            continue;
        }
        let repo = publisher
            .get("repository")
            .and_then(Value::as_str)
            .map(|r| {
                if r.starts_with("http://") || r.starts_with("https://") {
                    r.to_string()
                } else if kind.eq_ignore_ascii_case("GitHub") {
                    format!("https://github.com/{r}")
                } else if kind.eq_ignore_ascii_case("GitLab") {
                    format!("https://gitlab.com/{r}")
                } else {
                    format!("https://{r}")
                }
            })
            .and_then(|u| sanitize_repo_url(&u));
        return Some(repo);
    }
    None
}

fn pep740_attestation_matches(
    att: &Value,
    expected_filename: &str,
    expected_sha256: Option<&str>,
) -> bool {
    let Some(envelope) = att.get("envelope") else {
        return false;
    };
    let sig_ok = envelope
        .get("signature")
        .and_then(Value::as_str)
        .and_then(|b64| BASE64_STD.decode(b64.trim()).ok())
        .map(|bytes| bytes.len() >= 16)
        .unwrap_or(false);
    if !sig_ok {
        return false;
    }

    let Some(vm) = att.get("verification_material") else {
        return false;
    };
    let cert_ok = vm
        .get("certificate")
        .and_then(Value::as_str)
        .map(|c| !c.trim().is_empty())
        .unwrap_or(false);
    let tlog_ok = vm
        .get("transparency_entries")
        .and_then(Value::as_array)
        .map(|entries| !entries.is_empty())
        .unwrap_or(false);
    if !cert_ok || !tlog_ok {
        return false;
    }

    let Some(stmt_b64) = envelope.get("statement").and_then(Value::as_str) else {
        return false;
    };
    let Ok(decoded) = BASE64_STD.decode(stmt_b64.trim()) else {
        return false;
    };
    let Ok(stmt) = serde_json::from_slice::<Value>(&decoded) else {
        return false;
    };
    let Some(subjects) = stmt.get("subject").and_then(Value::as_array) else {
        return false;
    };
    subjects.iter().any(|sub| {
        let Some(name) = sub.get("name").and_then(Value::as_str) else {
            return false;
        };
        if name != expected_filename {
            return false;
        }
        if let Some(exp_sha) = expected_sha256 {
            match sub.pointer("/digest/sha256").and_then(Value::as_str) {
                Some(got) => got.trim().eq_ignore_ascii_case(exp_sha.trim()),
                None => false,
            }
        } else {
            true
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn make_pep740_att(filename: &str, sha256: &str) -> Value {
        let stmt = json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{ "name": filename, "digest": { "sha256": sha256 } }]
        });
        let stmt_b64 = BASE64_STD.encode(serde_json::to_vec(&stmt).unwrap());
        let sig_b64 = BASE64_STD.encode([0x42u8; 32]);
        json!({
            "version": 1,
            "verification_material": {
                "certificate": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
                "transparency_entries": [{ "logIndex": 1 }]
            },
            "envelope": {
                "statement": stmt_b64,
                "signature": sig_b64
            }
        })
    }

    #[test]
    fn pep740_requires_matching_filename_and_sha256() {
        let sha = "aa".repeat(32);
        let bad_sha = "bb".repeat(32);
        let good = make_pep740_att("demo-0.1.0-py3-none-any.whl", &sha);
        assert!(pep740_attestation_matches(
            &good,
            "demo-0.1.0-py3-none-any.whl",
            Some(&sha)
        ));
        assert!(!pep740_attestation_matches(
            &good,
            "other-0.1.0-py3-none-any.whl",
            Some(&sha)
        ));
        assert!(!pep740_attestation_matches(
            &good,
            "demo-0.1.0-py3-none-any.whl",
            Some(&bad_sha)
        ));
        assert!(!pep740_attestation_matches(
            &json!({ "version": 1 }),
            "demo-0.1.0-py3-none-any.whl",
            Some(&sha)
        ));
    }
}
