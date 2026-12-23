use reqwest::Client;
use serde_json::Value;

use crate::parser::PackageCoord;
use crate::registry::{compute_age_hours, parse_rfc3339_epoch, RegistryError, RegistryMetadata};

pub async fn fetch_cargo(
    http: &Client,
    index_base: &str,
    api_base: &str,
    coord: &PackageCoord,
) -> Result<RegistryMetadata, RegistryError> {
    let crate_name = coord.name.to_ascii_lowercase();
    let prefix = cargo_index_prefix(&crate_name);
    let idx_url = format!(
        "{}/{}/{}",
        index_base.trim_end_matches('/'),
        prefix,
        crate_name
    );

    let idx_resp = http
        .get(&idx_url)
        .send()
        .await
        .map_err(|e| RegistryError::Network(e.to_string()))?;

    let status = idx_resp.status().as_u16();
    if status == 404 {
        return Ok(RegistryMetadata {
            exists: false,
            ..Default::default()
        });
    }
    if status >= 400 {
        return Err(RegistryError::HttpStatus(
            status,
            format!("crates.io sparse index failed for {crate_name}"),
        ));
    }

    let etag = idx_resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let idx_text = idx_resp
        .text()
        .await
        .map_err(|e| RegistryError::Parse(e.to_string()))?;

    let pinned_ver = coord.version_spec.trim().trim_start_matches('=').trim();
    let has_exact_pin = !pinned_ver.is_empty()
        && pinned_ver != "*"
        && pinned_ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));

    let mut latest_ver: Option<String> = None;
    let mut version_count = 0usize;
    let mut non_yanked_count = 0usize;
    let mut pinned_is_yanked = false;
    for line in idx_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<Value>(trimmed) {
            let yanked = entry
                .get("yanked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let vers = entry.get("vers").and_then(Value::as_str);
            version_count += 1;
            if has_exact_pin && vers == Some(pinned_ver) && yanked {
                pinned_is_yanked = true;
            }
            if !yanked {
                non_yanked_count += 1;
                if let Some(v) = vers {
                    latest_ver = Some(v.to_string());
                }
            }
        }
    }

    let mut meta = RegistryMetadata {
        exists: version_count > 0,
        latest_version: if has_exact_pin {
            Some(pinned_ver.to_string())
        } else {
            latest_ver.clone()
        },
        yanked_or_security_holding: (version_count > 0 && non_yanked_count == 0)
            || pinned_is_yanked,
        etag,
        ..Default::default()
    };

    if !meta.exists {
        return Ok(meta);
    }

    // Query crates.io metadata API for creation timestamp (best-effort; do not
    // fail open if sparse index succeeded and API is rate-limited).
    let api_url = format!(
        "{}/api/v1/crates/{}",
        api_base.trim_end_matches('/'),
        crate_name
    );
    if let Ok(resp) = http.get(&api_url).send().await {
        if resp.status().is_success() {
            if let Ok(body) = resp.json::<Value>().await {
                let created = body
                    .pointer("/crate/created_at")
                    .and_then(Value::as_str)
                    .and_then(parse_rfc3339_epoch);
                meta.first_published_epoch = created;
                meta.age_hours = compute_age_hours(created);
                if let Some(ver) = meta.latest_version.as_deref() {
                    meta.artifact_url = Some(format!(
                        "{}/api/v1/crates/{}/{}/download",
                        api_base.trim_end_matches('/'),
                        crate_name,
                        ver
                    ));
                }
            }
        }
    }

    Ok(meta)
}

fn cargo_index_prefix(name: &str) -> String {
    match name.len() {
        1 => "1".to_string(),
        2 => "2".to_string(),
        3 => format!("3/{}", &name[..1]),
        _ => format!("{}/{}", &name[..2], &name[2..4]),
    }
}
