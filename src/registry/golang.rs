use reqwest::Client;
use serde_json::Value;

use crate::parser::PackageCoord;
use crate::registry::{compute_age_hours, parse_rfc3339_epoch, RegistryError, RegistryMetadata};

pub async fn fetch_go(
    http: &Client,
    goproxy_base: &str,
    gosumdb_base: &str,
    coord: &PackageCoord,
) -> Result<RegistryMetadata, RegistryError> {
    let escaped = escape_go_module(&coord.name);
    let base = goproxy_base.trim_end_matches('/');
    let endpoint = if coord.version_spec == "latest" || coord.version_spec == "*" {
        format!("{base}/{escaped}/@latest")
    } else {
        format!("{base}/{escaped}/@v/{}.info", coord.version_spec)
    };

    let resp = http
        .get(&endpoint)
        .send()
        .await
        .map_err(|e| RegistryError::Network(e.to_string()))?;

    let status = resp.status().as_u16();
    if status == 404 || status == 410 {
        return Ok(RegistryMetadata {
            exists: false,
            ..Default::default()
        });
    }
    if status >= 400 {
        return Err(RegistryError::HttpStatus(
            status,
            format!("Go proxy lookup failed for {}", coord.name),
        ));
    }

    let body: Value = resp
        .json()
        .await
        .map_err(|e| RegistryError::Parse(format!("goproxy invalid json: {e}")))?;

    let ver = body
        .get("Version")
        .and_then(Value::as_str)
        .map(String::from);
    let mut first_published = body
        .get("Time")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_epoch);
    let mut age_hours = compute_age_hours(first_published);

    // `@latest` returns the latest version's timestamp rather than the module's
    // creation date. If the latest tag is < 7 days old, check `@v/list` for an
    // earlier release so established modules do not false-positive in strict mode.
    if age_hours.map(|h| h < 168).unwrap_or(false) {
        if let Some(earlier_epoch) = fetch_earliest_go_version_epoch(http, base, &escaped).await {
            first_published = Some(
                first_published
                    .map(|cur| cur.min(earlier_epoch))
                    .unwrap_or(earlier_epoch),
            );
            age_hours = compute_age_hours(first_published);
        }
    }

    let mut meta = RegistryMetadata {
        exists: true,
        latest_version: ver.clone(),
        first_published_epoch: first_published,
        age_hours,
        ..Default::default()
    };

    // Query the Go transparency checksum database (`sum.golang.org`) to confirm
    // an exact `<module> <version> h1:` record exists. Note: `sum.golang.org` is a
    // tamper-evident hash log that records every public module on first fetch, NOT
    // a CI build-provenance attestation, so it intentionally does NOT set
    // `provenance_verified = true` or bypass the new-package freshness gate.
    if let Some(v) = ver.as_deref() {
        let sum_url = format!(
            "{}/lookup/{}@{}",
            gosumdb_base.trim_end_matches('/'),
            escaped,
            v
        );
        if let Ok(sum_resp) = http.get(&sum_url).send().await {
            if sum_resp.status().is_success() {
                if let Ok(txt) = sum_resp.text().await {
                    let expected_prefix = format!("{} {} h1:", coord.name, v);
                    if txt
                        .lines()
                        .any(|line| line.trim_start().starts_with(&expected_prefix))
                    {
                        meta.provenance_repo = Some(format!("https://{}", coord.name));
                    }
                }
            }
        }
    }

    Ok(meta)
}

async fn fetch_earliest_go_version_epoch(http: &Client, base: &str, escaped: &str) -> Option<u64> {
    let list_url = format!("{base}/{escaped}/@v/list");
    let list_resp = http.get(&list_url).send().await.ok()?;
    if !list_resp.status().is_success() {
        return None;
    }
    let list_txt = list_resp.text().await.ok()?;
    let mut versions: Vec<&str> = list_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if versions.len() < 2 {
        return None;
    }
    versions.sort();
    let oldest = versions[0];
    let info_url = format!("{base}/{escaped}/@v/{oldest}.info");
    let info_resp = http.get(&info_url).send().await.ok()?;
    if !info_resp.status().is_success() {
        return None;
    }
    let info: Value = info_resp.json().await.ok()?;
    info.get("Time")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_epoch)
}

/// Applies Go module proxy case-encoding (uppercase `A` -> `!a`).
pub fn escape_go_module(module: &str) -> String {
    let mut out = String::with_capacity(module.len());
    for ch in module.chars() {
        if ch.is_ascii_uppercase() {
            out.push('!');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
