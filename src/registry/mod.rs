pub mod cargo;
pub mod golang;
pub mod npm;
pub mod osv;
pub mod pypi;

use std::fmt;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::Client;

use crate::corpus::cache::now_epoch_secs;
use crate::parser::{Ecosystem, PackageCoord};
use crate::version::VERSION;

#[derive(Debug, Clone)]
pub struct RegistryEndpoints {
    pub npm_base: String,
    pub pypi_base: String,
    pub cargo_index_base: String,
    pub cargo_api_base: String,
    pub goproxy_base: String,
    pub gosumdb_base: String,
    pub osv_base: String,
}

impl Default for RegistryEndpoints {
    fn default() -> Self {
        Self::from_env()
    }
}

impl RegistryEndpoints {
    pub fn from_env() -> Self {
        Self {
            npm_base: env_or("PKGVOUCH_NPM_REGISTRY", "https://registry.npmjs.org"),
            pypi_base: env_or("PKGVOUCH_PYPI_URL", "https://pypi.org"),
            cargo_index_base: env_or("PKGVOUCH_CARGO_INDEX", "https://index.crates.io"),
            cargo_api_base: env_or("PKGVOUCH_CARGO_API", "https://crates.io"),
            goproxy_base: env_or("PKGVOUCH_GOPROXY", "https://proxy.golang.org"),
            gosumdb_base: env_or("PKGVOUCH_GOSUMDB", "https://sum.golang.org"),
            osv_base: env_or("PKGVOUCH_OSV_URL", "https://api.osv.dev"),
        }
    }

    pub fn public_base_for(&self, eco: Ecosystem) -> &str {
        match eco {
            Ecosystem::Npm => &self.npm_base,
            Ecosystem::Pypi => &self.pypi_base,
            Ecosystem::Cargo => &self.cargo_api_base,
            Ecosystem::Go => &self.goproxy_base,
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    match std::env::var(key) {
        Ok(val) if !val.trim().is_empty() => val.trim().trim_end_matches('/').to_string(),
        _ => default.to_string(),
    }
}

#[derive(Debug, Clone)]
pub enum RegistryError {
    Timeout(String),
    Network(String),
    HttpStatus(u16, String),
    Parse(String),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::Timeout(m) => write!(f, "registry timeout: {m}"),
            RegistryError::Network(m) => write!(f, "registry network error: {m}"),
            RegistryError::HttpStatus(code, m) => write!(f, "registry HTTP {code}: {m}"),
            RegistryError::Parse(m) => write!(f, "registry response parse error: {m}"),
        }
    }
}

impl std::error::Error for RegistryError {}

/// Strictly structured security metadata returned by registry adapters.
/// Free-text author/description/README fields are intentionally excluded to
/// prevent untrusted prompt-injection strings from entering the policy layer.
#[derive(Debug, Clone, Default)]
pub struct RegistryMetadata {
    pub exists: bool,
    pub latest_version: Option<String>,
    pub first_published_epoch: Option<u64>,
    pub age_hours: Option<u64>,
    pub provenance_verified: bool,
    pub provenance_repo: Option<String>,
    pub provenance_regressed: bool,
    pub has_install_script: bool,
    pub install_script_newly_added: bool,
    pub yanked_or_security_holding: bool,
    pub inline_install_scripts: Vec<(String, String)>,
    pub sdist_only: bool,
    pub artifact_url: Option<String>,
    pub etag: Option<String>,
}

pub struct RegistryClient {
    http: Client,
    pub endpoints: RegistryEndpoints,
    pub timeout: Duration,
}

impl RegistryClient {
    pub fn new(endpoints: RegistryEndpoints, timeout_ms: u64) -> Result<Self, RegistryError> {
        let timeout = Duration::from_millis(timeout_ms.max(200));
        let user_agent = format!("pkgvouch/{VERSION} (https://github.com/apebrahimi/pkgvouch)");
        let http = Client::builder()
            .user_agent(user_agent)
            .connect_timeout(timeout.min(Duration::from_millis(2000)))
            .timeout(timeout)
            .build()
            .map_err(|e| RegistryError::Network(e.to_string()))?;

        Ok(Self {
            http,
            endpoints,
            timeout,
        })
    }

    pub fn http(&self) -> &Client {
        &self.http
    }

    /// Queries the appropriate upstream registry (or private registry override)
    /// for structured existence, publication age, install hooks, and provenance.
    pub async fn fetch_metadata(
        &self,
        coord: &PackageCoord,
        registry_override: Option<&str>,
    ) -> Result<RegistryMetadata, RegistryError> {
        self.fetch_metadata_with_hint(coord, registry_override, false)
            .await
    }

    pub async fn fetch_metadata_with_hint(
        &self,
        coord: &PackageCoord,
        registry_override: Option<&str>,
        is_top_package: bool,
    ) -> Result<RegistryMetadata, RegistryError> {
        let fut = async {
            match coord.ecosystem {
                Ecosystem::Npm => {
                    let base = registry_override
                        .unwrap_or(&self.endpoints.npm_base)
                        .trim_end_matches('/');
                    npm::fetch_npm(&self.http, base, coord, is_top_package).await
                }
                Ecosystem::Pypi => {
                    let base = registry_override
                        .unwrap_or(&self.endpoints.pypi_base)
                        .trim_end_matches('/');
                    pypi::fetch_pypi(&self.http, base, coord).await
                }
                Ecosystem::Cargo => {
                    cargo::fetch_cargo(
                        &self.http,
                        &self.endpoints.cargo_index_base,
                        &self.endpoints.cargo_api_base,
                        coord,
                    )
                    .await
                }
                Ecosystem::Go => {
                    golang::fetch_go(
                        &self.http,
                        &self.endpoints.goproxy_base,
                        &self.endpoints.gosumdb_base,
                        coord,
                    )
                    .await
                }
            }
        };

        tokio::time::timeout(self.timeout, fut).await.map_err(|_| {
            RegistryError::Timeout(format!("exceeded {} ms", self.timeout.as_millis()))
        })?
    }

    /// Checks whether a package name exists on the public upstream registry
    /// (used for Dependency Confusion detection on scoped/private packages).
    pub async fn exists_on_public(&self, coord: &PackageCoord) -> Result<bool, RegistryError> {
        let meta = self.fetch_metadata(coord, None).await?;
        Ok(meta.exists)
    }

    /// Queries OSV batch API for known malware (`MAL-*`) and critical advisories.
    pub async fn query_osv_batch(
        &self,
        coords: &[PackageCoord],
    ) -> Result<Vec<Vec<String>>, RegistryError> {
        let fut = osv::query_batch(&self.http, &self.endpoints.osv_base, coords);
        tokio::time::timeout(self.timeout, fut).await.map_err(|_| {
            RegistryError::Timeout(format!("osv exceeded {} ms", self.timeout.as_millis()))
        })?
    }

    /// Downloads a bounded package archive into memory (never touching disk).
    pub async fn fetch_archive_bytes(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RegistryError> {
        let fut = async {
            let mut resp = self
                .http
                .get(url)
                .send()
                .await
                .map_err(|e| RegistryError::Network(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(RegistryError::HttpStatus(
                    resp.status().as_u16(),
                    "archive download failed".to_string(),
                ));
            }
            if let Some(len) = resp.content_length() {
                if len as usize > max_bytes {
                    return Err(RegistryError::Parse(format!(
                        "archive size {len} exceeds {max_bytes} byte cap"
                    )));
                }
            }
            let mut buf = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| RegistryError::Network(e.to_string()))?
            {
                if buf.len() + chunk.len() > max_bytes {
                    return Err(RegistryError::Parse(format!(
                        "archive stream exceeded {max_bytes} byte cap"
                    )));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(buf)
        };
        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| RegistryError::Timeout("archive download timed out".to_string()))?
    }
}

pub(crate) fn format_reqwest_err(e: &reqwest::Error) -> String {
    use std::error::Error;
    let mut msg = e.to_string();
    let mut cur = e.source();
    while let Some(src) = cur {
        msg.push_str(": ");
        msg.push_str(&src.to_string());
        cur = src.source();
    }
    msg
}

pub(crate) fn parse_rfc3339_epoch(ts: &str) -> Option<u64> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
        return u64::try_from(dt.timestamp()).ok();
    }
    // PyPI sometimes omits trailing 'Z' on naive UTC ISO timestamps.
    let with_z = format!("{ts}Z");
    DateTime::parse_from_rfc3339(&with_z)
        .ok()
        .and_then(|dt| u64::try_from(dt.timestamp()).ok())
}

pub(crate) fn compute_age_hours(first_epoch: Option<u64>) -> Option<u64> {
    let first = first_epoch?;
    let now = now_epoch_secs().max(Utc::now().timestamp().max(0) as u64);
    Some(now.saturating_sub(first) / 3600)
}

pub(crate) fn sanitize_repo_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches("git+");
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '-' | '_'))
        .take(160)
        .collect();
    if clean.starts_with("https://") || clean.starts_with("http://") {
        Some(clean)
    } else {
        None
    }
}
