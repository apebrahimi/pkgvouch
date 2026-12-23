use std::fs;
use std::path::Path;

use chrono::DateTime;
use serde::{Deserialize, Serialize};

use crate::corpus::cache::now_epoch_secs;
use crate::parser::{normalize_pypi_name, Ecosystem};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    Strict,
    #[default]
    Balanced,
    Audit,
}

impl PolicyMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Some(PolicyMode::Strict),
            "balanced" => Some(PolicyMode::Balanced),
            "audit" => Some(PolicyMode::Audit),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyMode::Strict => "strict",
            PolicyMode::Balanced => "balanced",
            PolicyMode::Audit => "audit",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowRule {
    pub ecosystem: String,
    pub name: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

impl AllowRule {
    pub fn is_active(&self) -> bool {
        let Some(exp) = self.expires_at.as_deref() else {
            return true;
        };
        let Ok(dt) = DateTime::parse_from_rfc3339(exp) else {
            // Unparsable expiry date fails closed (rule treated as expired).
            return false;
        };
        let now = now_epoch_secs();
        u64::try_from(dt.timestamp())
            .map(|t| t > now)
            .unwrap_or(false)
    }

    pub fn matches(&self, eco: Ecosystem, normalized_name: &str) -> bool {
        let Some(rule_eco) = Ecosystem::parse(&self.ecosystem) else {
            return false;
        };
        if rule_eco != eco {
            return false;
        }
        let norm_rule = match eco {
            Ecosystem::Pypi => normalize_pypi_name(&self.name),
            Ecosystem::Cargo => self.name.trim().to_ascii_lowercase().replace('_', "-"),
            Ecosystem::Npm => self.name.trim().to_ascii_lowercase(),
            Ecosystem::Go => self.name.trim().to_string(),
        };
        norm_rule == normalized_name
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub mode: PolicyMode,
    pub min_package_age_hours: u64,
    pub block_install_scripts: bool,
    pub block_vulnerabilities: bool,
    pub require_provenance_for_new_packages: bool,
    pub inspect_archives: bool,
    pub timeout_ms: u64,
    pub offline: bool,
    pub private_scopes: Vec<String>,
    pub trusted_registries: Vec<String>,
    pub allow: Vec<AllowRule>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Balanced,
            min_package_age_hours: 72,
            block_install_scripts: false,
            block_vulnerabilities: false,
            require_provenance_for_new_packages: true,
            inspect_archives: true,
            timeout_ms: 4000,
            offline: false,
            private_scopes: Vec::new(),
            trusted_registries: Vec::new(),
            allow: Vec::new(),
        }
    }
}

impl PolicyConfig {
    pub fn load(workspace_root: &Path) -> Self {
        let candidates = [
            workspace_root.join(".pkgvouch.toml"),
            workspace_root.join("pkgvouch.toml"),
        ];
        for path in candidates {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(cfg) = toml::from_str::<PolicyConfig>(&raw) {
                    return cfg;
                }
            }
        }
        Self::default()
    }

    pub fn apply_mode_override(&mut self, mode: PolicyMode) {
        self.mode = mode;
        if mode == PolicyMode::Strict {
            self.min_package_age_hours = self.min_package_age_hours.max(168);
            self.block_install_scripts = true;
            self.block_vulnerabilities = true;
        }
    }

    pub fn effective_min_age_hours(&self) -> u64 {
        match self.mode {
            PolicyMode::Strict => self.min_package_age_hours.max(168),
            PolicyMode::Balanced | PolicyMode::Audit => self.min_package_age_hours,
        }
    }

    pub fn is_allowlisted(&self, eco: Ecosystem, normalized_name: &str) -> Option<&AllowRule> {
        self.allow
            .iter()
            .find(|r| r.is_active() && r.matches(eco, normalized_name))
    }

    pub fn matches_private_scope(&self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        self.private_scopes.iter().any(|p| {
            let pat = p.trim().to_ascii_lowercase();
            !pat.is_empty() && lower.starts_with(&pat)
        })
    }

    pub fn is_trusted_registry_url(&self, raw_url: &str) -> bool {
        let Some(target_host) = extract_url_host(raw_url) else {
            return false;
        };
        self.trusted_registries.iter().any(|trusted| {
            extract_url_host(trusted)
                .map(|h| h == target_host)
                .unwrap_or(false)
        })
    }
}

fn extract_url_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let after = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let authority = after.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = host_port.split(':').next()?.trim().to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_expiry_on_allowlist_rules() {
        let active = AllowRule {
            ecosystem: "pypi".to_string(),
            name: "My_Internal_Pkg".to_string(),
            reason: "internal build".to_string(),
            expires_at: Some("2099-01-01T00:00:00Z".to_string()),
        };
        assert!(active.is_active());
        assert!(active.matches(Ecosystem::Pypi, "my-internal-pkg"));

        let expired = AllowRule {
            ecosystem: "pypi".to_string(),
            name: "old-exception".to_string(),
            reason: "legacy".to_string(),
            expires_at: Some("2020-01-01T00:00:00Z".to_string()),
        };
        assert!(!expired.is_active());
    }
}
