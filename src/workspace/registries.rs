use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;

use crate::output::redact_url_credentials;
use crate::parser::Ecosystem;

pub const DEFAULT_NPM_REGISTRY: &str = "https://registry.npmjs.org/";
pub const DEFAULT_PYPI_REGISTRY: &str = "https://pypi.org/simple/";
pub const DEFAULT_CARGO_REGISTRY: &str = "https://index.crates.io/";
pub const DEFAULT_GO_PROXY: &str = "https://proxy.golang.org/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryRoute {
    pub registry_url: String,
    pub is_private: bool,
    pub check_dependency_confusion: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RegistryConfig {
    pub npm_default: Option<String>,
    pub npm_scoped: HashMap<String, String>,
    pub pypi_index: Option<String>,
    pub pypi_extra_indexes: Vec<String>,
    pub go_private_patterns: Vec<String>,
}

impl RegistryConfig {
    pub fn load(workspace_root: &Path) -> Self {
        let mut cfg = Self::default();

        if let Ok(home) = env::var("HOME") {
            cfg.parse_npmrc(&Path::new(&home).join(".npmrc"));
        }
        cfg.parse_npmrc(&workspace_root.join(".npmrc"));
        cfg.parse_pip_and_uv(workspace_root);

        if let Ok(gp) = env::var("GOPRIVATE") {
            for pat in gp.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                cfg.go_private_patterns.push(pat.to_string());
            }
        }
        if let Ok(idx) = env::var("PIP_INDEX_URL") {
            if !idx.trim().is_empty() {
                cfg.pypi_index = Some(redact_url_credentials(&idx));
            }
        }
        if let Ok(extra) = env::var("PIP_EXTRA_INDEX_URL") {
            for item in extra.split_whitespace() {
                cfg.pypi_extra_indexes.push(redact_url_credentials(item));
            }
        }
        cfg
    }

    fn parse_npmrc(&mut self, path: &Path) {
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            // Never read or store auth tokens, passwords, or cert fields from .npmrc.
            if key.contains("_auth") || key.contains("password") || key.contains("token") {
                continue;
            }
            let val = redact_url_credentials(raw_val.trim().trim_matches('"'));
            if key.eq_ignore_ascii_case("registry") && !val.is_empty() {
                self.npm_default = Some(val);
            } else if key.starts_with('@') && key.ends_with(":registry") {
                let scope = key.trim_end_matches(":registry").to_ascii_lowercase();
                self.npm_scoped.insert(scope, val);
            }
        }
    }

    fn parse_pip_and_uv(&mut self, workspace_root: &Path) {
        for cand in [
            workspace_root.join("pip.conf"),
            workspace_root.join("pip.ini"),
        ] {
            if let Ok(raw) = fs::read_to_string(cand) {
                for line in raw.lines() {
                    let t = line.trim();
                    if let Some((k, v)) = t.split_once('=') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = redact_url_credentials(v.trim());
                        if key == "index-url" && !val.is_empty() {
                            self.pypi_index = Some(val);
                        } else if key == "extra-index-url" && !val.is_empty() {
                            self.pypi_extra_indexes.push(val);
                        }
                    }
                }
            }
        }

        if let Ok(raw) = fs::read_to_string(workspace_root.join("pyproject.toml")) {
            if let Ok(doc) = raw.parse::<toml::Value>() {
                if let Some(indexes) = doc
                    .get("tool")
                    .and_then(|t| t.get("uv"))
                    .and_then(|u| u.get("index"))
                    .and_then(|i| i.as_array())
                {
                    for idx in indexes {
                        if let Some(u) = idx.get("url").and_then(|v| v.as_str()) {
                            let clean = redact_url_credentials(u);
                            if idx
                                .get("default")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                            {
                                self.pypi_index = Some(clean);
                            } else {
                                self.pypi_extra_indexes.push(clean);
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn resolve(&self, eco: Ecosystem, pkg_name: &str) -> RegistryRoute {
        match eco {
            Ecosystem::Npm => {
                if let Some(scope) = pkg_name.split('/').next().filter(|s| s.starts_with('@')) {
                    if let Some(reg) = self.npm_scoped.get(&scope.to_ascii_lowercase()) {
                        let is_priv = !is_public_npm_url(reg);
                        return RegistryRoute {
                            registry_url: reg.clone(),
                            is_private: is_priv,
                            check_dependency_confusion: is_priv,
                        };
                    }
                }
                let reg = self
                    .npm_default
                    .clone()
                    .unwrap_or_else(|| DEFAULT_NPM_REGISTRY.to_string());
                let is_priv = !is_public_npm_url(&reg);
                RegistryRoute {
                    registry_url: reg,
                    is_private: is_priv,
                    check_dependency_confusion: is_priv,
                }
            }
            Ecosystem::Pypi => {
                let reg = self
                    .pypi_index
                    .clone()
                    .unwrap_or_else(|| DEFAULT_PYPI_REGISTRY.to_string());
                let is_priv = !is_public_pypi_url(&reg);
                let has_priv_extra = self
                    .pypi_extra_indexes
                    .iter()
                    .any(|u| !is_public_pypi_url(u));
                RegistryRoute {
                    registry_url: reg,
                    is_private: is_priv,
                    check_dependency_confusion: is_priv || has_priv_extra,
                }
            }
            Ecosystem::Cargo => RegistryRoute {
                registry_url: DEFAULT_CARGO_REGISTRY.to_string(),
                is_private: false,
                check_dependency_confusion: false,
            },
            Ecosystem::Go => {
                let is_priv = self
                    .go_private_patterns
                    .iter()
                    .any(|p| glob_prefix_match(p, pkg_name));
                RegistryRoute {
                    registry_url: if is_priv {
                        "direct:GOPRIVATE".to_string()
                    } else {
                        DEFAULT_GO_PROXY.to_string()
                    },
                    is_private: is_priv,
                    check_dependency_confusion: false,
                }
            }
        }
    }

    /// Returns true if `raw_url` matches the host of a registry explicitly
    /// configured in the user's or workspace's `.npmrc`, `pip.conf`, or `pyproject.toml`.
    pub fn is_configured_registry_url(&self, raw_url: &str) -> bool {
        let Some(target_host) = extract_host(raw_url) else {
            return false;
        };
        let mut known = Vec::new();
        if let Some(ref d) = self.npm_default {
            known.push(d.as_str());
        }
        for v in self.npm_scoped.values() {
            known.push(v.as_str());
        }
        if let Some(ref p) = self.pypi_index {
            known.push(p.as_str());
        }
        for e in &self.pypi_extra_indexes {
            known.push(e.as_str());
        }
        known
            .into_iter()
            .any(|u| extract_host(u).map(|h| h == target_host).unwrap_or(false))
    }
}

fn extract_host(raw: &str) -> Option<String> {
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

fn is_public_npm_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("registry.npmjs.org") || lower.contains("registry.yarnpkg.com")
}

fn is_public_pypi_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("pypi.org") || lower.contains("files.pythonhosted.org")
}

fn glob_prefix_match(pattern: &str, value: &str) -> bool {
    let clean = pattern.trim_end_matches("/*").trim_end_matches('*');
    !clean.is_empty() && value.starts_with(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_private_npmrc_and_never_exposes_tokens() {
        let dir = std::env::temp_dir().join(format!("pv-reg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(
            dir.join(".npmrc"),
            "@acme:registry=https://bot:topsecret123@npm.acme.internal/\n//npm.acme.internal/:_authToken=npm_SUPERSECRET\n",
        )
        .unwrap();

        let cfg = RegistryConfig::load(&dir);
        let route = cfg.resolve(Ecosystem::Npm, "@acme/payments-sdk");
        assert!(route.is_private);
        assert!(route.check_dependency_confusion);
        assert_eq!(route.registry_url, "https://***@npm.acme.internal/");
        assert!(!route.registry_url.contains("topsecret123"));
        assert!(!route.registry_url.contains("SUPERSECRET"));

        let pub_route = cfg.resolve(Ecosystem::Npm, "lodash");
        assert!(!pub_route.is_private);

        let _ = fs::remove_dir_all(&dir);
    }
}
