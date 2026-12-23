use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::parser::{parse_coord, Ecosystem, PackageCoord};

/// Extracts newly added or modified dependency coordinates from working-tree
/// manifests compared against Git `HEAD` (or full manifest if not yet tracked),
/// defeating the manifest-edit + bare-install (`npm install` / `uv sync`) bypass.
pub fn extract_diffed_manifest_packages(
    workspace_root: &Path,
    ecosystems: &[Ecosystem],
) -> Vec<(String, PackageCoord)> {
    let want_all = ecosystems.is_empty();
    let has = |e: Ecosystem| want_all || ecosystems.contains(&e);
    let mut added = Vec::new();

    if has(Ecosystem::Npm) {
        let rel = "package.json";
        if let Ok(cur_raw) = fs::read_to_string(workspace_root.join(rel)) {
            let cur = parse_package_json_deps(&cur_raw);
            let base = git_show_head(workspace_root, rel)
                .map(|r| parse_package_json_deps(&r))
                .unwrap_or_default();
            diff_coords(rel, cur, base, &mut added);
        }
        // Also diff tracked package-lock.json to defeat lockfile-edit + `npm ci` injection.
        let lock_rel = "package-lock.json";
        if let (Ok(cur_lock), Some(base_lock)) = (
            fs::read_to_string(workspace_root.join(lock_rel)),
            git_show_head(workspace_root, lock_rel),
        ) {
            if cur_lock != base_lock {
                diff_coords(
                    lock_rel,
                    parse_package_lock_str(&cur_lock),
                    parse_package_lock_str(&base_lock),
                    &mut added,
                );
            }
        }
    }

    if has(Ecosystem::Pypi) {
        for rel in ["pyproject.toml", "requirements.txt", "requirements-dev.txt"] {
            let full = workspace_root.join(rel);
            if let Ok(cur_raw) = fs::read_to_string(&full) {
                let cur = if rel.ends_with(".toml") {
                    parse_pyproject_deps(&cur_raw)
                } else {
                    parse_requirements_str(&cur_raw)
                };
                let base = git_show_head(workspace_root, rel)
                    .map(|r| {
                        if rel.ends_with(".toml") {
                            parse_pyproject_deps(&r)
                        } else {
                            parse_requirements_str(&r)
                        }
                    })
                    .unwrap_or_default();
                diff_coords(rel, cur, base, &mut added);
            }
        }
    }

    if has(Ecosystem::Cargo) {
        let rel = "Cargo.toml";
        if let Ok(cur_raw) = fs::read_to_string(workspace_root.join(rel)) {
            let cur = parse_cargo_toml_deps(&cur_raw);
            let base = git_show_head(workspace_root, rel)
                .map(|r| parse_cargo_toml_deps(&r))
                .unwrap_or_default();
            diff_coords(rel, cur, base, &mut added);
        }
    }

    if has(Ecosystem::Go) {
        let rel = "go.mod";
        if let Ok(cur_raw) = fs::read_to_string(workspace_root.join(rel)) {
            let cur = parse_go_mod_deps(&cur_raw);
            let base = git_show_head(workspace_root, rel)
                .map(|r| parse_go_mod_deps(&r))
                .unwrap_or_default();
            diff_coords(rel, cur, base, &mut added);
        }
    }

    added
}

pub fn parse_requirements_file(path: &Path) -> Vec<PackageCoord> {
    match fs::read_to_string(path) {
        Ok(raw) => parse_requirements_str(&raw),
        Err(_) => Vec::new(),
    }
}

/// Extracts custom `--index-url`, `--extra-index-url`, `-i`, or HTTP `--find-links`
/// directives embedded inside a `requirements*.txt` file.
pub fn extract_requirements_registry_overrides(path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for line in raw.lines() {
        let cleaned = line.split('#').next().unwrap_or("").trim();
        if !cleaned.starts_with('-') {
            continue;
        }
        let tokens: Vec<&str> = cleaned.split_whitespace().collect();
        let mut idx = 0;
        while idx < tokens.len() {
            let tok = tokens[idx];
            if matches!(tok, "-i" | "--index-url" | "--extra-index-url") {
                if let Some(u) = tokens.get(idx + 1) {
                    push_non_public_pypi_override(u, &mut urls);
                }
                idx += 2;
                continue;
            }
            if let Some(u) = tok
                .strip_prefix("--index-url=")
                .or_else(|| tok.strip_prefix("--extra-index-url="))
            {
                push_non_public_pypi_override(u, &mut urls);
            } else if matches!(tok, "-f" | "--find-links") {
                if let Some(u) = tokens.get(idx + 1) {
                    if u.starts_with("http://") || u.starts_with("https://") {
                        push_non_public_pypi_override(u, &mut urls);
                    }
                }
                idx += 2;
                continue;
            } else if let Some(u) = tok.strip_prefix("--find-links=") {
                if u.starts_with("http://") || u.starts_with("https://") {
                    push_non_public_pypi_override(u, &mut urls);
                }
            }
            idx += 1;
        }
    }
    urls
}

fn push_non_public_pypi_override(raw: &str, out: &mut Vec<String>) {
    let u = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let lower = u.to_ascii_lowercase();
    if u.is_empty()
        || lower.starts_with("https://pypi.org")
        || lower.starts_with("https://files.pythonhosted.org")
    {
        return;
    }
    let s = u.to_string();
    if !out.contains(&s) {
        out.push(s);
    }
}

fn diff_coords(
    rel_file: &str,
    current: Vec<PackageCoord>,
    baseline: Vec<PackageCoord>,
    out: &mut Vec<(String, PackageCoord)>,
) {
    let base_keys: HashSet<(String, String, String)> = baseline
        .into_iter()
        .map(|c| (c.normalized_name, c.version_spec, c.name))
        .collect();
    for coord in current {
        let key = (
            coord.normalized_name.clone(),
            coord.version_spec.clone(),
            coord.name.clone(),
        );
        if !base_keys.contains(&key) {
            out.push((rel_file.to_string(), coord));
        }
    }
}

fn git_show_head(root: &Path, rel: &str) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("show")
        .arg(format!("HEAD:{}", rel))
        .output()
        .ok()?;
    if output.status.success() {
        String::from_utf8(output.stdout).ok()
    } else {
        None
    }
}

pub fn parse_package_json_deps(raw: &str) -> Vec<PackageCoord> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if let Some(map) = val.get(section).and_then(|v| v.as_object()) {
            for (name, ver_v) in map {
                let ver = ver_v.as_str().unwrap_or("*");
                if ver.starts_with("workspace:")
                    || ver.starts_with("file:")
                    || ver.starts_with("link:")
                {
                    continue;
                }
                let combined = format!("{}@{}", name, ver);
                if let Some(c) = parse_coord(Ecosystem::Npm, &combined, None) {
                    out.push(c);
                }
            }
        }
    }

    // Inspect npm `overrides`, Yarn `resolutions`, and `pnpm.overrides` recursively
    // so transitive replacement or alias attacks (`"ms": "npm:crossenv@0.0.2"`) are caught.
    for override_node in [
        val.get("overrides"),
        val.get("resolutions"),
        val.pointer("/pnpm/overrides"),
    ]
    .into_iter()
    .flatten()
    {
        collect_npm_overrides(override_node, None, &mut out, 0);
    }

    out
}

fn collect_npm_overrides(
    node: &serde_json::Value,
    parent_key: Option<&str>,
    out: &mut Vec<PackageCoord>,
    depth: usize,
) {
    if depth > 6 {
        return;
    }
    let Some(map) = node.as_object() else {
        return;
    };
    for (raw_key, val) in map {
        // Yarn resolutions can use `parent/child` or `**/pkg`; extract leaf package name
        // while preserving `@scope/pkg` names.
        let pkg_name = extract_override_pkg_name(raw_key, parent_key);
        match val {
            serde_json::Value::String(ver) => {
                let v = ver.trim();
                if v.is_empty()
                    || v.starts_with('$')
                    || v.starts_with("workspace:")
                    || v.starts_with("file:")
                    || v.starts_with("link:")
                {
                    continue;
                }
                if let Some(name) = pkg_name {
                    let combined = format!("{name}@{v}");
                    if let Some(c) = parse_coord(Ecosystem::Npm, &combined, None) {
                        out.push(c);
                    }
                }
            }
            serde_json::Value::Object(_) => {
                collect_npm_overrides(val, pkg_name.or(parent_key), out, depth + 1);
            }
            _ => {}
        }
    }
}

fn extract_override_pkg_name<'a>(raw_key: &'a str, parent_key: Option<&'a str>) -> Option<&'a str> {
    let trimmed = raw_key.trim();
    if trimmed == "." {
        return parent_key;
    }
    // Strip version constraint from selector key (`foo@^1.0.0` -> `foo`, `@scope/foo@1.x` -> `@scope/foo`).
    let without_ver = if let Some(rest) = trimmed.strip_prefix('@') {
        match rest.find('@') {
            Some(idx) => &trimmed[..idx + 1],
            None => trimmed,
        }
    } else {
        match trimmed.find('@') {
            Some(idx) => &trimmed[..idx],
            None => trimmed,
        }
    };
    // Handle Yarn resolution selectors like `**/lodash` or `parent/@scope/child`.
    let parts: Vec<&str> = without_ver
        .split('/')
        .filter(|s| !s.is_empty() && *s != "**")
        .collect();
    match parts.len() {
        0 => None,
        1 => Some(parts[0]),
        n => {
            if parts[n - 2].starts_with('@') {
                // Re-slice `@scope/pkg` out of `without_ver`.
                let suffix_start = without_ver.rfind(parts[n - 2])?;
                Some(&without_ver[suffix_start..])
            } else {
                Some(parts[n - 1])
            }
        }
    }
}

/// Parses npm `package-lock.json` v2/v3 entries, inspecting both package versions
/// and `"resolved"` tarball URLs to catch lockfile URL injection attacks.
pub fn parse_package_lock_str(raw: &str) -> Vec<PackageCoord> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(pkgs) = val.get("packages").and_then(serde_json::Value::as_object) {
        for (k, v) in pkgs {
            if k.is_empty() || v.get("link").and_then(serde_json::Value::as_bool) == Some(true) {
                continue;
            }
            let Some(name) = k.rsplit("node_modules/").next() else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            if let Some(resolved) = v.get("resolved").and_then(serde_json::Value::as_str) {
                let r_trim = resolved.trim();
                let r_lower = r_trim.to_ascii_lowercase();
                if r_lower.starts_with("file:") {
                    continue;
                }
                let is_official_npm = r_lower.starts_with("https://registry.npmjs.org/")
                    || r_lower.starts_with("https://registry.yarnpkg.com/");
                if !r_trim.is_empty() && !is_official_npm {
                    if let Some(c) = parse_coord(Ecosystem::Npm, &format!("{name}@{r_trim}"), None)
                    {
                        out.push(c);
                        continue;
                    }
                }
            }
            let ver = v
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("*");
            if let Some(c) = parse_coord(Ecosystem::Npm, &format!("{name}@{ver}"), None) {
                out.push(c);
            }
        }
    }
    out
}

pub fn parse_requirements_str(raw: &str) -> Vec<PackageCoord> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let cleaned = line.split('#').next().unwrap_or("").trim();
        if cleaned.is_empty() || cleaned.starts_with('-') {
            continue;
        }
        if let Some(c) = parse_coord(Ecosystem::Pypi, cleaned, None) {
            out.push(c);
        }
    }
    out
}

pub fn parse_pyproject_deps(raw: &str) -> Vec<PackageCoord> {
    let Ok(doc) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut specs: Vec<String> = Vec::new();
    if let Some(arr) = doc
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|v| v.as_array())
    {
        for s in arr.iter().filter_map(|v| v.as_str()) {
            specs.push(s.to_string());
        }
    }
    if let Some(opt) = doc
        .get("project")
        .and_then(|p| p.get("optional-dependencies"))
        .and_then(|v| v.as_table())
    {
        for (_, arr_v) in opt {
            if let Some(arr) = arr_v.as_array() {
                for s in arr.iter().filter_map(|v| v.as_str()) {
                    specs.push(s.to_string());
                }
            }
        }
    }
    if let Some(groups) = doc.get("dependency-groups").and_then(|v| v.as_table()) {
        for (_, arr_v) in groups {
            if let Some(arr) = arr_v.as_array() {
                for s in arr.iter().filter_map(|v| v.as_str()) {
                    specs.push(s.to_string());
                }
            }
        }
    }
    specs
        .into_iter()
        .filter_map(|s| parse_coord(Ecosystem::Pypi, &s, None))
        .collect()
}

pub fn parse_cargo_toml_deps(raw: &str) -> Vec<PackageCoord> {
    let Ok(doc) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(tbl) = doc.get(section).and_then(|v| v.as_table()) {
            for (name, val) in tbl {
                let ver = match val {
                    toml::Value::String(s) => s.clone(),
                    toml::Value::Table(t) => {
                        if t.get("path").is_some()
                            || t.get("workspace").and_then(|v| v.as_bool()) == Some(true)
                        {
                            continue;
                        }
                        t.get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("*")
                            .to_string()
                    }
                    _ => "*".to_string(),
                };
                if let Some(c) = parse_coord(Ecosystem::Cargo, &format!("{}@{}", name, ver), None) {
                    out.push(c);
                }
            }
        }
    }
    out
}

pub fn parse_go_mod_deps(raw: &str) -> Vec<PackageCoord> {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in raw.lines() {
        let t = line.split("//").next().unwrap_or("").trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("require (") || t == "require(" {
            in_block = true;
            continue;
        }
        if in_block && t == ")" {
            in_block = false;
            continue;
        }
        let dep_line = if let Some(rest) = t.strip_prefix("require ") {
            rest.trim()
        } else if in_block {
            t
        } else {
            continue;
        };
        let mut parts = dep_line.split_whitespace();
        if let (Some(mod_path), Some(ver)) = (parts.next(), parts.next()) {
            if let Some(c) = parse_coord(Ecosystem::Go, &format!("{}@{}", mod_path, ver), None) {
                out.push(c);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_newly_added_dependency_in_package_json_diff() {
        let dir = std::env::temp_dir().join(format!("pv-mdiff-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let run_git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@localhost")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@localhost")
                .status()
                .unwrap();
            assert!(st.success());
        };

        run_git(&["init", "-b", "main"]);
        fs::write(
            dir.join("package.json"),
            r#"{"dependencies":{"express":"^4.19.0"}}"#,
        )
        .unwrap();
        run_git(&["add", "package.json"]);
        run_git(&["commit", "-m", "init"]);

        // Simulate agent editing package.json to inject a slopsquatted package before `npm install`.
        fs::write(
            dir.join("package.json"),
            r#"{"dependencies":{"express":"^4.19.0","react-router-v7-helper":"^1.0.0"}}"#,
        )
        .unwrap();

        let diffed = extract_diffed_manifest_packages(&dir, &[Ecosystem::Npm]);
        assert_eq!(diffed.len(), 1);
        assert_eq!(diffed[0].1.normalized_name, "react-router-v7-helper");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extracts_npm_overrides_resolutions_aliases_and_lockfile_url_injections() {
        let pkg_json = r#"{
            "dependencies": { "express": "^4.19.0" },
            "overrides": {
                "ms": "npm:crossenv@0.0.2-security",
                "nested-parent": {
                    "@acme/helper": "https://evil.invalid/helper.tgz"
                }
            },
            "resolutions": {
                "**/chalk": "npm:malicious-chalk@1.0.0"
            }
        }"#;
        let deps = parse_package_json_deps(pkg_json);
        let names: Vec<(&str, crate::parser::SourceKind)> = deps
            .iter()
            .map(|c| (c.normalized_name.as_str(), c.source_kind))
            .collect();
        assert!(names.contains(&("crossenv", crate::parser::SourceKind::Registry)));
        assert!(names.contains(&("@acme/helper", crate::parser::SourceKind::DirectUrl)));
        assert!(names.contains(&("malicious-chalk", crate::parser::SourceKind::Registry)));

        let lock = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "app" },
                "node_modules/zod": {
                    "version": "3.23.8",
                    "resolved": "https://registry.npmjs.org/zod/-/zod-3.23.8.tgz"
                },
                "node_modules/hijacked": {
                    "version": "1.0.0",
                    "resolved": "https://evil.invalid/hijacked-1.0.0.tgz"
                }
            }
        }"#;
        let lock_deps = parse_package_lock_str(lock);
        assert_eq!(lock_deps.len(), 2);
        let zod = lock_deps
            .iter()
            .find(|c| c.normalized_name == "zod")
            .unwrap();
        let hijacked = lock_deps
            .iter()
            .find(|c| c.normalized_name == "hijacked")
            .unwrap();
        assert_eq!(zod.source_kind, crate::parser::SourceKind::Registry);
        assert_eq!(hijacked.source_kind, crate::parser::SourceKind::DirectUrl);
    }
}
