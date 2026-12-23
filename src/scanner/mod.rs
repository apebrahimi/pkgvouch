use std::fs;
use std::path::Path;

use crate::parser::{parse_coord, Ecosystem, PackageCoord};
use crate::workspace::{
    extract_diffed_manifest_packages, parse_package_json_deps as parse_pkg_json_str,
    parse_package_lock_str, parse_requirements_file,
};

/// Collects package coordinates from lockfiles and manifests inside `root`.
/// When `manifests_diff_only` is true, inspects only newly added dependencies
/// in git-modified or staged manifests.
pub fn scan_directory(root: &Path, manifests_diff_only: bool) -> Vec<PackageCoord> {
    if manifests_diff_only {
        let all = [
            Ecosystem::Npm,
            Ecosystem::Pypi,
            Ecosystem::Cargo,
            Ecosystem::Go,
        ];
        return extract_diffed_manifest_packages(root, &all)
            .into_iter()
            .map(|(_, c)| c)
            .collect();
    }

    let mut coords = Vec::new();

    let pkg_lock = root.join("package-lock.json");
    if pkg_lock.is_file() {
        coords.extend(parse_package_lock(&pkg_lock));
    }
    let pkg_json = root.join("package.json");
    if pkg_json.is_file() {
        coords.extend(parse_package_json_deps(&pkg_json));
    }

    let pnpm_lock = root.join("pnpm-lock.yaml");
    if pnpm_lock.is_file() {
        coords.extend(parse_pnpm_lock(&pnpm_lock));
    }

    let uv_lock = root.join("uv.lock");
    if uv_lock.is_file() {
        coords.extend(parse_uv_lock(&uv_lock));
    }

    let pyproject = root.join("pyproject.toml");
    if pyproject.is_file() && !uv_lock.is_file() {
        coords.extend(parse_pyproject_deps(&pyproject));
    }

    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                if fname.starts_with("requirements") && fname.ends_with(".txt") {
                    coords.extend(parse_requirements_file(&p));
                }
            }
        }
    }

    let cargo_lock = root.join("Cargo.lock");
    if cargo_lock.is_file() {
        coords.extend(parse_cargo_lock(&cargo_lock));
    } else {
        let cargo_toml = root.join("Cargo.toml");
        if cargo_toml.is_file() {
            coords.extend(parse_cargo_toml_deps(&cargo_toml));
        }
    }

    let go_mod = root.join("go.mod");
    if go_mod.is_file() {
        coords.extend(parse_go_mod(&go_mod));
    }

    coords
}

pub fn scan_single_file(path: &Path) -> Vec<PackageCoord> {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    match fname.as_str() {
        "package-lock.json" => parse_package_lock(path),
        "package.json" => parse_package_json_deps(path),
        "pnpm-lock.yaml" => parse_pnpm_lock(path),
        "uv.lock" => parse_uv_lock(path),
        "pyproject.toml" => parse_pyproject_deps(path),
        "cargo.lock" => parse_cargo_lock(path),
        "cargo.toml" => parse_cargo_toml_deps(path),
        "go.mod" => parse_go_mod(path),
        "go.sum" => parse_go_sum(path),
        _ if fname.ends_with(".txt") => parse_requirements_file(path),
        _ => Vec::new(),
    }
}

fn parse_package_lock(path: &Path) -> Vec<PackageCoord> {
    match fs::read_to_string(path) {
        Ok(raw) => parse_package_lock_str(&raw),
        Err(_) => Vec::new(),
    }
}

fn parse_package_json_deps(path: &Path) -> Vec<PackageCoord> {
    match fs::read_to_string(path) {
        Ok(raw) => parse_pkg_json_str(&raw),
        Err(_) => Vec::new(),
    }
}

fn parse_pnpm_lock(path: &Path) -> Vec<PackageCoord> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in raw.lines() {
        if line == "packages:" {
            in_packages = true;
            continue;
        }
        if in_packages && !line.starts_with(' ') && !line.trim().is_empty() {
            in_packages = false;
        }
        if in_packages && line.starts_with("  ") && !line.starts_with("    ") {
            let trimmed = line.trim().trim_end_matches(':').trim_matches(['\'', '"']);
            let key = trimmed.trim_start_matches('/');
            let base = key.split('(').next().unwrap_or(key);
            if let Some(c) = parse_coord(Ecosystem::Npm, base, None) {
                out.push(c);
            }
        }
    }
    out
}

fn parse_uv_lock(path: &Path) -> Vec<PackageCoord> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(pkgs) = doc.get("package").and_then(toml::Value::as_array) {
        for p in pkgs {
            let Some(name) = p.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let ver = p
                .get("version")
                .and_then(toml::Value::as_str)
                .unwrap_or("*");
            let spec = if ver == "*" {
                name.to_string()
            } else {
                format!("{name}=={ver}")
            };
            if let Some(c) = parse_coord(Ecosystem::Pypi, &spec, None) {
                out.push(c);
            }
        }
    }
    out
}

fn parse_pyproject_deps(path: &Path) -> Vec<PackageCoord> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(deps) = doc
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_array)
    {
        for d in deps.iter().filter_map(toml::Value::as_str) {
            if let Some(c) = parse_coord(Ecosystem::Pypi, d, None) {
                out.push(c);
            }
        }
    }
    out
}

fn parse_cargo_lock(path: &Path) -> Vec<PackageCoord> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(pkgs) = doc.get("package").and_then(toml::Value::as_array) {
        for p in pkgs {
            if p.get("source").is_none() {
                // Local workspace crate entry in Cargo.lock.
                continue;
            }
            let Some(name) = p.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let ver = p
                .get("version")
                .and_then(toml::Value::as_str)
                .unwrap_or("*");
            if let Some(c) = parse_coord(Ecosystem::Cargo, &format!("{name}@{ver}"), None) {
                out.push(c);
            }
        }
    }
    out
}

fn parse_cargo_toml_deps(path: &Path) -> Vec<PackageCoord> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(doc) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(tbl) = doc.get(section).and_then(toml::Value::as_table) {
            for (k, v) in tbl {
                if v.get("path").is_some() || v.get("workspace").is_some() {
                    continue;
                }
                let ver = v
                    .as_str()
                    .or_else(|| v.get("version").and_then(toml::Value::as_str))
                    .unwrap_or("*");
                if let Some(c) = parse_coord(Ecosystem::Cargo, &format!("{k}@{ver}"), None) {
                    out.push(c);
                }
            }
        }
    }
    out
}

fn parse_go_mod(path: &Path) -> Vec<PackageCoord> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut in_req = false;
    for line in raw.lines() {
        let t = line.split("//").next().unwrap_or("").trim();
        if t.starts_with("require (") {
            in_req = true;
            continue;
        }
        if in_req && t == ")" {
            in_req = false;
            continue;
        }
        let body = if let Some(rest) = t.strip_prefix("require ") {
            rest.trim()
        } else if in_req {
            t
        } else {
            continue;
        };
        let mut parts = body.split_whitespace();
        if let (Some(m), Some(v)) = (parts.next(), parts.next()) {
            if let Some(c) = parse_coord(Ecosystem::Go, &format!("{m}@{v}"), None) {
                out.push(c);
            }
        }
    }
    out
}

fn parse_go_sum(path: &Path) -> Vec<PackageCoord> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(m), Some(v)) = (parts.next(), parts.next()) {
            let ver = v.trim_end_matches("/go.mod");
            if let Some(c) = parse_coord(Ecosystem::Go, &format!("{m}@{ver}"), None) {
                out.push(c);
            }
        }
    }
    out
}
