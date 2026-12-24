# Policy Reference

`pkgvouch` searches for `.pkgvouch.toml` (or `pkgvouch.toml`) at the repository workspace root and falls back to the built-in `balanced` profile when absent.

## Built-In Profiles

- **`balanced` (default)**:
  - `min_package_age_hours = 72` (applies to brand-new package names, not fresh versions of established packages)
  - Provenance override enabled: brand-new packages with subject- and digest-bound npm SLSA DSSE or PyPI PEP 740 build attestations are allowed (Go `sum.golang.org` lookup does not override the 72h freshness gate)
  - Blocks `high` and `critical` install-script payloads; allows benign `low` hooks
  - Hard-blocks OpenSSF `MAL-*`, OSV malware, slopsquats, BK-tree typosquats, HTTP 404, Dependency Confusion, and shell hazards
- **`strict`**:
  - `min_package_age_hours = 168` (7 days)
  - Provenance does not override the 7-day maturity window
  - Blocks all packages declaring install scripts unless explicitly allowlisted
- **`audit`**:
  - Evaluates all rules and records findings, downgrading `Block` to `Warn` so commands exit `0` during rollout

## Configuration Keys

See [schemas/pkgvouch.schema.json](../schemas/pkgvouch.schema.json) for machine validation.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `mode` | `"strict" \| "balanced" \| "audit"` | `"balanced"` | Enforcement profile |
| `min_package_age_hours` | integer | `72` | Minimum age for brand-new unprovenanced package names |
| `block_install_scripts` | boolean | `false` | Block even benign (`low` risk) lifecycle scripts |
| `block_vulnerabilities` | boolean | `false` (`true` in `strict`) | Block non-malware OSV advisories (`GHSA-*`, `RUSTSEC-*`, `PYSEC-*`, `GO-*`) |
| `require_provenance_for_new_packages` | boolean | `true` | Require SLSA/PEP 740 build attestations for brand-new packages |
| `inspect_archives` | boolean | `true` | Download and inspect suspicious tarballs/sdists in memory |
| `timeout_ms` | integer | `4000` | Per-request upstream network timeout |
| `offline` | boolean | `false` | Rely strictly on embedded corpus and local SQLite cache |
| `private_scopes` | string[] | `[]` | Additional scope/name prefixes treated as private |
| `trusted_registries` | string[] | `[]` | Trusted internal registry/mirror URLs allowed on CLI flags and lockfile `"resolved"` URLs |
| `allow` | table[] | `[]` | Time-bounded exceptions (`ecosystem`, `name`, `reason`, `expires_at` RFC 3339) |
