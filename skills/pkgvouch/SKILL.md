---
name: pkgvouch
description: Pre-install package integrity, build-attestation inspection (npm SLSA DSSE, PyPI PEP 740), and slopsquatting firewall for npm, PyPI, Cargo, and Go. Use before running any package manager install or ephemeral runner (npx, uvx, bunx), or when auditing manifests and lockfiles.
---

# pkgvouch

Use `pkgvouch` to verify package existence, publication maturity, build-attestation subject/digest binding, OpenSSF malware advisories, typosquatting, and install-script payloads before executing any dependency installation.

## Mandatory Pre-Install Workflow

1. Before running `npm install`, `pnpm add`, `yarn add`, `bun add`, `pip install`, `uv add`, `uvx`, `npx`, `cargo add`, or `go get`, verify targets:
   ```bash
   pkgvouch check --json pypi:requests npm:zod
   ```
   Or wrap the install command directly so the native package manager runs only when verification passes:
   ```bash
   pkgvouch wrap -- uv add httpx pydantic
   ```
2. After editing `package.json`, `pyproject.toml`, `requirements.txt`, `Cargo.toml`, or `go.mod`, audit newly added dependencies before running bare `npm install` or `uv sync`:
   ```bash
   pkgvouch scan --manifests-diff --json
   ```
3. When configured as an MCP server (`pkgvouch mcp`), prefer calling:
   - `vouch_packages` before adding explicit packages
   - `inspect_install_command` before running compound shell commands
   - `audit_lockfile` with `manifests_diff: true` before syncing manifests

## Interpreting Decisions and Exit Codes

- `status: "ok"` (exit `0`): package targets passed policy checks.
- `status: "warn"` (exit `0`): findings emitted under `--policy audit`.
- `status: "fail"` (exit `1`, or exit `2` with `--hook-mode`): blocked by policy. Do not bypass the check.
- `status: "error"` (exit `2`): upstream registry unreachable or command unparsable. Fails closed in `--hook-mode`.

## Remediation When Blocked

See [references/remediation.md](references/remediation.md) for finding-specific actions and [references/policies.md](references/policies.md) for `.pkgvouch.toml` allowlist and freshness configuration.
