# pkgvouch

[![CI](https://github.com/apebrahimi/pkgvouch/actions/workflows/ci.yml/badge.svg)](https://github.com/apebrahimi/pkgvouch/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/pkgvouch.svg)](https://crates.io/crates/pkgvouch)
[![PyPI](https://img.shields.io/pypi/v/pkgvouch.svg)](https://pypi.org/project/pkgvouch/)
[![npm](https://img.shields.io/npm/v/pkgvouch.svg)](https://www.npmjs.com/package/pkgvouch)
[![Glama MCP Score](https://glama.ai/mcp/servers/apebrahimi/pkgvouch/badges/score.svg)](https://glama.ai/mcp/servers/apebrahimi/pkgvouch)
[![M8ven Verified](https://m8ven.ai/badge/mcp/apebrahimi-pkgvouch-jtfqup?variant=verified&v=5f6587c5f1973106693d77213d6dd848)](https://m8ven.ai/mcp/apebrahimi-pkgvouch-jtfqup?s=readme)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/apebrahimi/pkgvouch/badge)](https://scorecard.dev/viewer/?uri=github.com/apebrahimi/pkgvouch)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Polyglot pre-install package integrity, build-attestation inspection, and slopsquatting firewall for `npm`, `PyPI`, `Cargo`, and `Go`.

`pkgvouch` sits in front of package managers (`npm`, `pnpm`, `yarn`, `bun`, `npx`, `pip`, `uv`, `uvx`, `poetry`, `cargo`, `go`), AI coding agent hooks (`Claude Code`, `Cursor`, `Codex CLI`, `Antigravity`), MCP clients, and CI pull-request checks. Before any dependency is downloaded or executed, `pkgvouch` verifies package existence, publication age, build-attestation structure and subject/digest binding (npm SLSA DSSE, PyPI PEP 740), Go `sumdb` lookup, OpenSSF `malicious-packages` advisories, BK-tree typosquatting, dependency confusion collisions, and in-memory install-script payloads.

![pkgvouch live terminal session](docs/assets/terminal-session.svg)

## Why pkgvouch exists

Autonomous coding agents frequently invent plausible non-existent package names (slopsquatting), mistype popular libraries, invoke ephemeral runners (`npx`, `uvx`, `bunx`) that skip lockfiles, or edit manifests and run bare `npm install` / `uv sync`. Traditional vulnerability scanners run after installation, when `postinstall` or `setup.py` hooks have already executed.

`pkgvouch` enforces a deterministic pre-install verification gate:

- **Zero-eval shell parsing**: lexes POSIX and PowerShell (`powershell -c` / `pwsh -Command`) compound chains, subshell wrappers (`bash -c`), project scaffolders (`npm create`, `npm init <template>`, `pnpm create`, `yarn create`, `bun create`), ephemeral runners (`npx`, `uvx`, `uv run --with`, `bunx`, `yarn dlx`, `corepack`, `deno install npm:`), `npm:` package aliases, `-r requirements.txt` (including embedded `--extra-index-url` directives), and git-diffed manifest + `package-lock.json` additions on bare installs (`npm install`, `npm ci`, `uv sync`). Fails closed on `curl | sh`, `xargs` package streams, dynamic `$VAR` package names, `eval`, untrusted `--registry` / `--index-url` overrides, and malformed quotes.
- **Offline SHA-256 verified corpus (29,751 records in 250 KB)**: ships an embedded, checksummed binary corpus compiled from live top-package feeds (6,000 PyPI, 6,000 npm, 1,500 Cargo, 121 Go), 16,020 OpenSSF `malicious-packages` (`MAL-*`) records, and 110 documented slopsquatting mappings, paired with a Damerau-Levenshtein BK-tree and SQLite WAL cache.
- **Build-attestation inspection, compromised-release regression, and graduated freshness**: blocks brand-new unprovenanced package names (`< 72h` in `balanced` mode) while allowing established packages shipping fresh releases and brand-new packages carrying subject- and digest-bound npm SLSA DSSE or PyPI PEP 740 attestations (Go `sum.golang.org` entries are checked as a transparency log lookup only and do not bypass the 72h freshness gate). Also blocks yanked / `-security` takedown placeholders, **provenance regressions** (fresh releases that drop SLSA/PEP 740 attestations present on the preceding release, including Top-6,000 npm packages), and **newly injected install scripts** absent from the preceding version.
- **Memory-only archive inspection**: inspects suspicious `.tgz`, `.tar.gz`, `.whl`, and `.zip` install hooks (`postinstall`, `setup.py`, `build.rs`, executable `.pth` files) strictly in memory with a 16 MiB decompressed zip-bomb cap, `zip v9` dual-header cloaking detection, and path-traversal rejection. Never writes archives to disk.
- **Monorepo, override, and private registry awareness**: resolves `pnpm-workspace.yaml`, `package.json` (`overrides`, `resolutions`, `pnpm.overrides`, `peerDependencies`), `package-lock.json` `"resolved"` URL injections, `Cargo.toml`, `pyproject.toml`, and `go.work` local members without false positives, strips credentials from `.npmrc` and `pip.conf`, and flags Dependency Confusion collisions against public registries.
- **Prompt-injection boundary**: untrusted registry descriptions, summaries, and READMEs are dropped at deserialization and never echoed into JSON findings or hook stderr.

![pkgvouch architecture](docs/assets/architecture.svg)

## Empirical Benchmarks

Measured with the LTO-stripped native release binary (`5.54 MB`, `13.33 MB` peak RSS) across 45 adversarial/control cases, 5 fault-injection failure classes, and 60 cold OS spawns per latency path. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [benchmarks/latest-results.json](benchmarks/latest-results.json).

![pkgvouch empirical benchmarks](docs/assets/benchmark-comparison.svg)

| Metric | Measured Result | Notes |
| --- | --- | --- |
| Adversarial detection F1 | `100.0%` (`33/33`) | Slopsquat, BK-tree typosquat, OSSF `MAL-*`, tarballs, shell/diff bypass, dep confusion |
| Benign control false positive rate | `0.0%` (`0/12`) | Top packages, SLSA/PEP 740 fresh releases, monorepo workspace, private scopes, non-install cmds |
| Fail-closed fault injection (`--hook-mode`) | `100.0%` (`5/5`, exit `2`) | HTTP 500, corrupt JSON, timeout budget, connection refused, malformed stdin JSON |
| Non-install passthrough latency (`git status`) | `4.9 ms` P50 / `5.9 ms` P95 | Lexer fast-path exits before loading corpus or TLS stack |
| Offline corpus slopsquat block | `15.2 ms` P50 / `17.7 ms` P95 | Cold OS spawn + SHA-256 corpus verification |
| Warm SQLite WAL cache allow | `33.5 ms` P50 / `35.3 ms` P95 | Includes BK-tree check + WAL read; zero network requests |
| Live local mock SLSA DSSE verification | `34.9 ms` P50 / `36.3 ms` P95 | Cold cache + parallel OSV + metadata + DSSE payload decoding |

## Installation

### Homebrew (macOS and Linux)

```bash
brew install apebrahimi/tap/pkgvouch
```

### Cargo (`crates.io`)

```bash
cargo install pkgvouch
```

### Zero-Install Wrappers (`uvx` / `npx`)

Both wrappers have zero third-party dependencies and verify the downloaded platform binary against SHA-256 `checksums.txt` before execution:

```bash
uvx pkgvouch --version
npx -y pkgvouch --version
```

### Prebuilt Static Binaries

Download the platform binary and `checksums.txt` from [GitHub Releases](https://github.com/apebrahimi/pkgvouch/releases) (all release artifacts include GitHub SLSA Build Provenance attestations).

## Quick Start

Verify explicit package coordinates:

```bash
pkgvouch check pypi:requests npm:zod cargo:serde go:golang.org/x/sys
```

Wrap a native package manager so it executes only if verification succeeds:

```bash
pkgvouch wrap -- uv add httpx pydantic
pkgvouch wrap -- npm install zod
```

Audit newly added dependencies in git-modified manifests or a full lockfile:

```bash
pkgvouch scan --manifests-diff
pkgvouch scan --sarif > pkgvouch.sarif
```

Inspect active policy, workspace graph, corpus digest, and cache state:

```bash
pkgvouch doctor
pkgvouch cache status
pkgvouch cache sync
```

## Agent and CI Integrations

### Claude Code (Plugin Marketplace or `PreToolUse` Hook)

Install as a Claude Code plugin (bundles the `PreToolUse` hook, MCP server, and `SKILL.md`):

```bash
claude plugin marketplace add apebrahimi/pkgvouch
claude plugin install pkgvouch@pkgvouch
```

Or configure the native `PreToolUse` hook directly in `.claude/settings.json` (in `--hook-mode`, both policy violations and upstream/parse errors exit with code `2`, blocking tool execution):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "pkgvouch exec-check --hook-mode"
          }
        ]
      }
    ]
  }
}
```

### Google Antigravity (Plugin or `PreToolUse` Hook)

Install as an Antigravity plugin (bundles `PreToolUse` hook on `run_command`, MCP server, always-on security rule, and `SKILL.md`):

```bash
agy plugin install https://github.com/apebrahimi/pkgvouch
```

Or add the native `PreToolUse` hook directly to `.agents/hooks.json` or `~/.gemini/config/hooks.json` (`--format antigravity` exits `0` with `{"decision": "deny", "reason": "..."}` so safety gates remain fail-closed):

```json
{
  "pkgvouch-pre-install-guard": {
    "PreToolUse": [
      {
        "matcher": "run_command",
        "hooks": [
          {
            "type": "command",
            "command": "pkgvouch exec-check --hook-mode --format antigravity",
            "timeout": 15
          }
        ]
      }
    ]
  }
}
```

### Gemini CLI Extension

```bash
gemini extensions install https://github.com/apebrahimi/pkgvouch
```

### Cursor (Plugin or `beforeShellExecution` Hook)

Add to `.cursor/hooks.json` (or load via `.cursor-plugin/plugin.json`):

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "pkgvouch exec-check --hook-mode --format cursor"
      }
    ]
  }
}
```

### Codex CLI, Agent Skills (`skills.sh`), and MCP Clients

Install the reusable `SKILL.md` bundle for Claude Code, Cursor, Codex CLI, Gemini CLI, and Antigravity:

```bash
npx skills add apebrahimi/pkgvouch
```

Register `pkgvouch` as a local `stdio` MCP server in `.mcp.json` or your agent MCP configuration:

```json
{
  "mcpServers": {
    "pkgvouch": {
      "command": "pkgvouch",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP capabilities (MCP `2025-06-18`, read-only annotated tools + `outputSchema`):
- Tools: `vouch_packages`, `inspect_install_command`, `audit_lockfile`
- Resources: `pkgvouch://policy/effective`, `pkgvouch://cache/status`
- Prompt: `remediate_blocked_package`

You can browse `pkgvouch`'s tools, quality score, and test the server via [Glama MCP Inspector](https://glama.ai/mcp/inspector) on its [Glama MCP Server Listing](https://glama.ai/mcp/servers/apebrahimi/pkgvouch):

[![pkgvouch MCP server on Glama](https://glama.ai/mcp/servers/apebrahimi/pkgvouch/badges/card.svg)](https://glama.ai/mcp/servers/apebrahimi/pkgvouch)

### GitHub Actions (PR Diff + SARIF Code Scanning)

```yaml
name: Dependency Vouch
on:
  pull_request:
    paths:
      - "**/package.json"
      - "**/package-lock.json"
      - "**/pnpm-lock.yaml"
      - "**/pyproject.toml"
      - "**/requirements*.txt"
      - "**/uv.lock"
      - "**/Cargo.toml"
      - "**/Cargo.lock"
      - "**/go.mod"

jobs:
  pkgvouch:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: apebrahimi/pkgvouch@v0.2.1
        with:
          policy: balanced
          manifests-diff: "true"
          upload-sarif: "true"
```

## Policy Configuration (`.pkgvouch.toml`)

See [docs/POLICIES.md](docs/POLICIES.md) and [schemas/pkgvouch.schema.json](schemas/pkgvouch.schema.json).

```toml
mode = "balanced" # strict | balanced | audit
min_package_age_hours = 72
block_install_scripts = false
require_provenance_for_new_packages = true
inspect_archives = true
timeout_ms = 4000
private_scopes = ["@acme/"]

[[allow]]
ecosystem = "pypi"
name = "internal-helper"
reason = "Audited internal utility"
expires_at = "2027-06-01T00:00:00Z"
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): pipeline design, binary corpus format, SQLite cache, and archive inspector limits
- [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md): threat model, fail-closed invariants, and prompt-injection defenses
- [docs/POLICIES.md](docs/POLICIES.md): policy profiles, graduated freshness, and allowlist rules
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md): reproducible benchmark harness and latency analysis
- [docs/COMPARISON.md](docs/COMPARISON.md): how `pkgvouch` compares to `safedep/pmg`, `skylos`, `mekiki`, `safe-chain`, native package-manager cooldowns, and post-install scanners
- [llms.txt](llms.txt) and [llms-full.txt](llms-full.txt): concise machine-readable indexes for documentation crawlers

## Known Limitations

- **Direct-only pre-install scope**: `pkgvouch check` and `exec-check` verify the explicit package coordinates and git-diffed manifest additions being requested; full transitive dependency graphs are audited via `pkgvouch scan` on resolved lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `Cargo.lock`, `go.sum`).
- **Static archive inspection**: memory-only scanning flags known dangerous primitives (`curl | sh`, `child_process`, `subprocess`, obfuscated `eval`/`b64decode`, `.pth` execution, credential paths), not arbitrary runtime logic hidden behind multi-stage native binaries or runtime imports.
- **Registry reachability in online mode**: if an upstream registry or OSV is unreachable and the package is neither cached nor in the top-package corpus, `--hook-mode` intentionally fails closed (`exit 2`). Use `--offline` or `.pkgvouch.toml` allow rules in air-gapped environments.
- **Attestation verification scope (npm SLSA DSSE, PyPI PEP 740, Go `sumdb`)**: over registry HTTPS, `pkgvouch` verifies attestation envelope structure (`signatures`, certificate/transparency material), exact In-toto `subject` binding (`pkg:npm/<name>@<version>` PURL for npm, exact filename for PyPI), and artifact digest binding (`dist.integrity` SHA-512 on npm, `digests.sha256` on PyPI). It does **not** yet perform offline X.509 certificate-chain or Merkle inclusion verification against pinned Sigstore Fulcio/Rekor TUF roots or Go `sumdb` Ed25519 checkpoints. Because `sum.golang.org` logs every public Go module on first fetch, Go `sumdb` presence never exempts brand-new Go modules from the 72h freshness gate.

## License

Apache License 2.0. See [LICENSE](LICENSE).
