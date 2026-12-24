# Changelog

All notable changes to `pkgvouch` are documented in this file.

## [0.2.1] - 2026-12-24

### Security
- **Exact npm In-toto PURL & SHA-512 Digest Binding**: replaced substring matching in `subject_matches_npm` with exact `pkg:npm/<name>@<version>` PURL matching (supporting scoped `%40`/`%2f` encodings) and required non-empty `subject` + `signatures` plus `dist.integrity` SHA-512 matching when present.
- **PyPI PEP 740 Subject & SHA-256 Binding**: upgraded `verify_pep740` to validate `envelope.signature`, `verification_material.certificate` / `transparency_entries`, and decoded In-toto `subject` filename and `digests.sha256` against PyPI release metadata.
- **Closed Go `sum.golang.org` Freshness Gate Bypass**: `sum.golang.org` lookup now validates exact `<module> <version> h1:` lines and no longer sets `provenance_verified = true`, ensuring brand-new `< 72h` Go modules cannot bypass `NEW_UNPROVENANCED_PACKAGE`.
- **Top-6,000 npm Compromised-Release Diffing**: when a Top-6,000 npm package lacks verified build attestations or declares an install script on the single-version fast path, `pkgvouch` now probes `major.minor.(patch-1)` (~3 KB) or falls back to bounded `application/vnd.npm.install-v1+json` abbreviated metadata so `PROVENANCE_REGRESSION` and `INSTALL_SCRIPT_INJECTED` fire on high-value npm packages without downloading 30+ MB full packuments.

### Docs
- Clarified build-attestation verification scope across npm SLSA DSSE, PyPI PEP 740, and Go `sumdb` in `README.md`, `docs/POLICIES.md`, and `docs/ARCHITECTURE.md`.
- Updated `docs/COMPARISON.md` with factual comparisons against `safedep/pmg`, `duriantaco/skylos`, `sahenjp/mekiki`, `AikidoSec/safe-chain`, and native package-manager cooldowns.

## [0.2.0] - 2026-12-22

### Added
- **Scaffolder & Ephemeral Runner Coverage**: expands `npm create`, `npm init <initializer>`, `pnpm create`, `yarn create`, and `bun create` into their concrete `create-*` / `@scope/create-*` packages; unwraps `corepack` (`pnpm`/`yarn`/`npm` and `corepack prepare`), `yarn dlx`, `deno install/add/run npm:*`, and `powershell -c` / `pwsh -Command`; blocks `xargs` dynamic package streams fail-closed.
- **Alias, Override, Lockfile Injection & Untrusted Registry Defenses**:
  - Unwraps `npm:` package aliases (`alias@npm:real-pkg@1.2.3`) and direct HTTP/Git URLs inside `package.json` specs.
  - Recursively scans `package.json` `overrides`, Yarn `resolutions`, `pnpm.overrides`, and `peerDependencies`.
  - Inspects `package-lock.json` `"resolved"` tarball URLs and diffs tracked `package-lock.json` against `git HEAD` on `npm ci` / `npm install` to block lockfile URL injection.
  - Detects untrusted `--registry`, `--index-url`, `--extra-index-url`, `--find-links`, inline env vars, `npm/pip config set`, `go env -w GOPROXY=`, and embedded `requirements.txt` index directives (`UNTRUSTED_REGISTRY_OVERRIDE`), honoring `.npmrc`, `pip.conf`, and `.pkgvouch.toml` `trusted_registries`.
- **Compromised-Release & Provenance Regression Signals**:
  - `PROVENANCE_REGRESSION`: flags fresh releases on established npm/PyPI packages that drop SLSA or PEP 740 attestations present on the preceding release.
  - `INSTALL_SCRIPT_INJECTED`: flags npm releases that newly introduce `preinstall`/`install`/`postinstall` scripts absent from the preceding version without verified SLSA provenance.
  - `YANKED_OR_PLACEHOLDER_RELEASE`: blocks npm `-security` takedown placeholders and yanked PyPI / crates.io releases.
  - Enforces Sigstore DSSE signature/verification-material structure and In-toto `Statement` `subject` binding (`pkg:npm/<name>@<version>`) to defeat cross-package attestation replay attacks.
  - Added `block_vulnerabilities` policy key (enabled in `strict` mode, warnings in `audit` mode) for non-malware OSV advisories (`KNOWN_VULNERABILITY`).
- **Agent Hook Posture Diagnostics (`pkgvouch doctor`)**: reports whether Claude Code, Google Antigravity, Cursor hooks, and `.pkgvouch.toml` are configured.
- **Static AI Slopsquatting Watchlist & Docs Site Generator**: added zero-dependency `scripts/build_watchlist_site.py`, SHA-pinned `.github/workflows/pages.yml`, and `docs/COMPARISON.md`.

### Security
- Upgraded `zip` crate from `2.6.1` to `9.10.0` (resolving `GHSA-m665-v7pm-7grj`, `GHSA-q7v9-x93c-xqv3`, `GHSA-8hxf-qr8p-62x4`) and escalated malformed/cloaked zip entry headers to `Critical` risk.
- Pinned all GitHub Actions across workflows to 40-char commit SHAs, added OpenSSF Scorecard workflow, and added Coordinated Vulnerability Disclosure policy to `SECURITY.md`.

## [0.1.4] - 2026-12-19

### Added
- Native Google Antigravity and Agent Plugins 1.1.0 `PreToolUse` hook support (`--format antigravity`): parses `toolCall.args.CommandLine` and `tool_input.CommandLine`, propagates workspace `cwd` from hook stdin, and emits exit-`0` `{"decision": "deny" | "allow"}` JSON so safety gates stay fail-closed.
- Multi-platform plugin & extension bundles: Antigravity (`.antigravity-plugin/plugin.json`, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `assets/logo.svg`), Claude Code plugin & self-hosted marketplace (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`), Cursor plugin (`.cursor-plugin/plugin.json`), and Gemini CLI extension (`gemini-extension.json`), backed by cross-platform `scripts/run-hook.mjs`.
- `glama.json` ownership manifest, `.dockerignore`, and `.github/dependabot.yml`.

### Changed
- Upgraded `pkgvouch mcp` server to negotiate MCP `2025-06-18` / `2025-03-26` / `2024-11-05`, added `instructions`, tool `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), `outputSchema`, `additionalProperties: false`, complete parameter/prompt descriptions, and strict input validation for Glama TDQS and Server Coherence.
- Optimized `Dockerfile` with thin LTO for constrained container builders and pre-created writable cache/workspace directories.

## [0.1.3] - 2026-12-19

### Fixed
- Removed deprecated PEP 639 license classifier from `packaging/pypi/pyproject.toml` so `setuptools >= 77` builds wheel/sdist cleanly in OIDC Trusted Publishing releases.

## [0.1.2] - 2026-12-19

### Added
- Official MCP Registry ownership markers (`mcpName` in npm `package.json` and `mcp-name` in PyPI `README.md`).
- Minimal multi-stage `Dockerfile` for containerized MCP execution and Glama inspection.
- Glama MCP directory badges and OIDC Trusted Publishing release automation.

## [0.1.1] - 2026-12-19

### Fixed
- Shortened `action.yml` description under GitHub Marketplace's 125-character limit and updated default release version.
- Added Homebrew tap installation instructions (`brew install apebrahimi/tap/pkgvouch`).

## [0.1.0] - 2026-12-18

### Added
- Zero-eval POSIX and PowerShell shell lexer covering `npm`, `pnpm`, `yarn`, `bun`, `npx`, `pnpx`, `bunx`, `pip`, `uv`, `uvx`, `poetry`, `pipx`, `cargo`, `go`, nested `bash -c`, `-r requirements.txt`, and bare-install manifest diffs.
- Monorepo workspace graph resolver (`pnpm-workspace.yaml`, `package.json`, `Cargo.toml`, `pyproject.toml`, `go.work`) and credential-redacted private registry router with Dependency Confusion detection.
- Embedded SHA-256 verified binary corpus (`data/corpus.bin`, 250 KB, 29,751 records: top packages across 4 ecosystems, OpenSSF `MAL-*` advisories, and LLM slopsquatting watchlist) with lazy Damerau-Levenshtein BK-trees and SQLite WAL tiered cache.
- Async registry and provenance clients for npm (SLSA DSSE), PyPI (PEP 740), crates.io sparse index, Go proxy + `sum.golang.org`, and OSV `querybatch`.
- Bounded memory-only `.tgz`/`.tar.gz`/`.whl`/`.zip` archive inspector enforcing zip-bomb and path-traversal limits.
- Graduated policy engine (`strict`, `balanced`, `audit`), lockfile scanner, `pkgvouch wrap`, fail-closed `--hook-mode` (exit `2`), SARIF 2.1.0 writer, native `stdio` MCP server, `SKILL.md` bundle, and root composite GitHub Action.
