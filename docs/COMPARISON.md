# How `pkgvouch` Compares to Adjacent Supply-Chain Tools

`pkgvouch` focuses on a narrow boundary: **a fast (`4.9 ms` passthrough), offline-capable, fail-closed `PreToolUse` shell-AST gate and CLI wrapper for npm, PyPI, Cargo, and Go before any install hook executes.**

Other tools cover broader transitive sandboxing, live cloud detonation, or post-lockfile compliance and pair cleanly with `pkgvouch`.

## Capability Matrix

| Tool | License | Primary Role | Transitive Graph & Sandbox | Offline Threat Corpus | Agent Hook & Shell-AST Boundary | Where It Wins |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`pkgvouch`** | Apache-2.0 | Pre-install shell-AST gate, CLI wrapper, MCP server, PR SARIF action (`npm`, `PyPI`, `Cargo`, `Go`) | Direct coordinates + git-diffed manifests/lockfiles pre-install; full lockfiles via `scan` | **Yes** (`250 KB` SHA-256 embedded OpenSSF `MAL-*` + 13.6k top pkgs + slopsquat watchlist + BK-tree + SQLite WAL) | **Fail-closed (`exit 2` / structured `deny`)** across POSIX/PowerShell, `npx`/`uvx`/`npm create`, `npm:` aliases, `package-lock.json` URL diff, `curl\|sh`, `$VAR` | Sub-5ms non-install hook passthrough, RAM-only `.tgz`/`.whl` inspection, prompt-injection stripping, offline slopsquat/typosquat & `MAL-*` blocking |
| **`safedep/pmg`** | Apache-2.0 | Local package-manager proxy + OS sandbox (`npm`/`pnpm`/`yarn`/`bun`/`pip`/`uv`/`poetry` + experimental `go`/`cargo`) | **Yes** (full transitive resolution + Seatbelt/Landlock/Bubblewrap OS sandbox) | Live SafeDep threat intel + OSV | Wraps package-manager invocations | Full transitive tree blocking and OS-level install-script sandboxing |
| **`duriantaco/skylos`** | Apache-2.0 | Multi-purpose AI code security, dead-code, secret, and package-install hook guard | Direct install commands + code analysis | Local checks + registry lookups | `skylos agent install-hooks` (Claude Code, Codex, Cursor) + MCP | Broad single tool covering code security, secrets, dead code, and fake packages |
| **`sahenjp/mekiki`** | MIT | Single Rust binary `PreToolUse` hook (`exit 2`) + MCP + skill prompt-injection scanner | Direct installs + `Cargo.lock` audit | Local policies + trusted-registry checks | Claude Code, Codex, Cursor, Gemini CLI hooks + MCP | Combines package install gating with skill prompt-injection scanning (`scan-skill`) |
| **`AikidoSec/safe-chain`** | Dual AGPL / Commercial | Tokenless pre-install wrapper with 48h cooldown & live Aikido malware intel | **Yes** (full transitive tree) | Cloud intel | Package-manager wrapper | Live malware research team and transitive coverage across JS/Python |
| **Native PM cooldowns** (`pnpm` v11, `npm` 11.10, `yarn` 4.10, `bun` 1.3, `uv`, `pip` 26.1) | Ecosystem native | Built-in release-age cooldowns (`minimumReleaseAge`, `min-release-age`, `exclude-newer`, `--uploaded-prior-to P3D`) & `pnpm` `trustPolicy: no-downgrade` | **Yes** (full resolved graph) | Registry timestamps | None (does not inspect shell commands, `npx`/`uvx`, typosquats, or `curl\|sh`) | Zero extra binaries for transitive release-age enforcement (note: `pnpm` v11 default `1440` falls back non-strictly on 1-version packages unless explicitly configured) |
| **`Socket.dev` / `DataDog/scfw`** | MIT / PolyForm / Apache-2.0 | Cloud behavioral detonation (`Socket`) or wrapper (`scfw`) backed by live security research teams | **Yes** (cloud/wrapper) | Cloud intel / OSV | CLI / MCP (`socket-mcp`) | Deep behavioral sandboxing and dedicated threat-research pipelines |
| **`npm audit` / `pip-audit` / `cargo-vet`** | Ecosystem native | Post-install CVE scanning or human Rust audit ledgers (`cargo-vet`) | Full lockfile | Advisory DB | None (runs after install hooks) | Compliance, CVE tracking, and human Rust crate audits |

## When to Use `pkgvouch` (and When to Combine Tools)

- **Autonomous AI coding sessions (`Claude Code`, `Google Antigravity`, `Cursor`, `Gemini CLI`, `Codex`)**:
  Use `pkgvouch` when you want a strict fail-closed `PreToolUse` / `beforeShellExecution` gate that stays out of the way on normal commands (`4.9 ms` P50) while catching slopsquats, BK-tree typosquats, ephemeral runners (`npx`, `uvx`, `npm create`), `package-lock.json` URL edits on `npm ci`, and `curl | sh` pipes before anything downloads or executes.
- **Full transitive isolation and OS sandboxing**:
  Pair `pkgvouch` (for the agent shell hook boundary and offline slopsquat/typosquat checks) with **native package-manager cooldowns** (`pnpm` `minimumReleaseAge` + `trustPolicy: no-downgrade`, `uv` `exclude-newer`, `pip` `--uploaded-prior-to P3D`) or **`safedep/pmg`** for transitive resolution and Seatbelt/Landlock sandboxing.
- **Rust human-audit compliance**:
  Pair `pkgvouch` (pre-install check before `cargo add`) with **`cargo-vet`** and **`cargo-deny`** in CI.
