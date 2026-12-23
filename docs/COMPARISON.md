# How `pkgvouch` Compares to Adjacent Supply-Chain Tools

`pkgvouch` solves a specific problem: **enforcing a deterministic, millisecond-latency, fail-closed verification boundary before an AI coding agent or developer executes a package manager.**

Post-install vulnerability scanners (`npm audit`, `pip-audit`, `cargo-audit`) and human audit ledgers (`cargo-vet`) solve different problems at different stages of the software lifecycle and complement `pkgvouch`.

## Capability Matrix

| Tool | Primary Role | Runtime & Latency | Fail Behavior on Outage / Parse Error | Offline Threat Corpus | Provenance & Compromised-Release Checks | In-Memory Archive Inspection | Prompt-Injection Isolation | Native Agent Hooks |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`pkgvouch`** | Pre-install coding-agent firewall, CLI wrapper, MCP server, PR SARIF action | Single 5.5 MB static Rust binary (`4.9 ms` non-install P50; `15 ms` offline block) | **Fail-closed** (`exit 2` / structured `deny` on `curl\|sh`, `$VAR`, `xargs`, timeouts, 5xx, untrusted `--registry`) | **Yes** (`250 KB` SHA-256 embedded OpenSSF `MAL-*` + top 13.6k pkgs + slopsquat watchlist + SQLite WAL cache) | npm SLSA DSSE (with In-toto subject binding), PyPI PEP 740, Go `sumdb`, provenance-regression & newly-injected script blocks | **Yes** (RAM-only `.tgz`/`.whl` scan, 16 MiB zip-bomb cap, `zip v9` cloaking guard, `.pth` / `setup.py` / `build.rs` / `postinstall`) | **Yes** (drops untrusted registry descriptions/READMEs at deserialization) | Claude Code, Google Antigravity, Cursor, Gemini CLI, `skills.sh`, MCP |
| **`npm audit` / `pip-audit` / `cargo-audit`** | Post-resolution CVE auditing against advisory databases | Language-specific CLI | Varies by flag | No | No | No (`postinstall` / `setup.py` has already run) | N/A | No |
| **`cargo-vet` / `cargo-deny`** | Human audit ledger & license/source/advisory policy on `Cargo.lock` | Native Rust CLI (CI / post-lockfile) | CI gate | Advisory DB checkout | Human trust criteria (`cargo-vet`) | No | N/A | No (Rust-only) |
| **Socket.dev** | Managed SaaS supply-chain firewall & GitHub PR analysis across many ecosystems | Cloud SaaS + CLI wrapper | Configurable | Cloud service (account/token for full rules) | Proprietary supply-chain risk signals | Cloud deep static analysis | Cloud UI / CLI | CLI / MCP |
| **Dep-Vet** | Local CLI & MCP dependency vetter across 10 ecosystems with evidence links | Native Rust binary | Distinct exit code `3` when a check cannot run | Live registry / OSV / EPSS / Scorecard | Registry & provenance evidence checks | Yes | Not designed as a `PreToolUse` shell lexer boundary | MCP + CLI |
| **Foster (`foster-oss`)** | Pre-install guard & Orphan Index of unmaintained dependencies (6 ecosystems) | TypeScript / Node.js (`1–2 s` per check) | **Fails open** when registry/OSV is unreachable (`ask` on ambiguous cases) | Live registry & OSV queries | Checks newly added npm install scripts & unmaintained deps | Inspects npm script metadata | Not enforced as a deserialization boundary | Claude Code + Agent Skill + MCP |

## When to Use `pkgvouch` (and When to Combine Tools)

- **Autonomous AI coding sessions (`Claude Code`, `Google Antigravity`, `Cursor`, `Gemini CLI`, `Codex`)**:
  Use `pkgvouch` as an enforcing `PreToolUse` / `beforeShellExecution` hook. Over 95% of agent shell commands (`git status`, `pytest`, `cargo test`) exit through `pkgvouch`'s zero-eval lexer in **~4.9 ms** without loading TLS or the threat corpus, while `npm create`, `npx`, `uvx`, `corepack`, npm aliases/overrides, lockfile URL injections, and bare `npm install` manifest diffs are verified before any lifecycle script runs.
- **Air-gapped, flaky-network, or high-assurance environments**:
  Because `pkgvouch` embeds a SHA-256 checksummed binary corpus (`29,751` records) and local SQLite WAL cache, `--offline` still blocks documented slopsquats, BK-tree typosquats, and `16,000+` OpenSSF `MAL-*` packages in ~15 ms without network access, and `--hook-mode` fails closed rather than letting unverified packages slip through during an outage.
- **Broader ecosystem breadth (RubyGems, NuGet, Maven, Composer) or SaaS dashboards**:
  `pkgvouch` intentionally focuses deeply on the 4 ecosystems that dominate AI-agent shell installs (`npm`, `PyPI`, `Cargo`, `Go`). Pair `pkgvouch` with **Dep-Vet**, **Socket.dev**, or **Dependabot / OSV-Scanner** in CI if your monorepo also ships Java, .NET, PHP, or Ruby services.
- **Rust human-audit compliance**:
  Pair `pkgvouch` (to block hallucinated, typosquatted, or yanked crates before `cargo add` runs) with **`cargo-vet`** and **`cargo-deny`** in CI.
