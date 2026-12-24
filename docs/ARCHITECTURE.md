# pkgvouch Architecture

`pkgvouch` is structured as a single static Rust crate with zero runtime dependencies outside the compiled binary.

## Pipeline Stages

1. **Zero-Eval Shell Lexer (`src/parser/`)**:
   - Tokenizes POSIX and PowerShell command chains (`&&`, `||`, `;`, `|`), unwraps `env`, `sudo`, `timeout`, `bash -c`, `sh -c`, `python -m pip`, and extracts coordinates across `npm`, `pnpm`, `yarn`, `bun`, `npx`, `pnpx`, `bunx`, `pip`, `pip3`, `uv`, `uvx`, `poetry`, `pipx`, `cargo`, and `go`.
   - Emits fail-closed `ShellHazard` findings for `curl | sh` pipes, `$VAR` dynamic expansions, `eval`/backticks, and unclosed quotes.
   - Identifies bare installs (`npm install`, `uv sync`, `cargo build`) and `-r requirements.txt` references.
2. **Workspace Graph and Private Registry Router (`src/workspace/`)**:
   - Discovers local workspace members across `package.json`, `pnpm-workspace.yaml`, `Cargo.toml`, `pyproject.toml`, and `go.work` so monorepo internal dependencies never trigger false positives.
   - Loads `.npmrc`, `pip.conf`, `pyproject.toml` `[tool.uv.index]`, and `GOPRIVATE` while dropping all `_authToken`, `password`, and userinfo credentials.
   - Extracts newly added dependencies via `git show HEAD:<manifest>` to defeat the manifest-edit plus bare-install bypass.
3. **Offline Binary Corpus and SQLite WAL Cache (`src/corpus/`)**:
   - `data/corpus.bin` uses header `PKGV0001` (8 bytes) + `SHA-256(gzip_payload)` (32 bytes) + gzipped line records (`T:` top packages, `M:` OpenSSF `MAL-*`, `S:` slopsquat watchlist).
   - Validated via SHA-256 on every load; falls back from `~/.cache/pkgvouch/corpus.bin` to the compile-time `include_bytes!` corpus if absent or corrupted.
   - Constructs per-ecosystem Damerau-Levenshtein BK-trees lazily via `OnceLock` only when a queried package misses the `O(1)` top-package `HashSet`.
   - Stores ETag-aware structured metadata in SQLite WAL (`0700` dir, `0600` file) with tiered TTLs (`24h` for mature packages >= 180d, `6h` for >= 7d, `15m` for < 7d or 404).
4. **Async Registry, Attestation, and OSV Clients (`src/registry/`)**:
   - Queries npm (lightweight `/<pkg>/<ver_or_latest>` for top packages with patch/abbreviated-packument regression diffing, full packument otherwise), PyPI, crates.io sparse index + API, Go proxy + `sum.golang.org` lookup, and OSV `POST /v1/querybatch` concurrently under a bounded `tokio::time::timeout` (`4000 ms` default).
   - Decodes and validates npm SLSA DSSE payloads (`/-/npm/v1/attestations/<pkg>@<ver>`) and PyPI PEP 740 integrity bundles (`/integrity/<pkg>/<ver>/<file>/provenance`), enforcing exact subject and artifact digest binding over registry HTTPS.
5. **Memory-Only Archive Inspector (`src/archive/`)**:
   - Streams suspicious `.tgz`/`.tar.gz`/`.crate` and `.zip`/`.whl` archives into memory (`MAX_ARCHIVE_BYTES = 8 MiB`, `MAX_DECOMPRESSED_BYTES = 16 MiB`, `MAX_ENTRIES = 2048`) without writing files to disk.
   - Rejects `..` and absolute path traversal entries and statically flags dangerous lifecycle hooks, `setup.py`, `build.rs`, and executable `.pth` files.
6. **Policy Engine, Output, and MCP (`src/policy/`, `src/output/`, `src/mcp/`)**:
   - Produces one shared `Envelope` serialized as terminal text, structured JSON, SARIF 2.1.0, Cursor permission JSON, or compact fail-closed hook stderr (`<= 1.5 KB`).
   - Serves newline-delimited JSON-RPC 2.0 over `stdio` (`pkgvouch mcp`) with zero non-protocol stdout output.
