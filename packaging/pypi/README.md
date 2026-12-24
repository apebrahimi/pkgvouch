<!-- mcp-name: io.github.apebrahimi/pkgvouch -->

# pkgvouch

Polyglot pre-install package integrity, build-attestation inspection (npm SLSA DSSE, PyPI PEP 740), and slopsquatting firewall for `npm`, `PyPI`, `Cargo`, and `Go`.

This Python package is a zero-dependency launcher that downloads the matching prebuilt native Rust binary from [GitHub Releases](https://github.com/apebrahimi/pkgvouch/releases), verifies its SHA-256 digest against `checksums.txt`, and executes `pkgvouch`.

## Usage

```bash
uvx pkgvouch check pypi:pydantic npm:zod cargo:serde
uvx pkgvouch wrap -- uv add httpx
uvx pkgvouch mcp
```

Full documentation, benchmarks, and hook configurations for Claude Code, Cursor, Codex CLI, Antigravity, and GitHub Actions live at [github.com/apebrahimi/pkgvouch](https://github.com/apebrahimi/pkgvouch).
