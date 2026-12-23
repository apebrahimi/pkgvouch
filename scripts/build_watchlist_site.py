#!/usr/bin/env python3
"""Generates a static, zero-dependency HTML/JSON documentation and watchlist
site (`site/`) from pkgvouch's SHA-256 verified offline binary corpus
(`data/corpus.bin`) and machine-readable LLM indexes (`llms.txt`, `llms-full.txt`).

Designed for zero-cost GitHub Pages deployment (`https://apebrahimi.github.io/pkgvouch/`),
exposing a searchable public AI Slopsquatting & OpenSSF Malware Watchlist plus
`watchlist.json` and `llms.txt` endpoints for search engines and AI coding agents.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import html
import json
import shutil
from pathlib import Path
from typing import Dict, List, Tuple

MAGIC = b"PKGV0001"


def parse_corpus(corpus_path: Path) -> Tuple[str, Dict[str, str], List[Dict[str, str]], Dict[str, int], Dict[str, int]]:
    raw = corpus_path.read_bytes()
    if len(raw) < 40 or raw[:8] != MAGIC:
        raise ValueError(f"Invalid corpus magic header in {corpus_path}")
    expected_sha = raw[8:40]
    compressed = raw[40:]
    actual_sha = hashlib.sha256(compressed).digest()
    if actual_sha != expected_sha:
        raise ValueError("Corpus SHA-256 digest mismatch")

    sha_hex = actual_sha.hex()
    text = gzip.decompress(compressed).decode("utf-8")

    meta: Dict[str, str] = {}
    slopsquats: List[Dict[str, str]] = []
    top_counts: Dict[str, int] = {"npm": 0, "pypi": 0, "cargo": 0, "go": 0}
    mal_counts: Dict[str, int] = {"npm": 0, "pypi": 0, "cargo": 0, "go": 0}

    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("# meta "):
            for kv in s[7:].split():
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    meta[k] = v
            continue
        parts = s.split(":", 3)
        kind = parts[0]
        if kind == "T" and len(parts) >= 3:
            eco = parts[1]
            top_counts[eco] = top_counts.get(eco, 0) + 1
        elif kind == "M" and len(parts) >= 4:
            eco = parts[1]
            mal_counts[eco] = mal_counts.get(eco, 0) + 1
        elif kind == "S" and len(parts) >= 4:
            slopsquats.append(
                {
                    "ecosystem": parts[1],
                    "hallucinated": parts[2],
                    "intended": parts[3],
                }
            )

    slopsquats.sort(key=lambda r: (r["ecosystem"], r["hallucinated"]))
    return sha_hex, meta, slopsquats, top_counts, mal_counts


def render_html(
    sha_hex: str,
    meta: Dict[str, str],
    slopsquats: List[Dict[str, str]],
    top_counts: Dict[str, int],
    mal_counts: Dict[str, int],
) -> str:
    built_at = html.escape(meta.get("built_at", "2026-12-19"))
    top_total = sum(top_counts.values())
    mal_total = sum(mal_counts.values())
    slop_total = len(slopsquats)
    total_records = top_total + mal_total + slop_total

    rows_html = []
    for item in slopsquats:
        eco = html.escape(item["ecosystem"])
        bad = html.escape(item["hallucinated"])
        good = html.escape(item["intended"])
        rows_html.append(
            f'<tr data-eco="{eco}">'
            f'<td><span class="eco eco-{eco}">{eco}</span></td>'
            f'<td class="mono bad">{bad}</td>'
            f'<td class="mono good">{good}</td>'
            f"</tr>"
        )
    rows_joined = "\n".join(rows_html)

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>pkgvouch — AI Slopsquatting &amp; Pre-Install Supply-Chain Firewall</title>
  <meta name="description" content="Public AI Slopsquatting Watchlist and 4.9ms fail-closed Rust PreToolUse package firewall for Claude Code, Google Antigravity, Cursor, Gemini CLI, Codex, and CI.">
  <style>
    :root {{
      --bg: #0d1117; --panel: #161b22; --border: #30363d;
      --text: #f0f6fc; --muted: #8b949e; --blue: #38bdf8;
      --green: #4ade80; --red: #f87171;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; background: var(--bg); color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
      line-height: 1.55;
    }}
    .wrap {{ max-width: 1080px; margin: 0 auto; padding: 40px 20px 72px; }}
    header {{ border-bottom: 1px solid var(--border); padding-bottom: 28px; margin-bottom: 32px; }}
    .eyebrow {{
      display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px; color: var(--blue); border: 1px solid rgba(56,189,248,0.35);
      background: rgba(56,189,248,0.1); padding: 4px 10px; border-radius: 999px; margin-bottom: 12px;
    }}
    h1 {{ font-size: 36px; margin: 0 0 10px; letter-spacing: -0.8px; }}
    .lead {{ font-size: 18px; color: #c9d1d9; max-width: 820px; margin: 0 0 20px; }}
    .cta-row {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }}
    .btn {{
      display: inline-block; text-decoration: none; font-weight: 600; font-size: 14px;
      padding: 9px 16px; border-radius: 8px; border: 1px solid var(--border);
      color: var(--text); background: var(--panel);
    }}
    .btn.primary {{ background: #1f6feb; border-color: #388bfd; color: #fff; }}
    .grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 14px; margin-bottom: 32px;
    }}
    .card {{
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; padding: 18px;
    }}
    .stat {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 26px; font-weight: 700; color: var(--green);
    }}
    .stat-label {{ font-size: 13px; color: var(--muted); margin-top: 4px; }}
    h2 {{ font-size: 22px; margin: 34px 0 12px; }}
    pre {{
      background: #090d12; border: 1px solid var(--border); border-radius: 10px;
      padding: 16px; overflow-x: auto; font-size: 13.5px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #e6edf3;
    }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 14px 0; }}
    input, select {{
      background: var(--panel); color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 9px 12px; font-size: 14px;
    }}
    input {{ flex: 1; min-width: 240px; }}
    .table-wrap {{
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; overflow: hidden;
    }}
    table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 14px; }}
    th, td {{ padding: 10px 14px; border-bottom: 1px solid #21262d; }}
    th {{ background: #11161d; color: var(--muted); font-weight: 600; font-size: 12.5px; text-transform: uppercase; }}
    tr:last-child td {{ border-bottom: none; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }}
    .bad {{ color: var(--red); }}
    .good {{ color: var(--green); }}
    .eco {{
      display: inline-block; padding: 2px 8px; border-radius: 6px;
      font-family: ui-monospace, Menlo, monospace; font-size: 12px; font-weight: 600;
      background: rgba(56,189,248,0.12); color: var(--blue);
    }}
    footer {{
      margin-top: 44px; padding-top: 20px; border-top: 1px solid var(--border);
      font-size: 13px; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px;
    }}
    footer a {{ color: var(--blue); text-decoration: none; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="eyebrow">Rust · Apache-2.0 · Corpus SHA-256 {sha_hex[:16]}… · Updated {built_at}</div>
      <h1>pkgvouch — AI Slopsquatting &amp; Provenance Firewall</h1>
      <p class="lead">
        Fail-closed <strong>4.9 ms</strong> pre-install verification gate for <code>npm</code>, <code>PyPI</code>, <code>Cargo</code>, and <code>Go</code>.
        Blocks LLM-hallucinated packages, BK-tree typosquats, OpenSSF <code>MAL-*</code> malware, compromised provenance regressions, and malicious install hooks before package managers execute.
      </p>
      <div class="cta-row">
        <a class="btn primary" href="https://github.com/apebrahimi/pkgvouch">GitHub Repository</a>
        <a class="btn" href="watchlist.json">JSON Feed (watchlist.json)</a>
        <a class="btn" href="llms.txt">llms.txt</a>
        <a class="btn" href="llms-full.txt">llms-full.txt</a>
        <a class="btn" href="https://glama.ai/mcp/servers/apebrahimi/pkgvouch">Glama MCP (Rated A)</a>
      </div>
    </header>

    <section class="grid" aria-label="Corpus metrics">
      <div class="card">
        <div class="stat">4.9 ms</div>
        <div class="stat-label">P50 non-install hook passthrough (5.5 MB static Rust binary)</div>
      </div>
      <div class="card">
        <div class="stat">{total_records:,}</div>
        <div class="stat-label">Embedded SHA-256 offline corpus records (250 KB)</div>
      </div>
      <div class="card">
        <div class="stat">{mal_total:,}</div>
        <div class="stat-label">OpenSSF MAL-* malware records (npm {mal_counts.get('npm', 0):,} · PyPI {mal_counts.get('pypi', 0):,} · Cargo {mal_counts.get('cargo', 0):,})</div>
      </div>
      <div class="card">
        <div class="stat">{slop_total:,}</div>
        <div class="stat-label">Documented LLM-hallucinated slopsquat package mappings</div>
      </div>
    </section>

    <h2>1-Command Installation &amp; Agent Plugins</h2>
    <pre><code># CLI &amp; Zero-Install Wrappers
brew install apebrahimi/tap/pkgvouch
cargo install pkgvouch
npx -y pkgvouch check npm:zod pypi:requests

# Native Coding-Agent Plugins &amp; Extensions
claude plugin marketplace add apebrahimi/pkgvouch &amp;&amp; claude plugin install pkgvouch@pkgvouch
agy plugin install https://github.com/apebrahimi/pkgvouch
gemini extensions install https://github.com/apebrahimi/pkgvouch
npx skills add apebrahimi/pkgvouch</code></pre>

    <h2>Public AI Slopsquatting Watchlist ({slop_total} Documented Hallucinations)</h2>
    <p style="color:var(--muted);margin-top:0;">
      Package names repeatedly invented by frontier coding models (conflations, deprecated CLI names, and phantom SDKs) mapped to their verified canonical packages.
    </p>
    <div class="controls">
      <input id="q" type="search" placeholder="Filter by hallucinated or canonical package name (e.g. huggingface-cli, react-router-v7)..." aria-label="Filter watchlist">
      <select id="eco" aria-label="Filter ecosystem">
        <option value="">All ecosystems</option>
        <option value="pypi">PyPI</option>
        <option value="npm">npm</option>
        <option value="cargo">Cargo</option>
        <option value="go">Go</option>
      </select>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th style="width:120px">Ecosystem</th>
            <th>Hallucinated / Slopsquat Name (Blocked)</th>
            <th>Canonical Intended Package</th>
          </tr>
        </thead>
        <tbody id="rows">
          {rows_joined}
        </tbody>
      </table>
    </div>

    <footer>
      <div>Built by <a href="https://github.com/apebrahimi">apebrahimi</a> · Apache-2.0 License</div>
      <div>
        <a href="https://crates.io/crates/pkgvouch">crates.io</a> ·
        <a href="https://pypi.org/project/pkgvouch/">PyPI</a> ·
        <a href="https://www.npmjs.com/package/pkgvouch">npm</a> ·
        <a href="https://github.com/apebrahimi/pkgvouch/blob/main/docs/COMPARISON.md">Tool Comparison</a>
      </div>
    </footer>
  </div>
  <script>
    const q = document.getElementById("q");
    const eco = document.getElementById("eco");
    const rows = Array.from(document.querySelectorAll("#rows tr"));
    function applyFilter() {{
      const term = q.value.trim().toLowerCase();
      const targetEco = eco.value;
      for (const tr of rows) {{
        const matchEco = !targetEco || tr.dataset.eco === targetEco;
        const matchTerm = !term || tr.textContent.toLowerCase().includes(term);
        tr.style.display = matchEco && matchTerm ? "" : "none";
      }}
    }}
    q.addEventListener("input", applyFilter);
    eco.addEventListener("change", applyFilter);
  </script>
</body>
</html>
"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Build pkgvouch static watchlist site")
    ap.add_argument("--corpus", default="data/corpus.bin", help="Path to data/corpus.bin")
    ap.add_argument("--out", default="site", help="Output directory for generated static site")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    corpus_path = (repo_root / args.corpus).resolve()
    out_dir = (repo_root / args.out).resolve()

    sha_hex, meta, slopsquats, top_counts, mal_counts = parse_corpus(corpus_path)

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")
    (out_dir / "index.html").write_text(
        render_html(sha_hex, meta, slopsquats, top_counts, mal_counts),
        encoding="utf-8",
    )

    feed = {
        "tool": "pkgvouch",
        "corpus_sha256": sha_hex,
        "built_at": meta.get("built_at"),
        "counts": {
            "top_packages": top_counts,
            "openssf_malicious": mal_counts,
            "slopsquats": len(slopsquats),
        },
        "slopsquat_watchlist": slopsquats,
    }
    (out_dir / "watchlist.json").write_text(
        json.dumps(feed, indent=2) + "\n",
        encoding="utf-8",
    )

    for doc_name in ("llms.txt", "llms-full.txt"):
        src = repo_root / doc_name
        if src.is_file():
            shutil.copyfile(src, out_dir / doc_name)

    (out_dir / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")
    print(
        f"[watchlist-site] wrote {out_dir}/index.html and watchlist.json "
        f"(sha256={sha_hex[:12]}..., slopsquats={len(slopsquats)}, mal={sum(mal_counts.values())})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
