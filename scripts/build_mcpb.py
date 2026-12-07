#!/usr/bin/env python3
"""Build a deterministic zero-dependency .mcpb bundle and server.json for TraceVault."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_PKG = ROOT / "src" / "tracevault"
DIST_DIR = ROOT / "dist"

FIXED_ZIP_DT = (2026, 12, 7, 0, 0, 0)
VERSION = "0.2.0"
BUNDLE_NAME = f"tracevault-{VERSION}.mcpb"
GITHUB_REPO = "mariahlamb34-lab/tracevault"
GITHUB_REPO_ID = "1486338480"
MCP_SERVER_NAME = "sh.surge.neonlive/tracevault"

ENTRYPOINT_SOURCE = """#!/usr/bin/env python3
\"\"\"MCPB stdio entrypoint for TraceVault.\"\"\"

from __future__ import annotations

import os
import sys

LIB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib")
if LIB_DIR not in sys.path:
    sys.path.insert(0, LIB_DIR)

from tracevault.mcp_server import serve_mcp_stdio  # noqa: E402


def main() -> int:
    db_override = os.environ.get("TRACEVAULT_DB") or None
    if len(sys.argv) >= 3 and sys.argv[1] == "--db":
        db_override = sys.argv[2]
    return serve_mcp_stdio(db_override)


if __name__ == "__main__":
    raise SystemExit(main())
"""


def build_manifest() -> dict:
    return {
        "manifest_version": "0.3",
        "name": "tracevault",
        "display_name": "TraceVault — JSONL Log Index & Compaction Auditor",
        "version": VERSION,
        "description": (
            "Zero-dependency SQLite FTS5 JSONL log indexer, "
            "boundary-fact pinner & compaction auditor."
        ),
        "author": {
            "name": "neonlive",
            "url": "https://neonlive.surge.sh/",
        },
        "repository": {
            "type": "git",
            "url": f"https://github.com/{GITHUB_REPO}.git",
        },
        "homepage": f"https://github.com/{GITHUB_REPO}",
        "documentation": f"https://github.com/{GITHUB_REPO}#readme",
        "support": f"https://github.com/{GITHUB_REPO}/issues",
        "license": "MIT",
        "keywords": [
            "mcp",
            "jsonl",
            "sqlite",
            "fts5",
            "compaction",
            "audit",
            "ai-agents",
        ],
        "server": {
            "type": "python",
            "entry_point": "server/main.py",
            "mcp_config": {
                "command": "python3",
                "args": ["${__dirname}/server/main.py"],
                "env": {
                    "PYTHONPATH": "${__dirname}/server/lib",
                },
                "platform_overrides": {
                    "win32": {
                        "command": "python",
                        "args": ["${__dirname}/server/main.py"],
                        "env": {
                            "PYTHONPATH": "${__dirname}/server/lib",
                        },
                    }
                },
            },
        },
        "tools": [
            {
                "name": "tracevault_ingest",
                "description": (
                    "Incrementally ingest JSONL files or directories into TraceVault's "
                    "SQLite FTS5 store and extract secret-redacted Boundary Facts."
                ),
            },
            {
                "name": "tracevault_search",
                "description": (
                    "Search raw sanitized JSONL events using SQLite FTS5 with BM25 ranking, "
                    "returning exact source_path, line_no, byte_offset, snippet, and timestamp."
                ),
            },
            {
                "name": "tracevault_facts",
                "description": (
                    "List deduplicated pinned Boundary Facts (idempotency keys, digests, "
                    "wallets/txs, HTTP boundaries, exit codes, URLs) or export a prompt block."
                ),
            },
            {
                "name": "tracevault_audit",
                "description": (
                    "Bidirectionally audit a compacted summary or handoff file: verify pinned "
                    "Boundary Facts (preserved, mutated_or_truncated, dropped) AND run reverse "
                    "claim-grounding on positive status claims against pinned facts and raw log events."
                ),
            },
        ],
        "tools_generated": False,
        "compatibility": {
            "platforms": ["darwin", "win32", "linux"],
            "runtimes": {
                "python": ">=3.10",
            },
        },
    }


def _add_zip_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DT)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # Unix
    zi.external_attr = (0o100000 | mode) << 16
    zf.writestr(zi, data)


def main() -> int:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    bundle_path = DIST_DIR / BUNDLE_NAME

    entries: list[tuple[str, bytes, int]] = []
    manifest_bytes = (json.dumps(build_manifest(), indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    entries.append(("manifest.json", manifest_bytes, 0o644))
    entries.append(("server/main.py", ENTRYPOINT_SOURCE.encode("utf-8"), 0o755))
    entries.append(("LICENSE", (ROOT / "LICENSE").read_bytes(), 0o644))
    entries.append(("README.md", (ROOT / "README.md").read_bytes(), 0o644))

    for py_file in sorted(SRC_PKG.glob("*.py")):
        arc = f"server/lib/tracevault/{py_file.name}"
        entries.append((arc, py_file.read_bytes(), 0o644))

    entries.sort(key=lambda item: item[0])

    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, raw_bytes, mode in entries:
            _add_zip_bytes(zf, arcname, raw_bytes, mode=mode)

    sha256_hex = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    (DIST_DIR / "SHA256SUMS.txt").write_text(
        f"{sha256_hex}  {BUNDLE_NAME}\n", encoding="utf-8"
    )

    server_json = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": MCP_SERVER_NAME,
        "title": "TraceVault — JSONL Log Index & Compaction Auditor",
        "description": (
            "Zero-dependency SQLite FTS5 JSONL log indexer, "
            "boundary-fact pinner & compaction auditor"
        ),
        "version": VERSION,
        "websiteUrl": f"https://github.com/{GITHUB_REPO}",
        "repository": {
            "url": f"https://github.com/{GITHUB_REPO}",
            "source": "github",
            "id": GITHUB_REPO_ID,
        },
        "packages": [
            {
                "registryType": "mcpb",
                "identifier": (
                    f"https://github.com/{GITHUB_REPO}/releases/download/v{VERSION}/{BUNDLE_NAME}"
                ),
                "version": VERSION,
                "fileSha256": sha256_hex,
                "transport": {
                    "type": "stdio",
                },
            }
        ],
    }
    (ROOT / "server.json").write_text(
        json.dumps(server_json, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "bundle": str(bundle_path),
                "size_bytes": bundle_path.stat().st_size,
                "sha256": sha256_hex,
                "server_json": str(ROOT / "server.json"),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
