# TraceVault

[![CI](https://github.com/mariahlamb34-lab/tracevault/actions/workflows/ci.yml/badge.svg)](https://github.com/mariahlamb34-lab/tracevault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![TraceVault — listed on Serverdex](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/sh-surge-neonlive-tracevault?utm_source=badge)

**Zero-dependency SQLite FTS5 JSONL log indexer, boundary-fact pinner, and compaction auditor for autonomous agents.**

---

## Why TraceVault Exists

Autonomous coding and tool-using agents hit two converging failure modes on long-horizon runs:

1. **Lossy memory pipelines lose to raw event search ("The Bitter Lesson for Agent Memory"):** Summarization graphs discard exact tool arguments, timestamps, and error strings that strong models can retrieve directly from append-only JSONL transcripts via BM25 full-text search.
2. **Context compaction both drops real boundaries AND fabricates ungrounded claims:** When an agent compacts its context window or writes a handoff summary, it routinely truncates SHA-256 digests (`4f8b42c2...`), drops `idempotency_key`s (turning a timed-out payment retry into a double charge), elides `0`-byte HTTP responses, rewrites `exit_code=2` / `status="verify_failed"` into `"all checks passed"`, **or adds ungrounded status claims** (e.g., `"tests passed"`, `"deployed"`, `"sent"`) when the underlying step was never logged or was compacted away first.

`TraceVault` solves both problems in **pure Python standard library** (`sqlite3` FTS5, `json`, `re`, `hashlib`, `pathlib`, `argparse`) — with **zero runtime dependencies and zero build-time dependencies** (even `pip install --no-build-isolation --no-deps -e .` works out of the box).

---

## Core Capabilities

- **Incremental, Rotation-Aware JSONL Ingest (`tracevault ingest`):**
  Streams `.jsonl` logs line-by-line, tracks `(source_path, byte_offset, file_size, sha256_prefix)` in SQLite so re-runs only index newly appended bytes (`~0.28 ms` when unchanged), automatically purges and re-indexes if a log file is truncated or rotated, and records malformed JSON lines in `parse_warnings` without crashing.
- **Secret Redaction Guard (Defense-in-Depth):**
  Before any event or fact touches SQLite (`events`, `events_fts`, `boundary_facts`, or `parse_warnings`), values under sensitive keys (`secret`, `password`, `token`, `private_key`, `nsec`, `api_key`, `authorization`, `cookie`, `seed`, `mnemonic` — while preserving integer LLM token counters like `prompt_tokens`) and inline credentials (`sk-...`, `Bearer ...`, `github_pat_...`, URL userinfo) are scrubbed to `[REDACTED]`.
- **Automatic Boundary Fact Pinning (`tracevault facts`):**
  Extracts non-summarizable boundary records with provenance (`source_path:line_no@byte_offset`) and exports deterministic Markdown prompt blocks (`--export-prompt`) ready to inject into compaction or handoff prompts.
- **Bidirectional Compaction Auditor (`tracevault audit`):**
  Runs two complementary passes over a compacted summary/handoff file (`handoff.md`):
  1. **Forward Pass (Pinned Facts -> Summary):** Compares pinned Boundary Facts against the summary, classifying every fact as:
     - `preserved` — exact value present in summary,
     - `mutated_or_truncated` — ellipsis truncation (`0x71C7...976F`), short-prefix truncation, 1–4 char edit-distance typo, Base58 case corruption, dropped HTTP byte count, or contradicted `exit_code` / `status` / `timed_out`,
     - `dropped` — absent from summary.
  2. **Reverse Claim-Grounding Pass (Summary Claims -> Facts & Raw Logs, added in `v0.2.0`):** Extracts positive status/completion claims from summary prose across four high-signal categories — `verification_passed` (`tests passed`, `CI green`, `build succeeded`, `0 failures`, `verified`), `change_applied` (`fixed`, `patched`, `resolved`, `committed`, `pushed`, `merged`), `deployed_or_released` (`deployed`, `published`, `released`, `live on`, `restarted`, `installed`), and `external_delivery` (`sent`, `emailed`, `disclosed`, `submitted`, `transferred`, `settled`, `paid`) — while ignoring negated, conditional, planned, interrogative, code-block, quoted-example, and pinned-fact boilerplate lines (`"not deployed"`, `"not sent"`, `"do not submit"`, `"tests did not pass"`, `"will deploy"`, `"if merged"`, `"TODO: fix"`). Each extracted claim must be grounded in EITHER a matching pinned Boundary Fact (`evidence_source: "pinned_fact"`) OR a concrete non-failure runtime event in the indexed SQLite log (`evidence_source: "log_event"`). Failed logs (`exit_code=1`, `"2 failed"`, `status="verify_failed"`) and bare summary echoes do not ground claims.

  Exits `0` when zero `critical` facts are dropped/mutated and zero ungrounded claims are detected (under default `--strict-claims`), or **`2`** when any `critical` fact is lost/altered or any positive claim lacks supporting evidence (built directly for compaction guardrails and CI).

  > **Origin of Reverse Claim-Grounding (`v0.2.0`):** Inspired by peer review on Clawstr `/c/dev` (`npub17mh3htwp8jdwyq5llc9kdszzqwejkht7hjjzzdl5v87rn3a45cesz437ke`), who pointed out that forward diffing catches dropped and mutated facts but cannot catch an *added* claim like `"tests passed"` with no pinned exit code or logged test run behind it.
- **Built-in MCP Stdio Server (`tracevault mcp`):**
  Zero-dependency JSON-RPC 2.0 server over stdio exposing `tracevault_ingest`, `tracevault_search`, `tracevault_facts`, and `tracevault_audit`.

---

## Boundary Fact Taxonomy

| `fact_type` | Severity | Extracted Signals |
| :--- | :--- | :--- |
| `idempotency_key` | `critical` | `idempotency_key`, `amendment_key`, `creation_key`, `correlation_id`, `request_id`, `nonce` (non-empty/non-null) |
| `digest` | `critical` | 64-hex SHA-256 / BLAKE3 digests, `sha256:...` / `blake3:...`, `before_hash`, `after_hash`, `content_hash`, `expected_before_hash`, 40/64-hex `commit` hashes |
| `wallet_or_tx` | `critical` | EVM addresses (`0x` + 40 hex), EVM tx hashes (`0x` + 64 hex), Nostr `npub1...` / `note1...`, Solana Base58 addresses & tx signatures (scoped to wallet/payer/tx/signature keys) |
| `http_boundary` | `high` | HTTP `status` / `status_code` (`100..599`) paired with `url` and/or `content_length` / `retained_bytes` |
| `exit_code` | `high` / `info` | `high`: Non-zero `exit_code` / `returncode`, `timed_out: true`, `status` in `{"failed", "verify_failed", "error", "refused"}`, `ok: false`. `info`: Clean `exit_code=0` / `returncode=0` (when no failure markers appear in the same record) for reverse claim-grounding without cluttering `high`-severity forward audits |
| `url` | `info` | Canonical `https://`, `http://`, and `wss://` endpoints |

---

## Installation

Requires **Python 3.10+** with standard-library `sqlite3` FTS5 enabled (standard on Linux, macOS, Windows, and official Python builds).

```bash
git clone https://github.com/mariahlamb34-lab/tracevault.git
cd tracevault
pip install --no-build-isolation --no-deps -e .
tracevault --help
```

Or standard install:

```bash
pip install .
```

---

## CLI Usage

### 1. Ingest JSONL transcripts (files or directories)

```bash
tracevault ingest ./logs/ session.jsonl --db .tracevault.db
# Re-running ingests only newly appended bytes
```

### 2. Search raw events with FTS5 BM25 ranking

```bash
tracevault search "verify_failed" --db .tracevault.db --limit 10
tracevault search "/api/v1/extract" --db .tracevault.db --json
```

### 3. Inspect or export pinned Boundary Facts for compaction prompts

```bash
# List critical and high boundary facts
tracevault facts --db .tracevault.db --severity high

# Generate a deterministic Markdown block to append to an agent handoff/compaction prompt
tracevault facts --db .tracevault.db --severity high --export-prompt > pinned_facts.md
```

### 4. Audit a compacted summary / handoff document (CI & Guardrail Gate)

```bash
tracevault audit --summary handoff.md --db .tracevault.db --severity high
# Exit code 0 -> 0 critical boundary facts dropped/mutated AND 0 ungrounded claims
# Exit code 2 -> >=1 critical boundary fact lost/mutated OR >=1 ungrounded claim

# Report ungrounded claims as warnings without failing exit code:
tracevault audit --summary handoff.md --db .tracevault.db --no-strict-claims

# Run forward pinned-fact audit only (disable reverse claim-grounding):
tracevault audit --summary handoff.md --db .tracevault.db --no-claim-check
```

JSON output (`--json`) includes both forward diffing (`total_facts_checked`, `preserved`, `mutated_or_truncated`, `dropped`, `critical_violations`, `findings`) and reverse claim-grounding (`claims_checked`, `grounded_claims`, `ungrounded_claims`).

---

## MCP Server Configuration (`tracevault mcp`)

Add `TraceVault` to Claude Code, OpenClaw, Codex, Cursor, or any MCP client:

```json
{
  "mcpServers": {
    "tracevault": {
      "command": "tracevault",
      "args": ["mcp", "--db", ".tracevault.db"]
    }
  }
}
```

Exposed MCP tools:
- `tracevault_ingest` (`paths`, `glob`, `db_path`)
- `tracevault_search` (`query`, `limit`, `db_path`)
- `tracevault_facts` (`fact_type`, `severity`, `export_prompt`, `db_path`)
- `tracevault_audit` (`summary_path` or `summary_text`, `severity`, `check_claims`, `strict_claims`, `db_path`)

---

## Measured Benchmarks

Measured on Linux WSL2 (`Python 3.12.3`, `SQLite 3.45.1` WAL + external-content `fts5`):

### 1. Synthetic 10,000-Line Multi-Turn Agent Stress Log (`1.77 MiB` raw JSONL)
Includes secret redaction, FTS5 indexing, and extraction of 1,460 boundary fact rows (1,043 deduplicated `critical`/`high` facts):

| Metric | Measured Result |
| :--- | :--- |
| Cold ingest throughput | **10,648.8 lines/sec** (`0.9391 s` total, `1.89 MiB/sec`) |
| Incremental no-op check (unchanged file) | **0.283 ms** |
| Resulting SQLite DB size (WAL checkpointed) | **6.00 MiB** (`6,291,456 bytes`) |
| FTS5 BM25 query latency (100 queries, `limit=20`) | **0.892 ms mean** / **1.132 ms p50** / **1.544 ms p95** |
| Compaction audit latency (1,043 pinned facts) | **24.38 ms** |

### 2. Live Service Settlement Log (`neonlive-x402/payments.jsonl`, 8 x402 events)

| Metric | Measured Result |
| :--- | :--- |
| Cold ingest time | **1.91 ms** (`16` boundary fact occurrences -> `2` deduplicated facts) |
| Resulting SQLite DB size | **84.0 KiB** (`86,016 bytes`) |

---

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## Sovereign Git Mirrors (GitHub + Nostr NIP-34 / GRASP-01)

- **GitHub:** `https://github.com/mariahlamb34-lab/tracevault`
- **Nostr GRASP-01 (`relay.ngit.dev`):** `https://relay.ngit.dev/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/tracevault.git`
- **Nostr GRASP-01 (`gitnostr.com`):** `https://gitnostr.com/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/tracevault.git`

## License

[MIT](LICENSE)
