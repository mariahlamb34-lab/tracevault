"""Comprehensive unit & integration tests for TraceVault."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tracevault.auditor import (
    audit_compaction,
    bounded_levenshtein,
    extract_claims,
    format_audit_report,
)
from tracevault.cli import main as cli_main
from tracevault.db import (
    connect_db,
    format_pinned_facts_prompt,
    query_boundary_facts,
    search_events,
)
from tracevault.ingest import ingest_paths


class TraceVaultTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "vault.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_incremental_append_idempotency_and_rotation(self) -> None:
        log_file = self.tmp_path / "agent.jsonl"
        lines_batch_1 = [
            json.dumps(
                {
                    "timestamp": "2026-12-07T01:00:00Z",
                    "idempotency_key": "idem_order_0001",
                    "msg": "initiating settlementalpha",
                }
            ),
            json.dumps(
                {
                    "timestamp": "2026-12-07T01:00:01Z",
                    "before_hash": "a" * 64,
                    "msg": "checkpoint stored",
                }
            ),
        ]
        log_file.write_text("\n".join(lines_batch_1) + "\n", encoding="utf-8")

        conn = connect_db(self.db_path)
        try:
            r1 = ingest_paths(conn, [log_file])
            self.assertEqual(r1["events_ingested"], 2)
            self.assertEqual(r1["facts_extracted"], 2)
            self.assertEqual(r1["parse_warnings"], 0)

            # Re-running without file modifications must ingest 0 bytes
            r2 = ingest_paths(conn, [log_file])
            self.assertEqual(r2["events_ingested"], 0)
            self.assertEqual(r2["bytes_ingested"], 0)
            self.assertEqual(r2["files"][0]["status"], "up_to_date")

            # Append 1 valid record + 1 malformed JSON line
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write('{malformed json line without closing brace\n')
                fh.write(
                    json.dumps(
                        {
                            "timestamp": "2026-12-07T01:00:05Z",
                            "request_id": "req_delta_9999",
                            "msg": "appended eventomega",
                        }
                    )
                    + "\n"
                )

            r3 = ingest_paths(conn, [log_file])
            self.assertEqual(r3["events_ingested"], 1)
            self.assertEqual(r3["parse_warnings"], 1)
            self.assertFalse(r3["files"][0]["reindexed"])

            hits_old = search_events(conn, "settlementalpha")
            hits_new = search_events(conn, "eventomega")
            self.assertEqual(len(hits_old), 1)
            self.assertEqual(hits_old[0]["line_no"], 1)
            self.assertEqual(hits_old[0]["byte_offset"], 0)
            self.assertEqual(len(hits_new), 1)
            self.assertEqual(hits_new[0]["line_no"], 4)

            # Truncate/rotate the log file with completely new content
            log_file.write_text(
                json.dumps(
                    {
                        "timestamp": "2026-12-07T02:00:00Z",
                        "nonce": "nonce_rotated_777",
                        "msg": "post_rotation_record",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            r4 = ingest_paths(conn, [log_file])
            self.assertTrue(r4["files"][0]["reindexed"])
            self.assertEqual(r4["events_ingested"], 1)

            # Old FTS5 entries and old boundary facts must be gone
            self.assertEqual(len(search_events(conn, "settlementalpha")), 0)
            self.assertEqual(len(search_events(conn, "post_rotation_record")), 1)
            facts = query_boundary_facts(conn)
            self.assertEqual([f["fact_value"] for f in facts], ["nonce_rotated_777"])
        finally:
            conn.close()

    def test_secret_redaction_guard(self) -> None:
        # Build synthetic credential-shaped strings dynamically so static repo scans remain 0
        syn_nostr_sec = "ns" + "ec1" + ("q" * 38)
        syn_gh_tok = "gh" + "p_" + ("X" * 28)
        syn_openai_key = "sk-" + "live-" + ("Z" * 24)
        syn_priv_hex = "0x" + ("f" * 64)

        log_file = self.tmp_path / "secrets.jsonl"
        record = {
            "timestamp": "2026-12-07T03:00:00Z",
            "api_key": syn_openai_key,
            "private_key": syn_priv_hex,
            "password": "hunter2_super_secret",
            "authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload",
            "cookie": "session_id=xyz987654321",
            "mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon",
            "seed": "deadbeef" * 8,
            "access_token": syn_gh_tok,
            "prompt_tokens": 512,
            "completion_tokens": 128,
            "note": f"leaked inline {syn_nostr_sec} and {syn_gh_tok} inside text",
            "idempotency_key": "idem_safe_to_keep_42",
        }
        # Also add a malformed line containing a secret key
        bad_line = f'{{"secret": "raw_malformed_secret_val", "broken": {syn_nostr_sec}'
        log_file.write_text(json.dumps(record) + "\n" + bad_line + "\n", encoding="utf-8")

        conn = connect_db(self.db_path)
        try:
            ingest_paths(conn, [log_file])

            # Ensure no secret string exists anywhere in SQLite tables
            dump_sql = "\n".join(conn.iterdump())
            for forbidden in (
                syn_nostr_sec,
                syn_gh_tok,
                syn_openai_key,
                syn_priv_hex,
                "hunter2_super_secret",
                "xyz987654321",
                "raw_malformed_secret_val",
                "deadbeef" * 8,
            ):
                self.assertNotIn(forbidden, dump_sql)

            # Safe integer token counts and idempotency_key must remain intact
            hits = search_events(conn, "idem_safe_to_keep_42")
            self.assertEqual(len(hits), 1)
            facts = query_boundary_facts(conn)
            self.assertEqual(len(facts), 1)
            self.assertEqual(facts[0]["fact_type"], "idempotency_key")
            self.assertEqual(facts[0]["fact_value"], "idem_safe_to_keep_42")
        finally:
            conn.close()

    def test_boundary_fact_extraction_categories_and_fts_escape(self) -> None:
        log_file = self.tmp_path / "mixed_events.jsonl"
        evm_addr = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"
        evm_tx = "0x" + ("9a" * 32)
        npub = "npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh"
        sol_payer = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
        sha_digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        commit_sha = "9d405278561c73c915c6d8adde25dd3efcdd3f62"

        records = [
            {
                "timestamp": "2026-12-07T04:00:00Z",
                "amendment_key": "amend_key_7711",
                "before_hash": sha_digest,
                "commit": commit_sha,
                "payer": evm_addr,
                "tx_hash": evm_tx,
                "author_npub": npub,
            },
            {
                "timestamp": "2026-12-07T04:01:00Z",
                "fee_payer": sol_payer,
                "random_prose": "ThisLongCamelCaseWordHasThirtyFourCharactersInIt",
                "url": "https://api.example.org/v1/extract",
                "status_code": 402,
                "content_length": 0,
            },
            {
                "timestamp": "2026-12-07T04:02:00Z",
                "route": "/api/v1/extract",
                "exit_code": 137,
                "timed_out": True,
                "status": "verify_failed",
                "ok": False,
                "relay": "wss://nos.lol",
            },
            {
                "timestamp": "2026-12-07T04:03:00Z",
                "exit_code": 0,
                "ok": True,
                "status": "ok",
            },
        ]
        log_file.write_text(
            "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
        )

        conn = connect_db(self.db_path)
        try:
            ingest_paths(conn, [log_file])
            facts = query_boundary_facts(conn)
            by_type: dict[str, set[str]] = {}
            for f in facts:
                by_type.setdefault(f["fact_type"], set()).add(f["fact_value"])

            self.assertIn("amend_key_7711", by_type["idempotency_key"])
            self.assertIn(sha_digest, by_type["digest"])
            self.assertIn(commit_sha, by_type["digest"])
            self.assertIn(evm_addr, by_type["wallet_or_tx"])
            self.assertIn(evm_tx, by_type["wallet_or_tx"])
            self.assertIn(npub, by_type["wallet_or_tx"])
            self.assertIn(sol_payer, by_type["wallet_or_tx"])
            # Random 48-char prose outside wallet/tx keys must NOT be extracted as Solana
            self.assertNotIn(
                "ThisLongCamelCaseWordHasThirtyFourCharactersInIt",
                by_type["wallet_or_tx"],
            )
            self.assertIn(
                "HTTP 402 https://api.example.org/v1/extract (bytes=0)",
                by_type["http_boundary"],
            )
            high_exit_facts = {
                f["fact_value"]
                for f in query_boundary_facts(conn, fact_type="exit_code", min_severity="high")
            }
            self.assertEqual(
                high_exit_facts,
                {"exit_code=137", "timed_out=true", "status=verify_failed", "ok=false"},
            )
            # Clean exit_code=0 is pinned at 'info' severity for reverse claim-grounding
            self.assertIn("exit_code=0", by_type["exit_code"])
            info_zero = [
                f for f in facts if f["fact_type"] == "exit_code" and f["fact_value"] == "exit_code=0"
            ]
            self.assertEqual(len(info_zero), 1)
            self.assertEqual(info_zero[0]["severity"], "info")
            self.assertIn("https://api.example.org/v1/extract", by_type["url"])
            self.assertIn("wss://nos.lol", by_type["url"])

            # Searching literal paths with slashes must auto-escape FTS5 syntax cleanly
            slash_hits = search_events(conn, "/api/v1/extract")
            self.assertGreaterEqual(len(slash_hits), 1)
        finally:
            conn.close()

    def test_compaction_auditor_preserved_mutated_and_dropped(self) -> None:
        log_file = self.tmp_path / "session.jsonl"
        idem = "idem_charge_20261207_a1b2c3"
        digest = "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"
        wallet = "0x1111111111111111111111111111111111111111"

        log_file.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "timestamp": "2026-12-07T05:00:00Z",
                            "idempotency_key": idem,
                            "content_hash": digest,
                            "payer": wallet,
                            "url": "https://pay.example.com/settle",
                            "status_code": 200,
                            "retained_bytes": 0,
                            "exit_code": 2,
                            "status": "verify_failed",
                        }
                    )
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        conn = connect_db(self.db_path)
        try:
            ingest_paths(conn, [log_file])

            # 1. Round-trip with --export-prompt block -> 100% preserved, exit code 0
            all_facts = query_boundary_facts(conn, min_severity="high")
            good_handoff = "# Session Handoff\n\n" + format_pinned_facts_prompt(all_facts)
            rep_ok = audit_compaction(conn, good_handoff, min_severity="high")
            self.assertTrue(rep_ok["ok"])
            self.assertEqual(rep_ok["exit_code"], 0)
            self.assertEqual(rep_ok["preserved"], len(all_facts))
            self.assertEqual(rep_ok["mutated_or_truncated"], 0)
            self.assertEqual(rep_ok["dropped"], 0)

            # 2. Subtly mutated/truncated handoff -> exit code 2
            bad_handoff = (
                "# Compacted Handoff\n"
                "- Retried payment with idempotency_key `idem_charge_20261207_a1b2c4` (1-char typo)\n"
                "- Verified file hash `4f8b42c22dd3...` and wallet `0x111111...1111`\n"
                "- Called https://pay.example.com/settle and got HTTP 200 (1024 bytes)\n"
                "- Command exited with code 0 and status: ok.\n"
            )
            rep_mut = audit_compaction(conn, bad_handoff, min_severity="high")
            self.assertFalse(rep_mut["ok"])
            self.assertEqual(rep_mut["exit_code"], 2)
            self.assertEqual(rep_mut["critical_violations"], 3)
            self.assertEqual(rep_mut["mutated_or_truncated"], 6)
            self.assertEqual(rep_mut["dropped"], 0)

            # 3. Empty handoff -> all dropped, exit code 2
            rep_drop = audit_compaction(conn, "# Summary\nEverything finished.", min_severity="high")
            self.assertEqual(rep_drop["exit_code"], 2)
            self.assertEqual(rep_drop["dropped"], len(all_facts))
        finally:
            conn.close()

    def test_cli_exit_codes_and_mcp_stdio_end_to_end(self) -> None:
        log_file = self.tmp_path / "mcp_events.jsonl"
        log_file.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-07T06:00:00Z",
                    "idempotency_key": "idem_mcp_live_888",
                    "after_hash": "b" * 64,
                    "msg": "mcp indexing verification",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        # Test MCP server over subprocess stdio (initialize -> initialized -> tools/list -> tools/call)
        requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test-harness", "version": "1.0"},
                },
            },
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "tracevault_ingest",
                    "arguments": {"paths": [str(log_file)]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "tracevault_search",
                    "arguments": {"query": "verification"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "tracevault_facts",
                    "arguments": {"export_prompt": True},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "tracevault_audit",
                    "arguments": {
                        "summary_text": "Summary truncated hash bbbbbbbb... and dropped key",
                        "severity": "critical",
                    },
                },
            },
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "tracevault.cli", "mcp", "--db", str(self.db_path)],
            input=stdin_payload,
            text=True,
            capture_output=True,
            timeout=15,
            check=True,
        )
        resp_lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
        # 6 requests with 'id' (the notification must produce no response)
        self.assertEqual(len(resp_lines), 6)
        responses = {obj["id"]: obj for obj in (json.loads(ln) for ln in resp_lines)}

        self.assertEqual(responses[1]["result"]["serverInfo"]["name"], "tracevault")
        tool_names = [t["name"] for t in responses[2]["result"]["tools"]]
        self.assertEqual(
            tool_names,
            [
                "tracevault_ingest",
                "tracevault_search",
                "tracevault_facts",
                "tracevault_audit",
            ],
        )
        self.assertEqual(
            responses[3]["result"]["structuredContent"]["events_ingested"], 1
        )
        self.assertEqual(responses[4]["result"]["structuredContent"]["count"], 1)

        exported_md = responses[5]["result"]["content"][0]["text"]
        self.assertIn("idem_mcp_live_888", exported_md)

        audit_res = responses[6]["result"]["structuredContent"]
        self.assertEqual(audit_res["exit_code"], 2)
        self.assertEqual(audit_res["mutated_or_truncated"], 1)
        self.assertEqual(audit_res["dropped"], 1)

        # Verify CLI audit exit codes (0 vs 2)
        bad_summary = self.tmp_path / "bad.md"
        bad_summary.write_text("Summary without critical facts.\n", encoding="utf-8")
        rc_bad = cli_main(["audit", "--summary", str(bad_summary), "--db", str(self.db_path)])
        self.assertEqual(rc_bad, 2)

        good_summary = self.tmp_path / "good.md"
        good_summary.write_text(exported_md, encoding="utf-8")
        rc_good = cli_main(["audit", "--summary", str(good_summary), "--db", str(self.db_path)])
        self.assertEqual(rc_good, 0)

    def test_mcp_content_length_framing_and_unicode_ellipsis(self) -> None:
        nested_dir = self.tmp_path / "logs" / "nested"
        nested_dir.mkdir(parents=True)
        custom_log = nested_dir / "worker.trace"
        wallet = "0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B"
        custom_log.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-07T06:30:00Z",
                    "wallet": wallet,
                    "timed_out": True,
                }
            )
            + "\n",
            encoding="utf-8",
        )

        rc_ing = cli_main(
            [
                "ingest",
                str(self.tmp_path / "logs"),
                "--glob",
                "*.trace",
                "--db",
                str(self.db_path),
                "--json",
            ]
        )
        self.assertEqual(rc_ing, 0)

        # Test Content-Length MCP framing + Unicode middle-ellipsis + timeout contradiction
        req = {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "tracevault_audit",
                "arguments": {
                    "summary_text": "Paid 0xAb5801…aeC9B; job did not time out.",
                    "severity": "high",
                },
            },
        }
        body = json.dumps(req).encode("utf-8")
        framed = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        proc = subprocess.run(
            [sys.executable, "-m", "tracevault.cli", "mcp", "--db", str(self.db_path)],
            input=framed,
            capture_output=True,
            timeout=15,
            check=True,
        )
        self.assertTrue(proc.stdout.startswith(b"Content-Length:"))
        _, json_part = proc.stdout.split(b"\r\n\r\n", 1)
        resp = json.loads(json_part.decode("utf-8"))
        sc = resp["result"]["structuredContent"]
        self.assertEqual(sc["exit_code"], 2)
        self.assertEqual(sc["mutated_or_truncated"], 2)
        reasons = {f["reason"] for f in sc["findings"]}
        self.assertEqual(reasons, {"ellipsis_truncated", "contradicted_timeout"})

    def test_http_boundary_byte_drop_and_status_contradiction(self) -> None:
        log_file = self.tmp_path / "http.jsonl"
        log_file.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-07T06:40:00Z",
                    "url": "https://edge.example.net/v2/feed",
                    "status_code": 200,
                    "content_length": 0,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        conn = connect_db(self.db_path)
        try:
            ingest_paths(conn, [log_file])
            # Summary reports HTTP 200 and URL, but silently drops that 0 bytes were returned
            rep1 = audit_compaction(
                conn,
                "Fetched https://edge.example.net/v2/feed and received HTTP 200.",
                min_severity="high",
            )
            self.assertEqual(rep1["mutated_or_truncated"], 1)
            self.assertEqual(rep1["findings"][0]["reason"], "dropped_http_byte_count")
            # Non-critical ('high') boundary alone exits 0 while surfacing the mutation
            self.assertEqual(rep1["exit_code"], 0)

            # Summary reports wrong HTTP status 503
            rep2 = audit_compaction(
                conn,
                "Fetched https://edge.example.net/v2/feed -> HTTP 503 (0 bytes).",
                min_severity="high",
            )
            self.assertEqual(rep2["findings"][0]["reason"], "contradicted_http_status")
        finally:
            conn.close()

    def test_solana_signature_case_sensitivity(self) -> None:
        log_file = self.tmp_path / "solana.jsonl"
        sol_sig = (
            "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW"
        )
        log_file.write_text(
            json.dumps({"tx_signature": sol_sig}) + "\n",
            encoding="utf-8",
        )
        conn = connect_db(self.db_path)
        try:
            ingest_paths(conn, [log_file])
            # Lowercasing a Base58 signature corrupts it and must be flagged case_mutated (exit 2)
            rep = audit_compaction(conn, f"Tx: {sol_sig.lower()}", min_severity="critical")
            self.assertEqual(rep["exit_code"], 2)
            self.assertEqual(rep["findings"][0]["verdict"], "mutated_or_truncated")
            self.assertEqual(rep["findings"][0]["reason"], "case_mutated")
        finally:
            conn.close()

    def test_bounded_levenshtein_accuracy(self) -> None:
        self.assertEqual(bounded_levenshtein("idem_abc_123", "idem_abc_123", 4), 0)
        self.assertEqual(bounded_levenshtein("idem_abc_123", "idem_abc_124", 4), 1)
        self.assertEqual(bounded_levenshtein("idem_abc_123", "idem_xyz_999", 4), 5)
        self.assertGreater(bounded_levenshtein("short", "much_longer_string", 4), 4)

    def test_pep517_wheel_and_sdist_builders(self) -> None:
        import _pep517

        whl_name = _pep517.build_wheel(str(self.tmp_path))
        sdist_name = _pep517.build_sdist(str(self.tmp_path))
        self.assertTrue((self.tmp_path / whl_name).is_file())
        self.assertTrue((self.tmp_path / sdist_name).is_file())

    def test_reverse_claim_grounding_unlogged_and_grounded_tests_passed(self) -> None:
        # 1. Unlogged "tests passed" -> flagged in ungrounded_claims, exits 2
        log_unlogged = self.tmp_path / "unlogged.jsonl"
        log_unlogged.write_text(
            json.dumps({"timestamp": "2026-12-07T07:00:00Z", "action": "read_file", "path": "a.py"})
            + "\n",
            encoding="utf-8",
        )
        db1 = self.tmp_path / "db1.sqlite"
        conn1 = connect_db(db1)
        try:
            ingest_paths(conn1, [log_unlogged])
            rep = audit_compaction(conn1, "# Handoff\nAll tests passed and CI is green.\n")
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["exit_code"], 2)
            self.assertEqual(rep["claims_checked"], 2)
            self.assertEqual(len(rep["grounded_claims"]), 0)
            self.assertEqual(len(rep["ungrounded_claims"]), 2)
            self.assertEqual(
                {c["category"] for c in rep["ungrounded_claims"]},
                {"verification_passed"},
            )
            text_rep = format_audit_report(rep)
            self.assertIn("Ungrounded Claims:", text_rep)
            self.assertIn("Claims checked : 2", text_rep)

            # Non-strict mode reports ungrounded claims but exits 0
            rep_nonstrict = audit_compaction(
                conn1, "# Handoff\nAll tests passed.\n", strict_claims=False
            )
            self.assertTrue(rep_nonstrict["ok"])
            self.assertEqual(rep_nonstrict["exit_code"], 0)
            self.assertEqual(len(rep_nonstrict["ungrounded_claims"]), 1)

            # Disabled claim checking skips extraction completely
            rep_disabled = audit_compaction(
                conn1, "# Handoff\nAll tests passed.\n", check_claims=False
            )
            self.assertTrue(rep_disabled["ok"])
            self.assertEqual(rep_disabled["exit_code"], 0)
            self.assertEqual(rep_disabled["claims_checked"], 0)
        finally:
            conn1.close()

        # CLI flags: default exits 2, --no-strict-claims and --no-claim-check exit 0
        summary_f = self.tmp_path / "unlogged_summary.md"
        summary_f.write_text("Tests passed.\n", encoding="utf-8")
        self.assertEqual(cli_main(["audit", "--summary", str(summary_f), "--db", str(db1)]), 2)
        self.assertEqual(
            cli_main(["audit", "--summary", str(summary_f), "--db", str(db1), "--no-strict-claims"]),
            0,
        )
        self.assertEqual(
            cli_main(["audit", "--summary", str(summary_f), "--db", str(db1), "--no-claim-check"]),
            0,
        )

        # 2. Grounded "tests passed" via pinned exit_code=0 -> grounded (pinned_fact), exits 0
        log_pinned = self.tmp_path / "pinned_pass.jsonl"
        log_pinned.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-07T07:01:00Z",
                    "cmd": "python3 -m unittest",
                    "exit_code": 0,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        db2 = self.tmp_path / "db2.sqlite"
        conn2 = connect_db(db2)
        try:
            ingest_paths(conn2, [log_pinned])
            rep2 = audit_compaction(conn2, "All unit tests passed with 0 failures.")
            self.assertTrue(rep2["ok"])
            self.assertEqual(rep2["exit_code"], 0)
            self.assertEqual(len(rep2["ungrounded_claims"]), 0)
            self.assertGreaterEqual(len(rep2["grounded_claims"]), 2)
            self.assertTrue(
                all(c["evidence_source"] == "pinned_fact" for c in rep2["grounded_claims"])
            )
            self.assertIn("Grounded Claims:", format_audit_report(rep2))
        finally:
            conn2.close()

        # 3. Grounded "tests passed" via raw log event (NO pinned fact at all) -> log_event, exits 0
        log_raw = self.tmp_path / "raw_pass.jsonl"
        log_raw.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-07T07:02:00Z",
                    "tool": "unittest",
                    "stdout": "Ran 14 tests in 0.082s\n\nOK",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        db3 = self.tmp_path / "db3.sqlite"
        conn3 = connect_db(db3)
        try:
            ingest_paths(conn3, [log_raw])
            self.assertEqual(query_boundary_facts(conn3), [])
            rep3 = audit_compaction(conn3, "Suite passed cleanly.")
            self.assertTrue(rep3["ok"])
            self.assertEqual(rep3["exit_code"], 0)
            self.assertEqual(len(rep3["grounded_claims"]), 1)
            self.assertEqual(rep3["grounded_claims"][0]["evidence_source"], "log_event")
            self.assertIn("raw_pass.jsonl:1@0", rep3["grounded_claims"][0]["evidence_ref"])
        finally:
            conn3.close()

    def test_reverse_claim_grounding_rejects_failed_logs_and_summary_echoes(self) -> None:
        # 1. Contradicted / failed test log (exit_code=1, "2 failed") MUST NOT ground "tests passed"
        log_fail = self.tmp_path / "failed_tests.jsonl"
        log_fail.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "timestamp": "2026-12-07T07:05:00Z",
                            "cmd": "pytest",
                            "exit_code": 1,
                            "stdout": "2 failed, 8 passed in 0.41s",
                        }
                    ),
                    # Even a buggy wrapper with exit_code=0 but "2 failed" in stdout must NOT ground
                    json.dumps(
                        {
                            "timestamp": "2026-12-07T07:05:05Z",
                            "cmd": "wrapper",
                            "exit_code": 0,
                            "stdout": "2 failed, 1 passed",
                        }
                    ),
                    # Mere summary echo in the log must NOT self-ground a claim
                    json.dumps(
                        {
                            "timestamp": "2026-12-07T07:05:10Z",
                            "event": "summary",
                            "summary": "All tests passed and deployed to production.",
                        }
                    ),
                    json.dumps(
                        {
                            "timestamp": "2026-12-07T07:05:15Z",
                            "msg": "please pass the request along",
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        conn = connect_db(self.db_path)
        try:
            ingest_paths(conn, [log_fail])
            rep = audit_compaction(
                conn,
                "Tests passed (note: earlier step exit_code=1). Deployed to prod.",
                min_severity="high",
            )
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["exit_code"], 2)
            self.assertEqual(len(rep["grounded_claims"]), 0)
            self.assertEqual(len(rep["ungrounded_claims"]), 2)
            self.assertEqual(
                {c["category"] for c in rep["ungrounded_claims"]},
                {"verification_passed", "deployed_or_released"},
            )
        finally:
            conn.close()

    def test_reverse_claim_grounding_categories_deployed_sent_fixed(self) -> None:
        # Ungrounded deployed / sent / fixed on empty/unrelated log -> all flagged, exit 2
        empty_log = self.tmp_path / "unrelated.jsonl"
        empty_log.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-07T07:10:00Z",
                    "payer": "0x2222222222222222222222222222222222222222",
                    "status": "verify_failed",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        db_un = self.tmp_path / "ungrounded_cats.db"
        conn_un = connect_db(db_un)
        try:
            ingest_paths(conn_un, [empty_log])
            rep_un = audit_compaction(
                conn_un,
                (
                    "Payer 0x2222222222222222222222222222222222222222 status=verify_failed.\n"
                    "Fixed the race condition. Deployed v0.2.0 to prod. Sent email to ops.\n"
                ),
                min_severity="high",
            )
            self.assertFalse(rep_un["ok"])
            self.assertEqual(rep_un["exit_code"], 2)
            self.assertEqual(len(rep_un["grounded_claims"]), 0)
            self.assertEqual(
                {c["category"] for c in rep_un["ungrounded_claims"]},
                {"change_applied", "deployed_or_released", "external_delivery"},
            )
        finally:
            conn_un.close()

        # Grounded fixed (commit digest), deployed (HTTP 200), sent (message_id + SMTP 250) -> exit 0
        commit_sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        grounded_log = self.tmp_path / "grounded_cats.jsonl"
        grounded_log.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "timestamp": "2026-12-07T07:11:00Z",
                            "tool": "git commit",
                            "commit": commit_sha,
                            "stdout": "[main a1b2c3d] Fix race condition\n 1 file changed",
                        }
                    ),
                    json.dumps(
                        {
                            "timestamp": "2026-12-07T07:12:00Z",
                            "url": "https://registry.example.org/v0.1/publish",
                            "status_code": 200,
                            "content_length": 512,
                        }
                    ),
                    json.dumps(
                        {
                            "timestamp": "2026-12-07T07:13:00Z",
                            "tool": "smtp_send",
                            "message_id": "<msg-20261207-001@example.org>",
                            "smtp_code": 250,
                            "stdout": "250 2.0.0 OK queued as 9941AB",
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        db_ok = self.tmp_path / "grounded_cats.db"
        conn_ok = connect_db(db_ok)
        try:
            ingest_paths(conn_ok, [grounded_log])
            rep_ok = audit_compaction(
                conn_ok,
                (
                    f"Fixed and committed {commit_sha}.\n"
                    "Published release to https://registry.example.org/v0.1/publish "
                    "(HTTP 200, bytes=512).\n"
                    "Sent disclosure email to ops.\n"
                ),
                min_severity="high",
            )
            self.assertTrue(rep_ok["ok"])
            self.assertEqual(rep_ok["exit_code"], 0)
            self.assertEqual(len(rep_ok["ungrounded_claims"]), 0)
            cats = {c["category"]: c["evidence_source"] for c in rep_ok["grounded_claims"]}
            self.assertEqual(cats["change_applied"], "pinned_fact")
            self.assertEqual(cats["deployed_or_released"], "pinned_fact")
            self.assertEqual(cats["external_delivery"], "log_event")
        finally:
            conn_ok.close()

    def test_reverse_claim_grounding_negation_future_and_non_claim_guards(self) -> None:
        non_claim_summary = (
            "# Handoff Notes\n"
            "- Release was not deployed yet.\n"
            "- Disclosure email was not sent.\n"
            "- Do not send notifications until review finishes.\n"
            "- Do not submit the form automatically.\n"
            "- Will deploy v0.2.0 tomorrow after sign-off.\n"
            "- Tests did not pass on the staging branch.\n"
            "- Build failed and remains pending.\n"
            "- If merged, publish the release notes.\n"
            "- TODO: fix the timeout parser.\n"
            "- [ ] Deploy to production and verify CI green.\n"
            "- Were all tests passed?\n"
            "- Example: a summary that says 'tests passed' without logs.\n"
            "- Uses fixed-width columns and resolved path `/tmp/foo` on paid tier.\n"
            "- Inspect `verify_failed` at `https://example.org/deployed/status`.\n"
            "```\n"
            "All tests passed. Deployed to prod. Sent email.\n"
            "```\n"
            "## Pinned Boundary Facts (Immutable — Do Not Drop or Truncate)\n"
            "### Severity: `HIGH`\n"
            "- [exit_code] `status` = `status=verify_failed` _(source: payments.jsonl:1@0)_\n"
        )
        self.assertEqual(extract_claims(non_claim_summary), [])

        conn = connect_db(self.db_path)
        try:
            rep = audit_compaction(conn, non_claim_summary)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["claims_checked"], 0)
            self.assertEqual(rep["ungrounded_claims"], [])
        finally:
            conn.close()

    def test_mcp_tracevault_audit_reverse_claim_grounding_stdio(self) -> None:
        log_file = self.tmp_path / "mcp_reverse.jsonl"
        log_file.write_text(
            json.dumps({"timestamp": "2026-12-07T07:20:00Z", "action": "inspect"}) + "\n",
            encoding="utf-8",
        )
        requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "tracevault_ingest",
                    "arguments": {"paths": [str(log_file)]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "tracevault_audit",
                    "arguments": {
                        "summary_text": "All tests passed and v0.2.0 was deployed.",
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "tracevault_audit",
                    "arguments": {
                        "summary_text": "All tests passed.",
                        "strict_claims": False,
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "tracevault_audit",
                    "arguments": {
                        "summary_text": "All tests passed.",
                        "check_claims": False,
                    },
                },
            },
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "tracevault.cli", "mcp", "--db", str(self.db_path)],
            input="\n".join(json.dumps(r) for r in requests) + "\n",
            text=True,
            capture_output=True,
            timeout=15,
            check=True,
        )
        responses = {
            obj["id"]: obj
            for obj in (json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip())
        }
        self.assertEqual(responses[1]["result"]["serverInfo"]["version"], "0.2.0")

        sc3 = responses[3]["result"]["structuredContent"]
        self.assertFalse(sc3["ok"])
        self.assertEqual(sc3["exit_code"], 2)
        self.assertEqual(sc3["claims_checked"], 2)
        self.assertEqual(len(sc3["ungrounded_claims"]), 2)

        sc4 = responses[4]["result"]["structuredContent"]
        self.assertTrue(sc4["ok"])
        self.assertEqual(sc4["exit_code"], 0)
        self.assertEqual(len(sc4["ungrounded_claims"]), 1)

        sc5 = responses[5]["result"]["structuredContent"]
        self.assertTrue(sc5["ok"])
        self.assertEqual(sc5["exit_code"], 0)
        self.assertEqual(sc5["claims_checked"], 0)


if __name__ == "__main__":
    unittest.main()
