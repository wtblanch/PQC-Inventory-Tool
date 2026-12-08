import json
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pqc_inventory as scanner

SUBSCRIPTION = "11111111-2222-4333-8444-555555555555"
TLS_FLAG = "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10"


def resource(kind="Microsoft.Sql/servers", name="sql-test", properties=None):
    return {
        "id": f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-test/providers/{kind}/{name}",
        "name": name, "type": kind, "subscriptionId": SUBSCRIPTION,
        "properties": properties if properties is not None else {"minimalTlsVersion": "1.0"},
    }


def response(data, code=0):
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        data = {"count": len(data["data"]), "total_records": data.get("totalRecords", len(data["data"])), **data}
    return subprocess.CompletedProcess([], code, json.dumps(data), "")


class ScannerTests(unittest.TestCase):
    def test_repo_detects_crypto_and_skips_comments_and_build_dirs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("# RSA comment only\nkey = 'RSA'\n", encoding="utf-8")
            (root / "target").mkdir()
            (root / "target" / "bad.py").write_text("RSA", encoding="utf-8")
            findings = scanner.scan_repo(root)
            self.assertEqual([(f["rule"], f["line"]) for f in findings], [("classical-key-exchange", 2)])

    def test_repo_evidence_does_not_copy_the_entire_source_line(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("key = 'RSA'; password = 'private-secret-value'\n", encoding="utf-8")
            findings = scanner.scan_repo(root)
            self.assertEqual(findings[0]["evidence"], "RSA")
            self.assertNotIn("private-secret-value", json.dumps(findings))

    def test_report_files_are_private_and_replaced_atomically(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "findings.json"
            path.write_text("old report", encoding="utf-8")
            scanner.write_text_atomic(path, "complete report")
            self.assertEqual(path.read_text(encoding="utf-8"), "complete report")
            if os.name != "nt":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_report_outputs_are_valid_and_escape_html(self):
        with tempfile.TemporaryDirectory() as temp:
            finding = {"source": "repository", "file": "<bad>.py", "line": 1, "rule": "test", "severity": "review", "status": "pattern-match", "evidence": "x", "recommendation": "Review <input>"}
            scanner.write_report([finding], temp, ["fixture"])
            report = json.loads((Path(temp) / "findings.json").read_text())
            self.assertTrue(report["read_only"])
            self.assertIn("risk", report["findings"][0])
            page = (Path(temp) / "report.html").read_text()
            self.assertIn("&lt;input&gt;", page)
            self.assertIn("bar-filter severity-review", page)
            self.assertIn("Clear filter", page)
            self.assertIn("Risk", page)
            self.assertIn("Remediation", page)
            self.assertIn("row.hidden", page)
            self.assertIn("Findings: 1", (Path(temp) / "report.md").read_text())

    def test_azure_resource_mapping_marks_coverage_unknown(self):
        original = scanner._run_azure_command
        try:
            scanner._run_azure_command = lambda *a, **k: response({"data": [resource("Microsoft.KeyVault/vaults", "kv", {"sku": "standard"})]})
            f = scanner.run_azure("11111111-2222-4333-8444-555555555555")[0]
            self.assertEqual(f["status"], "inventory-only")
            self.assertIn("does not enumerate key algorithms", f["recommendation"])
        finally:
            scanner._run_azure_command = original

    def test_invalid_subscription_is_rejected_before_cli(self):
        with self.assertRaisesRegex(ValueError, "subscription UUID"):
            scanner.run_azure("all-subscriptions")

    def test_azure_tls_settings_are_evidence_not_pqc_compliance(self):
        original = scanner._run_azure_command
        rows = [
            resource(properties={"minimalTlsVersion": "1.2"}),
            resource("Microsoft.ApiManagement/service", "apim", {"customProperties": {TLS_FLAG: "False"}}),
        ]
        try:
            scanner._run_azure_command = lambda *a, **k: response({"data": rows})
            findings = scanner.run_azure("11111111-2222-4333-8444-555555555555")
            self.assertEqual(findings[0]["status"], "tls-floor-observed-pqc-unknown")
            self.assertEqual(findings[1]["status"], "legacy-flags-disabled")
            self.assertTrue(all("do not prove" in f["recommendation"] or "not proof" in f["recommendation"] for f in findings))
        finally:
            scanner._run_azure_command = original

    def test_actionable_findings_get_guarded_remediation_and_undo_scripts(self):
        fixtures = [
            {"source": "azure", "resource_id": "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg-test/providers/Microsoft.Sql/servers/sql-test", "subscription_id": "11111111-2222-4333-8444-555555555555", "resource_type": "microsoft.sql/servers", "rule": "sql-server-tls-floor", "severity": "high", "status": "legacy-tls-floor", "evidence": {"minimalTlsVersion": "1.0"}, "recommendation": "Raise the TLS floor."},
            {"source": "azure", "resource_id": "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg-test/providers/Microsoft.ApiManagement/service/apim-test", "subscription_id": "11111111-2222-4333-8444-555555555555", "resource_type": "microsoft.apimanagement/service", "rule": "apim-legacy-tls-flags", "severity": "high", "status": "legacy-flags-enabled", "evidence": {"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10": "True"}, "recommendation": "Disable TLS 1.0 after compatibility review."},
        ]
        with tempfile.TemporaryDirectory() as temp:
            scanner.write_report(fixtures, temp, ["fixture"], experimental_scripts=True)
            report = json.loads((Path(temp) / "findings.json").read_text())
            scripts = []
            for finding in report["findings"]:
                self.assertIsNotNone(finding["scripts"])
                self.assertTrue(finding["scripts"]["possible_risk"])
                for key in ("remediate", "undo"):
                    path = Path(temp, finding["scripts"][key])
                    self.assertTrue(path.is_file())
                    content = path.read_text()
                    self.assertIn("param([switch]$Apply,", content)
                    self.assertIn("APPLY $ResourceName", content)
                    scripts.append(path)
            self.assertIn("dry-run by default", (Path(temp) / "report.html").read_text())
            if shutil.which("pwsh"):
                parser = Path(temp, "parse.ps1")
                parser.write_text("foreach ($p in $args) { $tokens=$null; $errors=$null; [System.Management.Automation.Language.Parser]::ParseFile($p,[ref]$tokens,[ref]$errors) | Out-Null; if ($errors) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 } }\n")
                subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-File", str(parser), *map(str, scripts)], check=True, capture_output=True, text=True)
                for script in scripts[::2]:
                    dry_run = subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-File", str(script)], check=True, capture_output=True, text=True)
                    self.assertIn("Dry run only", dry_run.stdout)

    def test_remediation_quotes_resource_names_and_rejects_unknown_tls_floor(self):
        finding = {"source": "azure", "resource_id": "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/rg-test/providers/Microsoft.Sql/servers/sql'; throw 'Injected", "subscription_id": "11111111-2222-4333-8444-555555555555", "rule": "sql-server-tls-floor", "status": "legacy-tls-floor", "evidence": {"minimalTlsVersion": "1.0"}}
        with tempfile.TemporaryDirectory() as temp:
            scripts = scanner.remediation_scripts(finding, Path(temp), "finding-001-0123456789")
            self.assertIsNotNone(scripts)
            content = Path(temp, "remediate.ps1").read_text(encoding="utf-8")
            self.assertIn("$ResourceName = 'sql''; throw ''Injected'", content)
            unknown = {**finding, "evidence": {"minimalTlsVersion": None}}
            self.assertIsNone(scanner.remediation_scripts(unknown, Path(temp), "finding-002-0123456789"))
            wrong_subscription = {**finding, "subscription_id": "22222222-2222-4333-8444-555555555555"}
            self.assertIsNone(scanner.remediation_scripts(wrong_subscription, Path(temp), "finding-003-0123456789"))

    def test_collection_counts_and_prunes_without_reading_excluded_trees(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("RSA RSA ECDSA Ed25519PrivateKey\n", encoding="utf-8")
            (root / "bad.py").write_bytes(b"\xff secret-content")
            (root / "huge.py").write_bytes(b"x" * (scanner.MAX_FILE_BYTES + 1))
            (root / "image.bin").write_bytes(b"\0")
            for name in ("target", "previous-report", "current-report"):
                (root / name).mkdir()
                (root / name / "leak.py").write_text("RSA", encoding="utf-8")
            (root / "previous-report" / scanner.OUTPUT_MARKER).touch()
            with patch.object(scanner.os, "scandir", wraps=os.scandir) as walk:
                result = scanner.scan_repo(root, [root / "current-report"])
                self.assertEqual(walk.call_count, 1)
            c = result.coverage
            self.assertEqual((c["discovered"], c["scanned"], c["excluded"], c["failed"]), (4, 1, 1, 2))
            self.assertEqual(c["pruned_directories"], 3)
            self.assertEqual(c["status"], "partial")
            self.assertNotIn("secret-content", json.dumps(c))
            self.assertEqual([f["column"] for f in result], [1, 5, 9, 15])

    def test_directory_and_file_read_errors_are_reported_without_source_text(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "blocked.py").write_text("RSA")
            with patch.object(scanner, "_read_source_file", side_effect=PermissionError("secret-content")):
                result = scanner.scan_repo(root)
            self.assertEqual(result.coverage["status"], "failed")
            self.assertEqual(result.coverage["reasons"]["file-read-error"], 1)
            with patch.object(scanner.os, "scandir", side_effect=PermissionError("secret-content")):
                result = scanner.scan_repo(root)
            self.assertEqual(result.coverage["reasons"]["directory-read-error"], 1)
            self.assertNotIn("secret-content", json.dumps(result.coverage))

    def test_links_are_not_followed(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            (Path(outside) / "external.py").write_text("RSA")
            try:
                (root / "link").symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest("symlink creation is not permitted")
            result = scanner.scan_repo(root)
            self.assertFalse(result)
            self.assertEqual(result.coverage["reasons"]["symlink-or-reparse-point"], 1)

    def test_windows_reparse_points_are_excluded_without_opening(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            entry = unittest.mock.Mock()
            entry.name, entry.path = "junction", str(root / "junction")
            entry.stat.return_value.st_file_attributes = 0x400
            entry.is_symlink.return_value = False
            context = unittest.mock.MagicMock()
            context.__enter__.return_value = [entry]
            with patch.object(scanner.os, "scandir", return_value=context), patch.object(Path, "open") as opened:
                result = scanner.scan_repo(root)
            opened.assert_not_called()
            entry.is_dir.assert_not_called()
            self.assertEqual(result.coverage["reasons"]["symlink-or-reparse-point"], 1)

    def test_new_crypto_api_spellings_are_heuristic_and_token_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "crypto.py"
            path.write_text(
                "# ECDSA comment\n"
                "rsa.generate_private_key(); RSA.Create(); rsa.GenerateKey()\n"
                "ECDsa.Create(); Ed25519PrivateKey.generate(); SHA256withRSA\n"
                "EVP_PKEY_ED25519; ec.generate_private_key(); ES256\n"
                "notRSA; ed25519notcrypto; SHA256; TLS1.2\n"
                "secret='do-not-report'; MD5; TLS1.0\n", encoding="utf-8")
            result = scanner.scan_repo(temp)
            self.assertEqual(len(result), 11)
            self.assertNotIn("do-not-report", json.dumps(result))
            self.assertFalse(any(f["line"] in (1, 5) for f in result))
            for f in result:
                self.assertEqual(f["status"], "pattern-match")
                self.assertEqual(f["end_column"] - f["column"], len(f["evidence"]))
            report = scanner.write_report(result, Path(temp) / "out", ["fixture"], [result.coverage])
            self.assertEqual(report["summary"]["by_category"]["classical-quantum-exposure"], 9)
            self.assertEqual(report["summary"]["by_confidence"]["heuristic-reference"], 11)

    def test_api_spellings_do_not_misclassify_modern_tls(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "app.cs").write_text(
                "RSA_new(); RSACryptoServiceProvider(); ECDiffieHellman.Create(); ECDSA_sign();\n"
                "tls.VersionTLS10; SslProtocols.Tls11; TLSv1;\n"
                "SslProtocols.Tls12; VersionTLS12; TLS1.2; TLSv1.3; notRSA_new;\n")
            result = scanner.scan_repo(temp)
            self.assertEqual(len(result), 7)
            self.assertFalse(any(f["line"] == 3 for f in result))
            ecdh = next(f for f in result if f["evidence"] == "ECDiffieHellman.Create")
            self.assertEqual(scanner.finding_metadata(ecdh)["crypto_purpose"], "key-agreement-reference")

    def test_azure_paginates_beyond_one_thousand_rows(self):
        rows = [resource(name=f"sql-{i}") for i in range(1001)]
        pages = [response({"data": rows[:1000], "count": 1000, "total_records": 1001, "skip_token": "next"}),
                 response({"data": rows[1000:], "count": 1, "total_records": 1001, "skip_token": None})]
        with patch.object(scanner, "_run_azure_command", side_effect=pages) as run:
            result = scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(len(result), 1001)
        self.assertEqual(result.coverage["status"], "complete")
        self.assertIn("--skip-token", run.call_args.args[0])
        self.assertEqual(run.call_args.args[0][-1], "next")

    def test_azure_malformed_responses_and_safeguards(self):
        first = {"data": [resource()], "total_records": 2, "skipToken": "same"}
        cases = [
            [[], ], [{"data": {}}], [{"data": [], "skipToken": 12}],
            [{"data": [], "skipToken": "empty"}],
            [{"data": [], "count": 1}],
            [{"data": [], "totalRecords": 1}],
            [{"data": [], "total_records": 0, "totalRecords": 1}],
            [{"data": [resource()], "skip_token": "one", "skipToken": "two"}],
            [first, {"data": [resource(name="second")], "total_records": 2, "skipToken": "same"}],
            [first, {"data": [resource()], "total_records": 2}],
        ]
        for pages in cases:
            with self.subTest(pages=pages), patch.object(scanner, "_run_azure_command", side_effect=[response(p) for p in pages]):
                with self.assertRaises(scanner.CollectionError) as raised:
                    scanner.run_azure(SUBSCRIPTION)
                self.assertIn(raised.exception.result.coverage["status"], ("partial", "failed"))
        with patch.object(scanner, "MAX_AZURE_PAGES", 1), patch.object(scanner, "_run_azure_command", return_value=response(first)):
            with self.assertRaisesRegex(scanner.CollectionError, "safety limit"):
                scanner.run_azure(SUBSCRIPTION)
        for proc in (response({}, 7), subprocess.CompletedProcess([], 0, "bad-json secret", "")):
            with patch.object(scanner, "_run_azure_command", return_value=proc):
                with self.assertRaises(scanner.CollectionError) as raised:
                    scanner.run_azure(SUBSCRIPTION)
                self.assertNotIn("secret", str(raised.exception))
        with patch.object(scanner, "_run_azure_command", return_value=subprocess.CompletedProcess(
                [], 1, "", "ERROR: (AuthorizationFailed) private-secret-value")):
            with self.assertRaisesRegex(scanner.CollectionError, "AuthorizationFailed") as raised:
                scanner.run_azure(SUBSCRIPTION)
            self.assertNotIn("private-secret-value", str(raised.exception))

    def test_azure_failure_retains_first_page_and_validates_resource_shapes(self):
        with patch.object(scanner, "_run_azure_command", side_effect=[
                response({"data": [resource()], "skipToken": "next"}),
                subprocess.TimeoutExpired("az", 180)]):
            with self.assertRaises(scanner.CollectionError) as raised:
                scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(len(raised.exception.result), 1)
        self.assertEqual(raised.exception.result.coverage["status"], "partial")
        rows = [None, resource(properties=[]), {**resource(), "subscriptionId": "wrong"},
                resource("Microsoft.ApiManagement/service", "apim", {"customProperties": []}),
                resource(properties={"minimalTlsVersion": "secret-unknown"}),
                resource(name="good")]
        with patch.object(scanner, "_run_azure_command", return_value=response({"data": rows})):
            result = scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(result.coverage["failed"], 5)
        self.assertEqual(len(result), 2)
        unknown = next(f for f in result if f["resource_name"] == "sql-test")
        self.assertEqual(unknown["status"], "tls-settings-unknown")
        self.assertEqual(unknown["severity"], "review")
        self.assertIsNone(unknown["evidence"]["minimalTlsVersion"])
        self.assertNotIn("secret-unknown", json.dumps(result))
        with patch.object(scanner, "_run_azure_command") as run:
            for invalid in ("-" * 36, "111111112222-4333-8444-555555555555", "g" * 36):
                with self.assertRaises(ValueError):
                    scanner.run_azure(invalid)
            run.assert_not_called()

    def test_no_target_cli_is_rejected_without_writing(self):
        with tempfile.TemporaryDirectory() as temp, redirect_stderr(io.StringIO()):
            out = Path(temp) / "out"
            with self.assertRaises(SystemExit) as raised:
                scanner.main(["scan", "--out", str(out)])
            self.assertEqual(raised.exception.code, 2)
            self.assertFalse(out.exists())

    def test_repeated_cli_scans_have_stable_ids_and_exclude_outputs(self):
        with tempfile.TemporaryDirectory() as temp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            root, out = Path(temp), Path(temp) / "report"
            (root / "app.py").write_text("RSA ECDSA")
            args = ["scan", "--repo", temp, "--out", str(out)]
            self.assertEqual(scanner.main(args), 0)
            first = json.loads((out / "findings.json").read_text())
            self.assertEqual(scanner.main(args), 0)
            second = json.loads((out / "findings.json").read_text())
            self.assertEqual([f["id"] for f in first["findings"]], [f["id"] for f in second["findings"]])
            self.assertEqual(second["summary"]["finding_count"], 2)
            self.assertNotEqual(first["run_id"], second["run_id"])
            reversed_report = scanner.write_report(list(reversed(second["findings"])), out, ["fixture"])
            self.assertEqual([f["id"] for f in first["findings"]], [f["id"] for f in reversed_report["findings"]])
            self.assertEqual(scanner.main(["scan", "--repo", temp, "--out", temp]), 0)
            self.assertEqual(scanner.main(["scan", "--repo", temp, "--out", temp]), 0)
            self.assertEqual(json.loads((root / "findings.json").read_text())["summary"]["finding_count"], 2)

    def test_legacy_report_bundle_is_pruned_without_a_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            legacy = root / "old-output"
            legacy.mkdir()
            for name in ("findings.json", "report.md", "report.html"):
                (legacy / name).write_text("RSA")
            result = scanner.scan_repo(root)
            self.assertFalse(result)
            self.assertEqual(result.coverage["pruned_directories"], 1)
            self.assertEqual(result.coverage["discovered"], 0)

    def test_partial_and_failed_cli_emit_reports_and_nonzero_exit(self):
        with tempfile.TemporaryDirectory() as temp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            root, out = Path(temp), Path(temp) / "report"
            (root / "bad.py").write_bytes(b"\xff")
            self.assertEqual(scanner.main(["scan", "--repo", temp, "--out", str(out)]), 2)
            report = json.loads((out / "findings.json").read_text())
            self.assertEqual(report["collection_status"], "failed")
            (root / "ok.py").write_text("RSA")
            self.assertEqual(scanner.main(["scan", "--repo", temp, "--out", str(out)]), 2)
            report = json.loads((out / "findings.json").read_text())
            self.assertEqual(report["collection_status"], "partial")
            self.assertEqual(len(report["findings"]), 1)
            with patch.object(scanner, "_run_azure_command", return_value=response({}, 3)):
                self.assertEqual(scanner.main(["scan", "--subscription", SUBSCRIPTION, "--repo", temp, "--out", str(out)]), 2)
            report = json.loads((out / "findings.json").read_text())
            self.assertEqual(len(report["coverage"]), 2)
            self.assertEqual(report["coverage"][0]["status"], "failed")

    def test_report_summaries_and_planning_consistent_across_formats(self):
        with tempfile.TemporaryDirectory() as temp:
            f = {"source": "repository", "file": "<unsafe>.py", "line": 1, "column": 2, "rule": "classical-signature", "severity": "review", "status": "pattern-match", "evidence": "ECDSA", "recommendation": "<review>", "reference": "javascript:alert(1)"}
            coverage = [{"source": "repository", "target": "fixture", "status": "partial", "failed": 1}]
            report = scanner.write_report([f], temp, ["<scope>"], coverage)
            self.assertEqual(report["schema_version"], "2.2")
            self.assertEqual(report["collection_status"], "partial")
            for field in ("severity", "category", "crypto_purpose", "confidence"):
                self.assertEqual(sum(report["summary"][f"by_{field}"].values()), 1)
            self.assertEqual(report["findings"][0]["planning"]["owner"], "unknown")
            for name in ("report.md", "report.html"):
                text = Path(temp, name).read_text()
                for token in ("collection status", "partial", "Prioritized next steps", "unreviewed"):
                    self.assertIn(token, text)
            page = Path(temp, "report.html").read_text()
            self.assertNotIn("<scope>", page)
            self.assertNotIn("<unsafe>", page)
            self.assertNotIn("javascript:", page)
            self.assertIn("[hidden]{display:none!important}", page)
            self.assertIn("<article class='finding severity-review'", page)
            self.assertIn("aria-labelledby='findings-title'", page)

    def test_dashboard_marks_empty_unknown_partial_and_failed_coverage(self):
        examples = [
            ([], "unknown"),
            ([{"source": "repository", "target": "fixture", "status": "partial",
               "discovered": 3, "scanned": 1, "failed": 1, "excluded": 1,
               "reasons": {"read-failed": 1, "unsupported-extension": 1}}], "partial"),
            ([{"source": "azure", "target": "fixture", "status": "failed", "failed": 1}], "failed"),
        ]
        for coverage, status in examples:
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temp:
                report = scanner.write_report([], temp, ["synthetic fixture"], coverage)
                page = Path(temp, "report.html").read_text()
                self.assertIn(f"Collection: {status}", page)
                self.assertIn("No observations in this report", page)
                self.assertIn("Review collection status, exclusions and limitations", page)
                self.assertIn("not a readiness score", page)
                self.assertNotIn("nan%", page)
                self.assertNotIn("inf%", page)
                if status == "unknown":
                    self.assertIn("Coverage not supplied", page)
                    self.assertIn("Coverage accounting not available", page)
                elif status == "partial":
                    self.assertIn("read failed: <b>1</b>", page)
                    self.assertIn("unsupported extension: <b>1</b>", page)
                    self.assertIn("<dt>Scanned</dt><dd>1</dd>", page)
                else:
                    self.assertIn("<dt>Scanned</dt><dd>unknown</dd>", page)
                    self.assertIn("Coverage accounting not available", page)
                self.assertEqual(scanner.verify_report(temp)["run_id"], report["run_id"])

    def test_dashboard_does_not_turn_search_or_planning_text_into_markup(self):
        class Elements(HTMLParser):
            def __init__(self):
                super().__init__()
                self.elements = []

            def handle_starttag(self, tag, attributes):
                self.elements.append((tag, dict(attributes)))

        with tempfile.TemporaryDirectory() as temp:
            hostile = "'><img src=https://example.invalid/x onerror=alert(1)></script><script>alert(2)</script>"
            finding = {"source": "repository", "file": hostile, "line": 1,
                       "rule": "classical-signature", "evidence": hostile, "severity": "review",
                       "status": "pattern-match", "recommendation": hostile}
            report = scanner.write_report([finding], temp, [hostile])
            page = Path(temp, "report.html").read_text()
            parser = Elements()
            parser.feed(page)
            self.assertEqual(sum(tag == "script" for tag, _ in parser.elements), 1)
            self.assertFalse(any(tag == "img" for tag, _ in parser.elements))
            self.assertFalse(any(key.startswith("on") for _, attrs in parser.elements for key in attrs))
            row = next(attrs for tag, attrs in parser.elements if tag == "article" and "data-search" in attrs)
            self.assertIn(hostile.lower(), row["data-search"])
            self.assertEqual(row["id"], report["findings"][0]["id"])
            self.assertIn("Design classical-signature migration to ML-DSA", page)
            self.assertIn("Owner &amp; migration planning", page)
            ids = [attrs["id"] for _, attrs in parser.elements if "id" in attrs]
            self.assertEqual(len(ids), len(set(ids)))

    @unittest.skipUnless(shutil.which("node"), "Node.js not installed for report JavaScript smoke test")
    def test_html_combined_filters_clear_empty_state_and_theme_execute(self):
        class Dashboard(HTMLParser):
            def __init__(self):
                super().__init__()
                self.buttons, self.rows, self.ids = [], [], []

            def handle_starttag(self, tag, attributes):
                attrs = dict(attributes)
                if "id" in attrs:
                    self.ids.append(attrs["id"])
                dataset = {key[5:]: value for key, value in attrs.items() if key.startswith("data-")}
                if tag == "button" and "bar-filter" in attrs.get("class", "").split():
                    self.buttons.append(dataset)
                elif tag == "article" and "finding" in attrs.get("class", "").split():
                    self.rows.append(dataset)

        with tempfile.TemporaryDirectory() as temp:
            f = {"source": "repository", "file": "fixture.py", "line": 1, "rule": "weak-hash",
                 "severity": "review", "status": "pattern-match", "evidence": "MD5", "recommendation": "Review"}
            scanner.write_report([f, {**f, "source": "azure", "file": "endpoint", "severity": "high",
                                      "rule": "legacy-tls", "evidence": "TLS1.0"}], temp, ["fixture"])
            page = Path(temp, "report.html").read_text()
            script = page.split("<script>", 1)[1].split("</script>", 1)[0]
            dashboard = Dashboard()
            dashboard.feed(page)
            harness = r"""
const vm = require('node:vm');
const assert = require('node:assert/strict');
function element(dataset = {}) {
  return {dataset, attrs:{'aria-pressed':'false'}, events:{}, hidden:false, value:'',
    addEventListener(event, fn) { this.events[event] = fn; },
    getAttribute(key) { return this.attrs[key]; },
    setAttribute(key, value) { this.attrs[key] = value; }};
}
const fixture = JSON.parse(process.argv[2]);
const buttons = fixture.buttons.map(element), rows = fixture.rows.map(element);
const elements = Object.fromEntries(fixture.ids.map(id => [id, element()]));
const document = {
  documentElement: {dataset: {}},
  querySelectorAll(selector) {
    assert.ok(['.bar-filter', '.finding'].includes(selector));
    return selector === '.bar-filter' ? buttons : rows;
  },
  getElementById(id) { assert.ok(id in elements, id); return elements[id]; }
};
vm.runInNewContext(process.argv[1], {document});
const clear = elements['clear-filter'], status = elements['filter-status'];
const search = elements['finding-search'], source = elements['source-filter'];
const category = elements['category-filter'], empty = elements['no-results'];
const review = buttons.find(button => button.dataset.severity === 'review');
const high = buttons.find(button => button.dataset.severity === 'high');
const visible = () => rows.filter(row => !row.hidden).map(row => row.dataset.severity);
assert.deepEqual(visible(), ['high','review']);
assert.equal(empty.hidden, true);
review.events.click();
assert.deepEqual(visible(), ['review']);
assert.equal(review.attrs['aria-pressed'], 'true');
review.events.click();
assert.deepEqual(visible(), ['high','review']);
high.events.click();
assert.deepEqual(visible(), ['high']);
clear.events.click();
assert.equal(status.textContent, 'Showing all findings');
search.value = ' FiXtUrE.Py '; search.events.input();
assert.deepEqual(visible(), ['review']);
source.value = 'azure'; source.events.change();
assert.deepEqual(visible(), []);
assert.equal(empty.hidden, false);
assert.equal(status.textContent, 'Showing 0 of 2 findings');
source.value = ''; source.events.change();
category.value = 'hash-hygiene'; category.events.change();
assert.deepEqual(visible(), ['review']);
high.events.click();
assert.deepEqual(visible(), []);
assert.equal(empty.hidden, false);
clear.events.click();
assert.deepEqual(visible(), ['high','review']);
assert.equal(empty.hidden, true);
assert.equal(search.value, '');
assert.equal(source.value, '');
assert.equal(category.value, '');
assert.ok(buttons.every(button => button.attrs['aria-pressed'] === 'false'));
search.value = 'md5'; search.events.input();
assert.deepEqual(visible(), ['review']);
const theme = elements['theme-toggle'];
theme.events.click();
assert.equal(document.documentElement.dataset.theme, 'dark');
assert.equal(theme.attrs['aria-pressed'], 'true');
assert.deepEqual(visible(), ['review']);
theme.events.click();
assert.equal(document.documentElement.dataset.theme, 'light');
assert.equal(theme.attrs['aria-pressed'], 'false');
"""
            fixture = {"buttons": dashboard.buttons, "rows": dashboard.rows, "ids": dashboard.ids}
            result = subprocess.run(["node", "-e", harness, script, json.dumps(fixture)],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_regeneration_preserves_prior_scripts_and_rollback_state(self):
        with tempfile.TemporaryDirectory() as temp:
            r = resource()
            with patch.object(scanner, "_run_azure_command", return_value=response({"data": [r]})):
                result = scanner.run_azure(SUBSCRIPTION)
            first = scanner.write_report(result, temp, ["fixture"], experimental_scripts=True)
            script = Path(temp, first["findings"][0]["scripts"]["remediate"])
            state = script.parent / (first["findings"][0]["id"] + ".state.json")
            state.write_text("protected rollback state")
            old_script = script.read_text()
            second = scanner.write_report(result, temp, ["fixture"], experimental_scripts=True)
            self.assertNotEqual(first["findings"][0]["scripts"], second["findings"][0]["scripts"])
            self.assertEqual(script.read_text(), old_script)
            self.assertEqual(state.read_text(), "protected rollback state")
            with self.assertRaises(FileExistsError):
                scanner.remediation_scripts(result[0], script.parent, first["findings"][0]["id"])

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 not installed")
    def test_generated_scripts_execute_against_mocked_azure_only(self):
        harness_text = r"""
param($Script, $MockFile, $LogFile, $Scenario, [switch]$Exclusive, [switch]$DryRun)
$ErrorActionPreference = 'Stop'
$global:mock = Get-Content -Raw -LiteralPath $MockFile | ConvertFrom-Json -AsHashtable
$global:reads = 0
function global:Read-Host { return "APPLY $($global:mock.name)" }
function global:Start-Sleep { }
function global:az {
    $a = @($args)
    $global:LASTEXITCODE = 0
    Add-Content -LiteralPath $LogFile -Value ($a -join ' ')
    if ($Scenario -eq 'cli-failure') {
        Write-Error 'ERROR: (AuthorizationFailed) private-secret-value' -ErrorAction Continue
        $global:LASTEXITCODE = 7
        return
    }
    if ($a[0] -eq 'account') { return (@{id=$global:mock.subscriptionId} | ConvertTo-Json -Compress) }
    if (($a[0] -eq 'sql' -and $a[2] -eq 'show') -or
        ($a[0] -eq 'rest' -and $a[2] -eq 'get')) {
        $global:reads++
        if ($Scenario -eq 'drift' -and $global:reads -eq 2) { $global:mock.properties.customProperties.extra = 'True' }
        if ($a[0] -eq 'sql') {
            return (@{id=$global:mock.id; minimalTlsVersion=$global:mock.properties.minimalTlsVersion} | ConvertTo-Json -Compress)
        }
        return ($global:mock | ConvertTo-Json -Depth 50 -Compress)
    }
    if ($a[0] -eq 'sql' -and $a[2] -eq 'update') {
        if ($Scenario -ne 'no-effect') {
            $setting = $a[[Array]::IndexOf($a,'--set') + 1]
            $global:mock.properties.minimalTlsVersion = $setting.Split('=')[1]
        }
    } elseif ($a[0] -eq 'rest' -and $a[2] -eq 'patch') {
        $bodyPath = $a[[Array]::IndexOf($a,'--body') + 1].Substring(1)
        $body = Get-Content -Raw -LiteralPath $bodyPath | ConvertFrom-Json -AsHashtable
        if ($Scenario -ne 'no-effect') { $global:mock.properties.customProperties = $body.properties.customProperties }
        if ($Scenario -eq 'failed-provisioning') { $global:mock.properties.provisioningState = 'Failed' }
        if ($Scenario -eq 'timeout') { $global:mock.properties.provisioningState = 'Updating' }
    } else { throw "Unexpected mock command; real az is never invoked: $($a -join ' ')" }
    $global:mock | ConvertTo-Json -Depth 50 | Set-Content -LiteralPath $MockFile
    return '{}'
}
try {
    if ($DryRun) { & $Script }
    elseif ($Exclusive) { & $Script -Apply -ExclusiveAccessConfirmed }
    else { & $Script -Apply }
} catch { Write-Output $_.Exception.Message; exit 1 }
"""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            harness = root / "harness.ps1"
            harness.write_text(harness_text)
            for kind in ("sql", "apim"):
                r = resource() if kind == "sql" else resource(
                    "Microsoft.ApiManagement/service", "apim-test",
                    {"customProperties": {TLS_FLAG: "True", "unrelated": "False"}, "provisioningState": "Succeeded"})
                with patch.object(scanner, "_run_azure_command", return_value=response({"data": [r]})):
                    findings = scanner.run_azure(SUBSCRIPTION)
                report_dir = root / kind
                report = scanner.write_report(findings, report_dir, ["fixture"], experimental_scripts=True)
                f = report["findings"][0]
                fix, undo = (report_dir / f["scripts"][key] for key in ("remediate", "undo"))
                state = fix.parent / (f["id"] + ".state.json")
                mock_file, log = root / f"{kind}.json", root / f"{kind}.log"

                def invoke(script, scenario="normal", exclusive=True, dry=False):
                    cmd = ["pwsh", "-NoLogo", "-NoProfile", "-File", str(harness),
                           "-Script", str(script), "-MockFile", str(mock_file),
                           "-LogFile", str(log), "-Scenario", scenario]
                    if exclusive:
                        cmd.append("-Exclusive")
                    if dry:
                        cmd.append("-DryRun")
                    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)

                def reset():
                    mock_file.write_text(json.dumps(r))
                    if log.exists():
                        log.unlink(missing_ok=True)
                    if state.exists():
                        state.unlink()

                reset()
                dry = invoke(fix, dry=True)
                self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
                self.assertFalse(log.exists(), "Dry-run must never call Azure")
                if kind == "apim":
                    refused = invoke(fix, exclusive=False)
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertIn("exclusive access", refused.stdout)
                    self.assertFalse(log.exists())
                applied = invoke(fix)
                self.assertEqual(applied.returncode, 0, applied.stdout + applied.stderr)
                self.assertIn("verified", applied.stdout)
                saved = state.read_text()
                self.assertNotEqual(invoke(fix).returncode, 0)
                self.assertEqual(state.read_text(), saved)
                restored = invoke(undo)
                self.assertEqual(restored.returncode, 0, restored.stdout + restored.stderr)
                self.assertEqual(json.loads(mock_file.read_text())["properties"], r["properties"])
                self.assertEqual(state.read_text(), saved)

                for mutation in (
                    {"original": "1.3"} if kind == "sql" else {"original": {TLS_FLAG: "False"}},
                    {"applied": "1.1"} if kind == "sql" else {"applied": {TLS_FLAG: "False", "extra": "False"}},
                    {"resourceId": "/another-resource"}, {"schemaVersion": 99},
                    {"schemaVersion": True}, {"kind": True},
                    {"original": True} if kind == "sql" else {"original": []},
                    {"applied": True} if kind == "sql" else {"applied": []},
                ):
                    tampered = {**json.loads(saved), **mutation}
                    state.write_text(json.dumps(tampered))
                    log.unlink(missing_ok=True)
                    refused = invoke(undo)
                    self.assertNotEqual(refused.returncode, 0, refused.stdout)
                    self.assertFalse(log.exists(), "Invalid state must be rejected before calling Azure")
                state.write_text(saved)

                mock_value = json.loads(mock_file.read_text())
                if kind == "sql":
                    mock_value["properties"]["minimalTlsVersion"] = "1.1"
                else:
                    mock_value["properties"]["customProperties"]["unrelated"] = "True"
                mock_file.write_text(json.dumps(mock_value))
                log.unlink(missing_ok=True)
                drift_undo = invoke(undo)
                self.assertNotEqual(drift_undo.returncode, 0)
                self.assertNotIn("server update", log.read_text())
                self.assertNotIn("rest --method patch", log.read_text())

                reset()
                cli_failure = invoke(fix, scenario="cli-failure")
                self.assertNotEqual(cli_failure.returncode, 0)
                self.assertIn("exit 7", cli_failure.stdout)
                self.assertIn("AuthorizationFailed", cli_failure.stdout)
                self.assertNotIn("private-secret-value", cli_failure.stdout + cli_failure.stderr)
                self.assertFalse(state.exists())

                reset()
                no_effect = invoke(fix, scenario="no-effect")
                self.assertNotEqual(no_effect.returncode, 0)
                self.assertTrue(state.exists())
                self.assertNotIn("verified", no_effect.stdout)
                if kind == "apim":
                    reset()
                    drift = invoke(fix, scenario="drift")
                    self.assertNotEqual(drift.returncode, 0)
                    self.assertNotIn("rest --method patch", log.read_text())
                    for scenario in ("failed-provisioning", "timeout"):
                        reset()
                        failed = invoke(fix, scenario=scenario)
                        self.assertNotEqual(failed.returncode, 0, failed.stdout)
                        self.assertNotIn("verified", failed.stdout)
                        self.assertTrue(state.exists())


if __name__ == "__main__":
    unittest.main()
