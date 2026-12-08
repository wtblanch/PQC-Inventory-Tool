import base64
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pqc_inventory as scanner

SUBSCRIPTION = "11111111-2222-4333-8444-555555555555"


def resource(kind="Microsoft.Sql/servers", name="example", properties=None):
    return {
        "id": f"/subscriptions/{SUBSCRIPTION}/resourceGroups/example/providers/{kind}/{name}",
        "name": name, "type": kind, "subscriptionId": SUBSCRIPTION,
        "location": "westus",
        "properties": properties if properties is not None else {"minimalTlsVersion": "1.0"},
    }


def response(data=None, *, error=None):
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        data = {"count": len(data["data"]), "total_records": len(data["data"]), **data}
    return subprocess.CompletedProcess([], 1 if error else 0, json.dumps(data), error or "")


class ProductionCollectionTests(unittest.TestCase):
    def test_source_file_identity_and_contents_are_checked(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "app.py")
            path.write_text("RSA", encoding="utf-8")
            self.assertEqual(scanner._read_source_file(path, path.lstat()), b"RSA")
            with self.assertRaisesRegex(RuntimeError, "changed"):
                scanner._read_source_file(path, SimpleNamespace(st_dev=-1, st_ino=-1))
            before = path.stat()
            after = SimpleNamespace(st_size=before.st_size + 1, st_mtime_ns=before.st_mtime_ns)
            with patch.object(scanner.os, "fstat", side_effect=[before, after]):
                with self.assertRaisesRegex(RuntimeError, "changed"):
                    scanner._read_source_file(path, before)

    def test_changed_file_is_failed_and_never_reported_as_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "app.py").write_text("RSA")
            with patch.object(scanner, "_read_source_file", side_effect=RuntimeError("secret-value")):
                result = scanner.scan_repo(temp)
            self.assertFalse(result)
            self.assertEqual(result.coverage["status"], "failed")
            self.assertEqual(result.coverage["reasons"], {"file-changed-during-read": 1})
            self.assertNotIn("secret-value", json.dumps(result.coverage))

    def test_finding_entry_byte_and_time_limits_are_explicit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("RSA RSA RSA")
            result = scanner.scan_repo(root, max_findings=2)
            self.assertEqual(len(result), 2)
            self.assertEqual(result.coverage["failed"], 1)
            self.assertEqual(result.coverage["reasons"]["finding-limit-reached"], 1)
            self.assertNotEqual(result.coverage["status"], "complete")
            (root / "a.py").write_text("RSA")
            (root / "b.py").write_text("RSA")
            result = scanner.scan_repo(root, max_entries=1)
            self.assertEqual(result.coverage["entries_enumerated"], 1)
            self.assertEqual(result.coverage["reasons"]["entry-limit-reached"], 1)
            with patch.object(scanner, "MAX_TOTAL_BYTES", 3):
                result = scanner.scan_repo(root)
            self.assertEqual(result.coverage["status"], "partial")
            self.assertEqual(result.coverage["bytes_read"], 3)
            self.assertEqual(result.coverage["reasons"]["byte-limit-reached"], 1)
            self.assertEqual(result.coverage["discovered"], sum(result.coverage[k] for k in ("scanned", "excluded", "failed")))
            with patch.object(scanner.time, "monotonic", side_effect=[0, 301]):
                result = scanner.scan_repo(root)
            self.assertEqual(result.coverage["reasons"]["collection-timeout"], 1)

    def test_nested_directory_identity_checks_do_not_exclude_normal_trees(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp, "nested")
            directory.mkdir()
            (directory / "app.py").write_text("RSA")
            result = scanner.scan_repo(temp)
            self.assertEqual(len(result), 1)
            self.assertEqual(result.coverage["status"], "complete")

    def test_api_limits_reject_booleans_and_fractional_values(self):
        for value in (True, 1.5, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                scanner.scan_repo("unused", max_entries=value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                scanner.run_azure(SUBSCRIPTION, max_findings=value)

    def test_failed_reads_still_consume_byte_budget(self):
        with tempfile.TemporaryDirectory() as temp:
            for name in ("a.py", "b.py"):
                Path(temp, name).write_bytes(b"RSA")
            with patch.object(scanner, "MAX_TOTAL_BYTES", 3), patch.object(
                    scanner, "_read_source_file", side_effect=RuntimeError("changed")) as read:
                result = scanner.scan_repo(temp)
            self.assertEqual(read.call_count, 1)
            self.assertEqual(result.coverage["bytes_budgeted"], 3)
            self.assertEqual(result.coverage["bytes_read"], 0)
            self.assertEqual(result.coverage["reasons"]["byte-limit-reached"], 1)

    def test_transient_azure_failure_retries_only_within_budget(self):
        throttled = response(error="ERROR: (TooManyRequests) do-not-disclose")
        with patch.object(scanner, "_run_azure_command", side_effect=[
                throttled, response({"data": [resource()]})]) as run, patch.object(scanner.time, "sleep") as sleep:
            result = scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(result.coverage["retries"], 1)
        self.assertEqual(result.coverage["status"], "complete")
        self.assertEqual(run.call_count, 2)
        sleep.assert_called_once_with(1)
        self.assertLessEqual(run.call_args.kwargs["timeout"], 60)
        self.assertNotIn("do-not-disclose", json.dumps(result))
        with patch.object(scanner, "_run_azure_command", return_value=throttled) as run, patch.object(scanner.time, "sleep"):
            with self.assertRaises(scanner.CollectionError) as error:
                scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(run.call_count, 3)
        self.assertEqual(error.exception.result.coverage["retries"], 2)
        with patch.object(scanner, "_run_azure_command", return_value=throttled) as run, patch.object(scanner.time, "monotonic", side_effect=[0, 0, 300]):
            with self.assertRaisesRegex(scanner.CollectionError, "time budget"):
                scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(run.call_count, 1)

    def test_authentication_and_malformed_json_are_not_retried(self):
        for result in (
            response(error="ERROR: (AuthorizationFailed) private-value"),
            subprocess.CompletedProcess([], 0, '{"data":[],"data":[]}', ""),
            subprocess.CompletedProcess([], 0, '{"data":[],"count":NaN}', ""),
        ):
            with self.subTest(result=result), patch.object(scanner, "_run_azure_command", return_value=result) as run:
                with self.assertRaises(scanner.CollectionError) as error:
                    scanner.run_azure(SUBSCRIPTION)
                self.assertEqual(run.call_count, 1)
                self.assertNotIn("private-value", str(error.exception))

    def test_azure_allowlisted_evidence_never_copies_arbitrary_properties(self):
        domain = resource("Microsoft.Cdn/profiles/customDomains", "domain", {
            "tlsSettings": {
                "certificateType": "ManagedCertificate", "minimumTlsVersion": "TLS12",
                "secret": "tls-private-value", "certificate": {"data": "private-certificate"},
            },
        })
        domain["id"] = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/example/providers/Microsoft.Cdn/profiles/profile/customDomains/domain"
        domain["name"] = "profile/domain"
        vault = resource("Microsoft.KeyVault/vaults", "vault", {
            "sku": {"name": "standard", "secret": "sku-private-value"},
            "enableRbacAuthorization": True, "credentials": "private-credentials",
        })
        with patch.object(scanner, "_run_azure_command", return_value=response({"data": [domain, vault]})):
            result = scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(result.coverage["status"], "complete")
        for text in ("tls-private-value", "private-certificate", "sku-private-value", "private-credentials"):
            self.assertNotIn(text, json.dumps(result))
        self.assertEqual(result[0]["evidence"]["tlsSettings"], {"certificateType": "ManagedCertificate", "minimumTlsVersion": "TLS12"})
        for value in ({"secret": "private-value"}, ["private-value"], 1.0, False, "private-value"):
            row = resource(properties={"minimalTlsVersion": value})
            with patch.object(scanner, "_run_azure_command", return_value=response({"data": [row]})):
                result = scanner.run_azure(SUBSCRIPTION)
            self.assertEqual(result[0]["status"], "tls-settings-unknown")
            self.assertEqual(result.coverage["failed"], 1)
            self.assertNotIn("private-value", json.dumps(result))

    def test_azure_resource_and_token_metadata_are_validated(self):
        for row in (
            {**resource(), "location": {"secret": "private-value"}},
            {**resource(), "name": "invalid\nresource"},
            {**resource(), "type": "unexpected/provider"},
        ):
            with self.subTest(row=row), patch.object(scanner, "_run_azure_command", return_value=response({"data": [row]})):
                result = scanner.run_azure(SUBSCRIPTION)
            self.assertFalse(result)
            self.assertEqual(result.coverage["status"], "failed")
        with patch.object(scanner.time, "monotonic", side_effect=[0, 301]), patch.object(scanner, "_run_azure_command") as run:
            with self.assertRaisesRegex(scanner.CollectionError, "time budget"):
                scanner.run_azure(SUBSCRIPTION)
            run.assert_not_called()
        with patch.object(scanner, "_run_azure_command", return_value=response({"data": [resource(), resource(name="two")]})):
            with self.assertRaisesRegex(scanner.CollectionError, "finding safety limit") as error:
                scanner.run_azure(SUBSCRIPTION, max_findings=1)
        self.assertEqual(len(error.exception.result), 1)
        self.assertEqual(error.exception.result.coverage["status"], "partial")

    def test_invalid_tokens_and_changing_totals_preserve_prior_evidence(self):
        for token in ("\0private", "private\nvalue", " "):
            with self.subTest(token=token), patch.object(scanner, "_run_azure_command", return_value=response({
                    "data": [resource()], "skip_token": token,
            })) as run:
                with self.assertRaisesRegex(scanner.CollectionError, "invalid continuation") as error:
                    scanner.run_azure(SUBSCRIPTION)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(len(error.exception.result), 1)
                self.assertNotIn("private", str(error.exception))
        with patch.object(scanner, "_run_azure_command", side_effect=[
                response({"data": [resource()], "total_records": 2, "skip_token": "next"}),
                response({"data": [resource(name="second")], "total_records": 3}),
        ]):
            with self.assertRaisesRegex(scanner.CollectionError, "total changed") as error:
                scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(len(error.exception.result), 1)
        with patch.object(scanner, "_run_azure_command", return_value=subprocess.CompletedProcess(
                [], 0, '{"data":[]}', "")):
            with self.assertRaisesRegex(scanner.CollectionError, "missing explicit row counts"):
                scanner.run_azure(SUBSCRIPTION)

    def test_empty_frontdoor_tls_settings_remain_unknown(self):
        row = resource("Microsoft.Cdn/profiles/customDomains", "domain", {"tlsSettings": {}})
        row["id"] = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/example/providers/Microsoft.Cdn/profiles/profile/customDomains/domain"
        with patch.object(scanner, "_run_azure_command", return_value=response({"data": [row]})):
            result = scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(result[0]["status"], "tls-settings-unknown")
        self.assertEqual(scanner.finding_metadata(result[0])["confidence"], "unknown")


class ProcessBoundaryTests(unittest.TestCase):
    def test_pagination_through_real_local_subprocess_uses_opaque_token(self):
        token = 'opaque&token="value";echo not-a-command'
        with tempfile.TemporaryDirectory() as temp:
            fake = Path(temp, "fake_azure_cli.py")
            fake.write_text(
                "import json,sys\n"
                f"token={token!r}\n"
                f"row={resource()!r}\n"
                "args=sys.argv[1:]\n"
                "assert args[:2]==['graph','query']\n"
                "if '--skip-token' in args:\n"
                "    assert args[args.index('--skip-token')+1]==token\n"
                "    row['id']+='-two'; row['name']+='-two'; token=None\n"
                "print(json.dumps({'data':[row],'count':1,'total_records':2,'skip_token':token}))\n",
                encoding="utf-8",
            )
            with patch.object(scanner, "_azure_cli_command", return_value=[sys.executable, str(fake)]):
                result = scanner.run_azure(SUBSCRIPTION)
        self.assertEqual(result.coverage["pages"], 2)
        self.assertEqual(result.coverage["status"], "complete")
        self.assertEqual(len(result), 2)

    def test_cli_launcher_requires_explicit_installed_runtime(self):
        with patch.object(scanner.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "not installed"):
                scanner._azure_cli_command()
        if os.name == "nt":
            with tempfile.TemporaryDirectory() as temp:
                launcher = Path(temp, "wbin", "az.cmd")
                launcher.parent.mkdir()
                launcher.touch()
                with patch.object(scanner.shutil, "which", return_value=str(launcher)):
                    with self.assertRaisesRegex(RuntimeError, "Unsupported Windows"):
                        scanner._azure_cli_command()
                    python = Path(temp, "python.exe")
                    python.touch()
                    self.assertEqual(scanner._azure_cli_command(), [str(python), "-IBm", "azure.cli"])

    def test_bounded_process_collects_both_streams_without_shell_interpretation(self):
        token = 'opaque&token="value";echo not-a-command'
        process = scanner._run_bounded_command([
            sys.executable, "-c",
            "import os,sys; print(sys.argv[1]); print(os.environ['AZURE_EXTENSION_USE_DYNAMIC_INSTALL']); sys.stderr.write('diagnostic')",
            token,
        ], timeout=10)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(process.stdout.splitlines(), [token, "no"])
        self.assertEqual(process.stderr, "diagnostic")

    def test_output_limits_and_invalid_encoding_do_not_disclose_output(self):
        for stream, setting in (("stdout", "MAX_CLI_BYTES"), ("stderr", "MAX_STDERR_BYTES")):
            with self.subTest(stream=stream), patch.object(scanner, setting, 16):
                with self.assertRaisesRegex(RuntimeError, "safety limit") as error:
                    scanner._run_bounded_command([
                        sys.executable, "-c",
                        f"import sys; sys.{stream}.write('private-value' * 10000)",
                    ], timeout=10)
                self.assertNotIn("private-value", str(error.exception))
        with self.assertRaisesRegex(RuntimeError, "UTF-8"):
            scanner._run_bounded_command([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff')"], timeout=10)

    def test_stalled_subprocess_is_terminated(self):
        start = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            scanner._run_bounded_command([sys.executable, "-c", "import time; time.sleep(20)"], timeout=0.1)
        self.assertLess(time.monotonic() - start, 8)


class ProductionReportTests(unittest.TestCase):
    def finding(self):
        return {
            "source": "repository", "file": "fixture.py", "line": 1, "column": 1,
            "rule": "weak-hash", "severity": "review", "status": "pattern-match",
            "evidence": "MD5", "recommendation": "Review actual use.",
        }

    def test_default_profile_never_generates_experimental_scripts(self):
        row = resource()
        with tempfile.TemporaryDirectory() as temp, patch.object(scanner, "_run_azure_command", return_value=response({"data": [row]})):
            result = scanner.run_azure(SUBSCRIPTION)
            report = scanner.write_report(result, temp, ["fixture"], [result.coverage])
            self.assertFalse(report["experimental_remediation_scripts"])
            self.assertIsNone(report["findings"][0]["scripts"])
            self.assertFalse(Path(temp, "scripts").exists())
            manifest = scanner.verify_report(temp)
            self.assertEqual(set(manifest["files"]), {"findings.json", "report.md", "report.html"})
            self.assertEqual(manifest["run_id"], report["run_id"])
            self.assertEqual(manifest["collection_status"], "complete")

    def test_report_integrity_rejects_tampering_and_missing_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            scanner.write_report([self.finding()], temp, ["fixture"])
            scanner.verify_report(temp)
            Path(temp, "report.md").write_text("modified")
            with self.assertRaisesRegex(ValueError, "integrity"):
                scanner.verify_report(temp)
            scanner.write_report([self.finding()], temp, ["fixture"])
            Path(temp, "report.html").unlink()
            with self.assertRaises(OSError):
                scanner.verify_report(temp)

    def test_verification_enforces_aggregate_read_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            scanner.write_report([], temp, ["fixture"])
            with patch.object(scanner, "MAX_VERIFY_BYTES", 1), patch.object(scanner, "_file_digest") as digest:
                with self.assertRaisesRegex(ValueError, "byte limit"):
                    scanner.verify_report(temp)
                digest.assert_not_called()

    def test_writer_lock_and_failed_publication_cannot_look_successful(self):
        with tempfile.TemporaryDirectory() as temp:
            scanner.write_report([], temp, ["fixture"])
            old_json = Path(temp, "findings.json").read_bytes()
            lock = Path(temp, scanner.REPORT_LOCK)
            lock.write_text("another-writer")
            with self.assertRaisesRegex(RuntimeError, "locked"):
                scanner.write_report([self.finding()], temp, ["fixture"])
            self.assertEqual(Path(temp, "findings.json").read_bytes(), old_json)
            with self.assertRaisesRegex(ValueError, "locked"):
                scanner.verify_report(temp)
            lock.unlink()
            real_write = scanner.write_text_atomic

            def failing_write(path, content):
                if Path(path).name == "report.html":
                    raise OSError("simulated disk failure")
                return real_write(path, content)

            with patch.object(scanner, "write_text_atomic", side_effect=failing_write):
                with self.assertRaises(OSError):
                    scanner.write_report([self.finding()], temp, ["fixture"])
            self.assertFalse(lock.exists())
            self.assertFalse(Path(temp, scanner.REPORT_MANIFEST).exists())
            with self.assertRaises(OSError):
                scanner.verify_report(temp)

    def test_manifest_paths_and_types_are_validated_before_opening(self):
        with tempfile.TemporaryDirectory() as temp:
            scanner.write_report([], temp, ["fixture"])
            path = Path(temp, scanner.REPORT_MANIFEST)
            original = json.loads(path.read_text())
            for name in ("../outside", "/absolute", "scripts/wrong-run/remediate.ps1"):
                manifest = {**original, "files": {**original["files"], name: {"bytes": 0, "sha256": "0" * 64}}}
                path.write_text(json.dumps(manifest))
                with self.assertRaisesRegex(ValueError, "path"):
                    scanner.verify_report(temp)
            manifest = {**original, "manifest_version": True}
            path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "structure"):
                scanner.verify_report(temp)

    def test_html_script_hash_matches_and_markdown_does_not_inject_links(self):
        with tempfile.TemporaryDirectory() as temp:
            finding = {**self.finding(), "file": "![tracking](https://example.invalid/pixel).py"}
            scanner.write_report([finding], temp, ["![scope](https://example.invalid/scope)"])
            markdown = Path(temp, "report.md").read_text()
            self.assertNotIn("![tracking](", markdown)
            self.assertNotIn("![scope](", markdown)
            page = Path(temp, "report.html").read_text()
            script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
            digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
            self.assertIn(f"script-src 'sha256-{digest}'", page)
            self.assertIn("default-src 'none'", page)
            self.assertNotIn("<img", page)

    def test_cli_limits_verification_and_experimental_opt_in(self):
        with tempfile.TemporaryDirectory() as temp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            root, out = Path(temp), Path(temp, "out")
            (root / "app.py").write_text("RSA RSA RSA")
            self.assertEqual(scanner.main(["scan", "--repo", temp, "--out", str(out), "--max-findings", "1"]), 2)
            self.assertEqual(scanner.main(["verify", "--out", str(out)]), 0)
            report = json.loads((out / "findings.json").read_text())
            self.assertEqual(len(report["findings"]), 1)
            self.assertFalse(report["experimental_remediation_scripts"])
            self.assertNotEqual(report["collection_status"], "complete")
            (out / "report.md").write_text("tampered")
            self.assertEqual(scanner.main(["verify", "--out", str(out)]), 2)
            for option, value in (("--timeout", "0"), ("--max-entries", "-1"), ("--max-findings", "10001")):
                with self.subTest(option=option), self.assertRaises(SystemExit) as error:
                    scanner.main(["scan", "--repo", temp, option, value])
                self.assertEqual(error.exception.code, 2)
            with patch.object(scanner, "_run_azure_command", return_value=response({"data": [resource()]})):
                self.assertEqual(scanner.main([
                    "scan", "--subscription", SUBSCRIPTION, "--out", str(out),
                    "--experimental-remediation-scripts",
                ]), 0)
            self.assertTrue(json.loads((out / "findings.json").read_text())["experimental_remediation_scripts"])
            manifest = scanner.verify_report(out)
            self.assertEqual(len(manifest["files"]), 5)


if __name__ == "__main__":
    unittest.main()
