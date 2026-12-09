import io
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pqc_inventory as scanner
import pqc_migrations as migrations


def finding(rule="classical-signature", evidence="Ed25519", **fields):
    return {
        "source": "repository", "file": "fixture.py", "line": 1, "column": 1,
        "rule": rule, "severity": "review", "status": "pattern-match",
        "evidence": evidence, "recommendation": "Confirm actual use.", **fields,
    }


def result(stdout="", code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def rewrite_bundle(root, report):
    path = root / "findings.json"
    scanner.write_text_atomic(path, json.dumps(report))
    manifest_path = root / scanner.REPORT_MANIFEST
    manifest = json.loads(manifest_path.read_text())
    manifest["schema_version"] = report["schema_version"]
    manifest["files"]["findings.json"] = {
        "sha256": scanner._file_digest(path), "bytes": path.stat().st_size,
    }
    scanner.write_text_atomic(manifest_path, json.dumps(manifest))


class MigrationPlanTests(unittest.TestCase):
    def test_routes_only_confirmable_purposes_and_separates_hygiene(self):
        cases = [
            (finding(), "application-signature-mldsa", "pqc-migration"),
            (finding("classical-key-exchange", "ECDH"), "application-key-establishment-mlkem", "pqc-migration"),
            (finding("classical-key-exchange", "DSA"), "application-signature-mldsa", "pqc-migration"),
            (finding("classical-key-exchange", "RSA"), "purpose-review", "triage"),
            (finding(evidence="EVP_PKEY_EC"), "purpose-review", "triage"),
            (finding(evidence="ec.generate_private_key"), "purpose-review", "triage"),
            (finding("legacy-tls", "TLS1.0"), "application-tls-upgrade", "protocol-hardening"),
            (finding("weak-hash", "MD5"), "hash-purpose-review", "hash-hygiene"),
            (finding("private-key-file", "-----BEGIN PRIVATE KEY-----"), "private-key-triage", "incident-triage"),
        ]
        for row, path, kind in cases:
            with self.subTest(path=path):
                plan = migrations.migration_plan({**row, **scanner.finding_metadata(row)})
                self.assertEqual((plan["path_id"], plan["kind"]), (path, kind))
                self.assertFalse(plan["automatic_migration"])
                self.assertTrue(plan["prerequisites"])
                self.assertTrue(plan["rollback"])
                self.assertTrue(plan["blockers"])

    def test_service_plans_do_not_turn_unknowns_into_changes(self):
        frontdoor = migrations.migration_plan(finding("frontdoor-domain-review", {}))
        self.assertIn("already includes hybrid", " ".join(frontdoor["steps"]))
        self.assertIn("separate Front Door-to-origin", " ".join(frontdoor["steps"]))
        unknown = migrations.migration_plan(finding("sql-server-tls-floor", {}, status="tls-settings-unknown"))
        self.assertIn("No confirmed legacy setting", unknown["steps"][0])
        self.assertNotIn("Raise", " ".join(unknown["steps"]))
        legacy = migrations.migration_plan(finding("sql-server-tls-floor", {}, status="legacy-tls-floor"))
        self.assertEqual(legacy["kind"], "protocol-hardening")
        self.assertIn("not atomic", " ".join(legacy["steps"]))
        gap = migrations.migration_plan(finding("keyvault-key-inventory-gap", {}))
        self.assertEqual(gap["kind"], "provider-review")
        self.assertNotIn("canary", gap["helper_commands"])

    def test_report_and_export_include_the_same_candidate_playbook(self):
        with tempfile.TemporaryDirectory() as temp:
            root, out = Path(temp, "inventory"), Path(temp, "migration")
            report = scanner.write_report([finding()], root, ["synthetic fixture"])
            plan = report["findings"][0]["migration_plan"]
            self.assertIn(plan["path_id"], (root / "report.md").read_text())
            self.assertIn(plan["path_id"], (root / "report.html").read_text())
            self.assertIsNone(report["findings"][0]["scripts"])
            exported = migrations.export_plan(root, out)
            self.assertEqual(exported["plans"][0]["plan"], plan)
            self.assertEqual(exported["inventory_run_id"], report["run_id"])
            self.assertEqual(exported["inventory_scope"], ["synthetic fixture"])
            self.assertEqual(exported["inventory_collection_status"], "unknown")
            self.assertFalse(exported["deployment_authorized"])
            self.assertTrue((out / scanner.OUTPUT_MARKER).is_file())
            scanner.verify_report(root)
            self.assertIn("Candidate migration plan", (out / "migration-plan.md").read_text())

    def test_legacy_schemas_are_accepted_but_embedded_commands_are_ignored(self):
        for version, schema in (("0.3.0", "2.1"), ("0.4.0", "2.2")):
            with self.subTest(schema=schema), tempfile.TemporaryDirectory() as temp:
                root = Path(temp, "inventory")
                report = scanner.write_report([finding()], root, ["fixture"])
                report["version"], report["schema_version"] = version, schema
                report["findings"][0]["migration_plan"] = {"command": "never-execute-private-value"}
                rewrite_bundle(root, report)
                with patch.object(scanner, "_run_bounded_command") as run:
                    exported = migrations.export_plan(root, Path(temp, "migration"))
                    run.assert_not_called()
                self.assertNotIn("never-execute-private-value", json.dumps(exported))
                self.assertEqual(exported["plans"][0]["plan"]["path_id"], "application-signature-mldsa")
                self.assertEqual(exported["inventory_python_ast_status"], "unknown")

    def test_missing_ids_tampering_and_existing_outputs_are_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root, out = Path(temp, "inventory"), Path(temp, "migration")
            scanner.write_report([finding()], root, ["fixture"])
            with self.assertRaisesRegex(ValueError, "not in"):
                migrations.export_plan(root, out, ["finding-" + "0" * 24])
            self.assertFalse(out.exists())
            out.mkdir()
            state = out / "keep.state.json"
            state.write_text("original")
            with self.assertRaises(FileExistsError):
                migrations.export_plan(root, out)
            self.assertEqual(state.read_text(), "original")
            (root / "report.md").write_text("tampered")
            with self.assertRaisesRegex(ValueError, "integrity"):
                migrations.export_plan(root, Path(temp, "other"))

    def test_invalid_finding_contract_is_a_controlled_cli_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root, out = Path(temp, "inventory"), Path(temp, "migration")
            report = scanner.write_report([finding()], root, ["fixture"])
            report["findings"] = [None]
            rewrite_bundle(root, report)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(migrations.main(["plan", "--report", str(root), "--out", str(out)]), 2)
            self.assertFalse(out.exists())


class MigrationValidationTests(unittest.TestCase):
    def test_all_validation_commands_default_to_no_execution(self):
        for args in (
            ["check-openssl"],
            ["canary", "--algorithm", "ML-KEM-768"],
            ["probe-tls", "--host", "example.invalid"],
        ):
            with self.subTest(args=args), patch.object(migrations, "_openssl_path") as executable:
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(migrations.main(args), 0)
                self.assertIn("Dry run", output.getvalue())
                executable.assert_not_called()

    def test_local_checks_use_fixed_commands_and_report_missing_capabilities(self):
        for groups, expected in (("X25519MLKEM768", True), ("X25519", False)):
            replies = [
                result("OpenSSL 3.5.1 release"), result("ML-KEM-768 @ default"),
                result("ML-DSA-65 @ default"), result(groups),
            ]
            with patch.object(scanner, "_run_bounded_command", side_effect=replies) as run:
                checked = migrations.check_openssl("trusted-openssl", 30)
            self.assertEqual(checked["checks_passed"], expected)
            self.assertTrue(all(call.args[0][0] == "trusted-openssl" for call in run.call_args_list))
            self.assertFalse(any("s_client" in call.args[0] for call in run.call_args_list))
            self.assertTrue(all(call.kwargs["label"] == "OpenSSL" for call in run.call_args_list))
        for version in ("OpenSSL 3.4.1 release", "LibreSSL 4.0.0", "OpenSSL 3.5.0-dev"):
            with patch.object(scanner, "_run_bounded_command", return_value=result(version)):
                with self.assertRaisesRegex(ValueError, "3.5"):
                    migrations.check_openssl("trusted-openssl", 30)

    def test_canary_verifies_secrets_and_cleans_temp_files_on_failure(self):
        roots = []

        def fake_run(args, timeout, **kwargs):
            if args[1] == "version":
                return result("OpenSSL 3.5.1 release")
            if "-inkey" in args:
                roots.append(Path(args[args.index("-inkey") + 1]).parent)
            if "-secret" in args:
                destination = Path(args[args.index("-secret") + 1])
                destination.write_bytes(b"a" * 32 if "-encap" in args else b"b" * 32)
            return result()

        with patch.object(scanner, "_run_bounded_command", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "shared-secret verification") as error:
                migrations.crypto_canary("trusted-openssl", 30, "ML-KEM-768")
        self.assertNotIn("aaaa", str(error.exception))
        self.assertTrue(roots)
        self.assertTrue(all(not root.exists() for root in roots))

    def test_signature_canary_requires_specific_tamper_rejection(self):
        for rejection, passes in (
            (result("Signature Verification Failure", 1), True),
            (result("unrelated private-error", 1), False),
            (result("Signature Verification Failure", 0), False),
        ):
            replies = [result("OpenSSL 3.5.1 release"), result(), result(), result(), result(), rejection]
            with self.subTest(passes=passes), patch.object(scanner, "_run_bounded_command", side_effect=replies):
                if passes:
                    checked = migrations.crypto_canary("trusted-openssl", 30, "ML-DSA-65")
                    self.assertTrue(checked["checks_passed"])
                else:
                    with self.assertRaisesRegex(RuntimeError, "tamper rejection"):
                        migrations.crypto_canary("trusted-openssl", 30, "ML-DSA-65")

    def test_probe_verifies_identity_protocol_and_exact_requested_group(self):
        good = "Protocol version: TLSv1.3\nVerification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\n"
        with patch.object(scanner, "_run_bounded_command", side_effect=[
                result("OpenSSL 3.5.1 release"), result(stderr=good),
        ]) as run:
            checked = migrations.probe_tls("trusted-openssl", 30, "example.invalid", 443, "X25519MLKEM768")
        self.assertTrue(checked["checks_passed"])
        command = run.call_args.args[0]
        self.assertIn("-verify_return_error", command)
        self.assertEqual(command[command.index("-verify_hostname") + 1], "example.invalid")
        self.assertEqual(command[command.index("-groups") + 1], "X25519MLKEM768")
        for output in (good.replace("TLSv1.3", "TLSv1.2"), good.replace("Verification: OK", ""),
                       good.replace("X25519MLKEM768", "X25519")):
            with patch.object(scanner, "_run_bounded_command", side_effect=[
                    result("OpenSSL 3.5.1 release"), result(stderr=output),
            ]):
                with self.assertRaisesRegex(RuntimeError, "Could not confirm"):
                    migrations.probe_tls("trusted-openssl", 30, "example.invalid", 443, "X25519MLKEM768")

    def test_invalid_endpoint_and_command_failure_never_look_successful(self):
        for host in ("https://example.invalid", "-option", "a;echo bad", "127.0.0.1", "::1", "x\nbad", "example.invalid.."):
            with self.subTest(host=host), patch.object(scanner, "_run_bounded_command") as run:
                with self.assertRaises(ValueError):
                    migrations.probe_tls("trusted-openssl", 30, host, 443, "X25519MLKEM768")
                run.assert_not_called()
        with patch.object(scanner, "_run_bounded_command", side_effect=[
                result("OpenSSL 3.5.1 release"), result(code=1, stderr="private-certificate-value"),
        ]):
            with self.assertRaisesRegex(RuntimeError, "no success assumed") as error:
                migrations.check_openssl("trusted-openssl", 30)
        self.assertNotIn("private-certificate-value", str(error.exception))
        with patch.object(scanner.time, "monotonic", side_effect=[0, 31]):
            with self.assertRaisesRegex(RuntimeError, "time budget"):
                migrations.check_openssl("trusted-openssl", 30)

    def test_actual_local_openssl_canaries_and_loopback_tls_when_supported(self):
        executable = shutil.which("openssl")
        if not executable:
            self.skipTest("optional OpenSSL executable is not installed")
        version = subprocess.run([executable, "version"], capture_output=True, text=True, timeout=10)
        match = migrations.re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)(?:\s|$)", version.stdout)
        if not match or tuple(map(int, match.groups())) < (3, 5, 0):
            self.skipTest("optional OpenSSL 3.5+ release is not installed")
        for algorithm in migrations.CANARY_ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                self.assertTrue(migrations.crypto_canary(executable, 30, algorithm)["checks_passed"])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            certificate, key = str(root / "localhost.pem"), str(root / "localhost-key.pem")
            config = root / "openssl.cnf"
            config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
            subprocess.run([
                executable, "req", "-x509", "-newkey", "rsa:2048", "-noenc",
                "-config", str(config),
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                "-days", "1", "-keyout", key, "-out", certificate,
            ], check=True, capture_output=True, timeout=15)
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            with subprocess.Popen([
                executable, "s_server", "-accept", f"127.0.0.1:{port}",
                "-cert", certificate, "-key", key, "-tls1_3",
                "-groups", "X25519MLKEM768", "-quiet",
            ], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        if server.poll() is not None or time.monotonic() > deadline:
                            self.fail("Disposable local TLS fixture did not become ready")
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                                break
                        except OSError:
                            time.sleep(0.05)
                    checked = migrations.probe_tls(
                        executable, 15, "localhost", port, "X25519MLKEM768", certificate,
                    )
                    self.assertTrue(checked["checks_passed"])
                finally:
                    server.kill()
                    server.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
