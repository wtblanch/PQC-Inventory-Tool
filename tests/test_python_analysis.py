import ast
import io
import json
import sys
import tempfile
import time
import unittest
import warnings
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pqc_inventory as scanner
import pqc_migrations as migrations
import pqc_python as python


class PythonAnalysisTests(unittest.TestCase):
    def analyze(self, text):
        findings, reason = python.analyze_python(text, deadline=time.monotonic() + 30, max_findings=100)
        self.assertIsNone(reason)
        return findings

    def test_import_aliases_callable_aliases_and_multiline_calls(self):
        findings = self.analyze(
            "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as build\n"
            "factory = build\nfactory(\n public_exponent=65537,\n key_size=2048,\n)\n"
            "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Signing\n"
            "Signing.generate()\n"
        )
        self.assertEqual([(f["line"], f["analysis"]["algorithm"]) for f in findings], [(3, "RSA"), (8, "Ed25519")])
        self.assertEqual(findings[0]["column"], 1)
        self.assertEqual(findings[0]["end_column"], 8)
        self.assertNotIn("key_size", json.dumps(findings))

    def test_static_selectors_concatenation_jwt_and_hmac(self):
        findings = self.analyze(
            "from hashlib import new as digest, sha1 as old\nimport jwt as tokens\nimport hmac\n"
            "NAME = 'sha' + '1'\ndigest(NAME)\n"
            "SCHEME = 'RS' + '256'\ntokens.encode({}, 'private-secret', algorithm=SCHEME)\n"
            "ALLOWED = ['ES256', 'RS512']\ntokens.decode('private-token', 'private-key', algorithms=ALLOWED)\n"
            "hmac.new(b'private-key', b'private-message', digestmod=old)\n"
        )
        self.assertEqual([f["analysis"]["algorithm"] for f in findings], ["SHA1", "RSA", "ECDSA", "RSA", "SHA1"])
        self.assertEqual(findings[-1]["analysis"]["crypto_purpose"], "message-authentication")
        for secret in ("private-secret", "private-token", "private-key", "private-message"):
            self.assertNotIn(secret, json.dumps(findings))

    def test_no_import_no_execution_and_known_modern_algorithms(self):
        text = (
            "make()\n"
            "import hashlib as dig\nimport jwt\nimport ssl\n"
            "text = 'dig.md5()'\n# dig.sha1()\n"
            "dig.new('sha256')\njwt.encode({}, 'not-reported', algorithm='HS256')\n"
            "ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
            "__import__('pathlib').Path('should-not-be-created').write_text('never execute')\n"
        )
        self.assertEqual(self.analyze(text), [])

    def test_parameters_local_assignment_and_nested_closures_shadow_aliases(self):
        findings = self.analyze(
            "from hashlib import md5 as make\n"
            "def param(make):\n make()\n"
            "def local():\n make()\n make = custom\n"
            "def imported():\n from hashlib import sha1 as inner\n"
            " def closure():\n  inner()\n"
            "make = custom\nmake()\n"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["analysis"]["algorithm"], "SHA1")
        self.assertEqual(findings[0]["line"], 10)

    def test_class_namespaces_methods_and_nested_method_closures(self):
        findings = self.analyze(
            "from hashlib import sha1 as make\n"
            "class Example:\n"
            " make = custom\n"
            " def method(self):\n"
            "  from hashlib import md5 as inner\n"
            "  def closure():\n"
            "   inner()\n"
            "  make()\n"
            " other = lambda: make()\n"
        )
        self.assertEqual([(f["line"], f["analysis"]["algorithm"]) for f in findings],
                         [(7, "MD5"), (8, "SHA1"), (9, "SHA1")])

    def test_branch_loop_boolean_and_match_assignments_do_not_invent_bindings(self):
        findings = self.analyze(
            "from hashlib import sha1 as original\n"
            "if condition:\n selected = original\nelse:\n selected = custom\n"
            "selected()\n"
            "condition and (short := original)\n"
            "short()\n"
            "for item in items:\n loop = original\n"
            "loop()\n"
            "match value:\n case {'name': original}:\n  original()\n"
            "original()\n"
        )
        self.assertEqual(findings, [])

    def test_conditional_expression_loop_else_and_comprehension_writes_are_conservative(self):
        self.assertEqual(self.analyze(
            "from hashlib import md5 as original\n"
            "selected = original if condition else custom\nselected()\n"
            "while condition:\n pass\nelse:\n chosen = original\nchosen()\n"
            "[(original := custom) for item in items]\noriginal()\n"
        ), [])
        findings = self.analyze(
            "from hashlib import md5 as make\n"
            "def f():\n make()\n [make() for make in callbacks]\n"
            "class C:\n make = custom\n values = [make() for item in items]\n"
        )
        self.assertEqual([f["line"] for f in findings], [3, 7])

    def test_mutated_modules_and_algorithm_lists_do_not_keep_stale_aliases(self):
        for text in (
            "import hashlib as h\ncopy = h\nh.md5 = custom\ncopy.md5()\n",
            "import jwt\nnames = ['RS256']\ncopy = names\nnames[0] = runtime\njwt.decode('', '', algorithms=copy)\n",
            "import jwt\nnames = ['RS256']\nnames.append(runtime)\njwt.decode('', '', algorithms=names)\n",
        ):
            with self.subTest(text=text):
                self.assertTrue(all(f["rule"] == "crypto-api-review" for f in self.analyze(text)))

    def test_selector_evaluation_order_and_mixed_jwt_algorithms(self):
        findings = self.analyze(
            "import hashlib as h\nname='sha1'\nh.new(name, (name := 'sha256'))\n"
            "import jwt\njwt.decode('', '', algorithms=['RS256', 'runtime-name'])\n"
            "jwt.encode({}, '', algorithm='RS256', headers=dynamic_headers)\n"
        )
        self.assertEqual([f["analysis"]["algorithm"] for f in findings], ["SHA1", "RSA", None, None])
        self.assertEqual(self.analyze("import hashlib\nimport hmac\nhmac.new(b'', digestmod=hashlib.sha256)"), [])

    def test_comprehensions_and_with_targets_do_not_reuse_shadowed_symbols(self):
        findings = self.analyze(
            "from hashlib import md5 as make\n"
            "[make() for make in callbacks]\n"
            "make()\n"
            "with context() as make:\n make()\n"
            "make()\n"
        )
        self.assertEqual([f["line"] for f in findings], [3])

    def test_relative_imports_star_imports_monkeypatches_and_exception_bindings(self):
        for text in (
            "from .hashlib import md5 as make\nmake()\n",
            "from hashlib import md5 as make\nfrom unknown import *\nmake()\n",
            "import hashlib\nhashlib.md5 = custom\nhashlib.md5()\n",
            "from hashlib import md5 as make\ntry:\n make = custom\nexcept Exception:\n make()\nmake()\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.analyze(text), [])

    def test_unresolved_selectors_are_review_findings_without_leaking_arguments(self):
        findings = self.analyze(
            "from hashlib import new as create\nimport jwt\n"
            "create(runtime_secret)\njwt.encode({}, secret, algorithm=choose_secret())\n"
            "create(**private_options)\n"
        )
        self.assertEqual([f["rule"] for f in findings], ["crypto-api-review"] * 3)
        self.assertTrue(all(f["severity"] == "unknown" for f in findings))
        self.assertNotIn("secret", json.dumps(findings))
        self.assertNotIn("private_options", json.dumps(findings))

    def test_unicode_and_multiline_attribute_columns_are_character_based(self):
        text = "from hashlib import md5 as функция\nπ = 1; функция()\nimport hashlib as module\n(module\n .sha1)()\n"
        findings = self.analyze(text)
        for finding in findings:
            line = text.splitlines()[finding["line"] - 1]
            token = line[finding["column"] - 1:finding["end_column"] - 1]
            self.assertIn(token, ("функция", "sha1"))
        self.assertEqual([f["line"] for f in findings], [2, 5])
        normalized = "from hashlib import md5 as ｍaker\nfrom hashlib import sha1 as e\u0301\nｍaker(); e\u0301()\n"
        findings = self.analyze(normalized)
        self.assertEqual([normalized.splitlines()[f["line"] - 1][f["column"] - 1:f["end_column"] - 1]
                          for f in findings], ["ｍaker", "e\u0301"])

    def test_string_separators_crlf_and_parser_warnings_do_not_leak_or_shift_evidence(self):
        source = "note='private\u0085text\u2028here'\r\nfrom hashlib import md5 as make\r\nmake()\r\n"
        findings = self.analyze(source)
        self.assertEqual([(f["line"], f["column"], f["end_column"]) for f in findings], [(3, 1, 5)])
        parse = ast.parse
        stderr = io.StringIO()

        def noisy_parse(text):
            warnings.warn("private-source", SyntaxWarning)
            return parse(text)

        with patch.object(python.ast, "parse", side_effect=noisy_parse), redirect_stderr(stderr):
            self.analyze(source)
        self.assertEqual(stderr.getvalue(), "")

    @unittest.skipIf(sys.version_info < (3, 12), "Type parameter syntax requires Python 3.12+")
    def test_unsupported_type_bindings_fall_back_instead_of_reusing_imports(self):
        for source in ("import hashlib as h\ntype h = object\nh.md5()",
                       "import hashlib as h\ndef f[h]():\n h.md5()"):
            findings, reason = python.analyze_python(source, deadline=time.monotonic() + 30, max_findings=100)
            self.assertEqual(findings, [])
            self.assertEqual(reason, "python-unsupported-binding")

    def test_parse_byte_node_depth_time_and_finding_limits_are_explicit(self):
        deadline = time.monotonic() + 30
        result, reason = python.analyze_python("secret='unclosed", deadline=deadline, max_findings=100)
        self.assertEqual((result, reason), ([], "python-syntax-error"))
        with patch.object(python, "MAX_AST_BYTES", 4):
            self.assertEqual(python.analyze_python("import hashlib", deadline=deadline, max_findings=100)[1], "python-ast-byte-limit")
        with patch.object(python, "MAX_AST_NODES", 2):
            self.assertEqual(python.analyze_python("import hashlib", deadline=deadline, max_findings=100)[1], "python-ast-node-limit")
        with patch.object(python.ast, "parse", side_effect=RecursionError("private-source")):
            self.assertEqual(python.analyze_python("name", deadline=deadline, max_findings=100)[1], "python-ast-depth-limit")
        self.assertEqual(python.analyze_python("name", deadline=0, max_findings=100)[1], "collection-timeout")
        findings, reason = python.analyze_python("from hashlib import md5 as h\nh(); h()", deadline=deadline, max_findings=1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(reason, "finding-limit-reached")

    def test_scanner_enriches_existing_tokens_and_adds_missed_calls(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "app.py"
            source.write_text("import hashlib\nhashlib.md5(b'secret-body')\nfrom hashlib import new as create\nkind = 'sha' + '1'\ncreate(kind)\n")
            result = scanner.scan_repo(root)
            calls = [f for f in result if f.get("analysis")]
            self.assertEqual(len(calls), 2)
            self.assertEqual(len([f for f in result if f["line"] == 2]), 1)
            self.assertNotIn("secret-body", json.dumps(result))
            python_coverage = result.coverage["analysis"]["python_ast"]
            self.assertEqual(python_coverage["status"], "complete")
            self.assertEqual(python_coverage["analyzed_files"], 1)
            report = scanner.write_report(result, root / "out", ["fixture"], [result.coverage])
            self.assertEqual(report["summary"]["by_confidence"]["syntax-resolved-api"], 2)
            self.assertEqual({f["algorithm"] for f in report["findings"] if f.get("analysis")}, {"MD5", "SHA1"})
            repeated = scanner.scan_repo(root)
            regenerated = scanner.write_report(repeated, root / "out", ["fixture"], [repeated.coverage])
            self.assertEqual([f["id"] for f in report["findings"]], [f["id"] for f in regenerated["findings"]])
            self.assertEqual(scanner.verify_report(root / "out")["schema_version"], "2.3")

    def test_syntax_failure_and_unknown_selectors_show_partial_analysis_not_clean_coverage(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "broken.py").write_text("MD5\nsecret='unclosed")
            (root / "dynamic.py").write_text("import hashlib as h\nh.new(runtime_input)")
            (root / "other.cs").write_text("RSA.Create();")
            result = scanner.scan_repo(root)
            self.assertEqual(result.coverage["status"], "complete")
            analysis = result.coverage["analysis"]
            self.assertEqual(analysis["lexical_files"], 3)
            self.assertEqual(analysis["python_ast"]["status"], "partial")
            self.assertEqual(analysis["python_ast"]["fallback_files"], 1)
            self.assertEqual(analysis["python_ast"]["unresolved_calls"], 1)
            self.assertNotIn("unclosed", json.dumps(result.coverage))
            scanner.write_report(result, root / "out", ["fixture"], [result.coverage])
            for name in ("report.md", "report.html"):
                page = (root / "out" / name).read_text()
                self.assertIn("python-syntax-error", page)
                self.assertIn("partial", page)
            page = (root / "out" / "report.html").read_text()
            self.assertIn("Other languages: lexical patterns only", page)
            plan = migrations.export_plan(root / "out", root / "plans")
            self.assertEqual(plan["inventory_python_ast_status"], "partial")
            unresolved = next(f for f in result if f["rule"] == "crypto-api-review")
            item = next(p for p in plan["plans"] if p["finding_id"] == scanner.finding_id(unresolved))
            self.assertEqual(item["plan"]["kind"], "triage")
            self.assertEqual(item["plan"]["helper_commands"], [])

    def test_multiple_algorithms_at_a_lexical_alias_are_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text(
                "from jwt import decode as RS256\nRS256('', '', algorithms=['RS256', 'ES256', 'unknown'])\n"
            )
            result = scanner.scan_repo(root)
            calls = [f for f in result if f.get("analysis")]
            self.assertEqual({f["analysis"]["algorithm"] for f in calls}, {"ECDSA", "RSA", None})
            self.assertEqual(len({scanner.finding_id(f) for f in result}), len(result))

    def test_cli_warns_on_analysis_gaps_without_changing_collection_exit_contract(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "broken.py").write_text("MD5\nsecret='unclosed")
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                result = scanner.main(["scan", "--repo", str(root), "--out", str(root / "out")])
            self.assertEqual(result, 0)
            self.assertIn("Python AST analysis is partial", stderr.getvalue())
            self.assertNotIn("unclosed", stderr.getvalue())
            self.assertEqual(scanner.verify_report(root / "out")["collection_status"], "complete")

    def test_only_semantic_findings_still_respect_source_limits(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("import hashlib as h\nname='s' + 'ha1'\nh.new(name)\nh.new(name)\n")
            result = scanner.scan_repo(root, max_findings=1)
            self.assertEqual(len(result), 1)
            self.assertEqual(result.coverage["status"], "failed")
            self.assertEqual(result.coverage["reasons"]["finding-limit-reached"], 1)

    def test_other_language_families_still_use_lexical_observations(self):
        examples = {"cs": "RSA.Create()", "js": "crypto.createSign('RSA-SHA256')",
                    "ts": "crypto.createSign('RSA-SHA256')", "java": "Signature.getInstance(\"SHA256withRSA\")",
                    "go": "rsa.GenerateKey(random, 2048)", "c": "EVP_PKEY_RSA", "cpp": "EVP_PKEY_RSA",
                    "rs": "let algorithm = Ed25519;"}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for suffix, source in examples.items():
                (root / f"example.{suffix}").write_text(source)
            findings = scanner.scan_repo(root)
            self.assertEqual({Path(f["file"]).suffix[1:] for f in findings}, set(examples))
            self.assertTrue(all(scanner.finding_metadata(f)["confidence"] == "heuristic-reference" for f in findings))
            self.assertEqual(findings.coverage["analysis"]["python_ast"]["status"], "not-applicable")

    def test_metadata_is_validated_and_signature_and_key_agreement_plans_route(self):
        for text, path in (
            ("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key\nKey.generate()", "application-signature-mldsa"),
            ("from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as Key\nKey.generate()", "application-key-establishment-mlkem"),
        ):
            findings = self.analyze(text)
            finding = {"source": "repository", **findings[0]}
            metadata = scanner.finding_metadata(finding)
            self.assertEqual(metadata["confidence"], "syntax-resolved-api")
            self.assertEqual(migrations.migration_plan({**finding, **metadata})["path_id"], path)
            finding["analysis"] = {**finding["analysis"], "api": "unknown.api"}
            self.assertEqual(scanner.finding_metadata(finding)["confidence"], "heuristic-reference")


if __name__ == "__main__":
    unittest.main()
