#!/usr/bin/env python3
"""Read-only PQC inventory for Azure subscriptions and local repositories."""

import argparse
import base64
import hashlib
import html
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit
from uuid import uuid4

from pqc_migrations import migration_plan
from pqc_python import MAX_AST_BYTES, MAX_AST_NODES, MAX_VALUE_DEPTH, analyze_python, observation_metadata, source_lines

VERSION = "0.5.0"
SCHEMA_VERSION = "2.3"
SUPPORTED_REPORT_SCHEMAS = ("2.1", "2.2", SCHEMA_VERSION)
UUID_PATTERN = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
MAX_FILE_BYTES = 2_000_000
MAX_AZURE_PAGES = 100
DEFAULT_TIMEOUT = 300
DEFAULT_MAX_ENTRIES = 100_000
DEFAULT_MAX_FINDINGS = 10_000
MAX_TOTAL_BYTES = 250_000_000
MAX_CLI_BYTES = 16_000_000
MAX_STDERR_BYTES = 64_000
MAX_VERIFY_BYTES = 1_000_000_000
TRANSIENT_AZURE_CODES = {
    "TooManyRequests", "Throttled", "Throttling", "ServiceUnavailable",
    "InternalServerError", "GatewayTimeout", "RequestTimeout",
}
SAFE_AZURE_CODES = TRANSIENT_AZURE_CODES | {
    "AuthorizationFailed", "AuthenticationFailed", "InvalidAuthenticationToken",
    "ExpiredAuthenticationToken", "SubscriptionNotFound", "BadRequest",
    "InvalidQuery", "Forbidden", "ResourceNotFound",
}
OUTPUT_MARKER = ".pqc-inventory-output"
REPORT_LOCK = ".pqc-inventory.lock"
REPORT_MANIFEST = "report-manifest.json"
SEVERITIES = ("critical", "high", "medium", "review", "info", "unknown")
APIM_FLAGS = {
    f"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.{side}Protocols.{protocol}"
    for side in ("", "Backend.") for protocol in ("Tls10", "Tls11", "Ssl30")
}
AZURE_TYPES = {
    "microsoft.cdn/profiles", "microsoft.cdn/profiles/customdomains",
    "microsoft.network/applicationgateways", "microsoft.keyvault/vaults",
    "microsoft.apimanagement/service", "microsoft.sql/servers",
}
AZURE_QUERY = """
Resources
| where type in~ (
  'microsoft.cdn/profiles',
  'microsoft.cdn/profiles/customdomains',
  'microsoft.network/applicationgateways',
  'microsoft.keyvault/vaults',
  'microsoft.apimanagement/service',
  'microsoft.sql/servers'
)
| project id, name, type, location, resourceGroup, subscriptionId, properties
| order by id asc
""".strip()

TEXT_SUFFIXES = {
    ".c", ".cc", ".cpp", ".cs", ".go", ".h", ".hpp", ".java", ".js",
    ".json", ".kt", ".md", ".pem", ".php", ".properties", ".py", ".rb",
    ".rs", ".sh", ".swift", ".tf", ".toml", ".ts", ".yaml", ".yml",
    ".xml", ".conf", ".config", ".ini", ".ps1", ".bicep",
}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "target", "dist", "build", ".venv", "venv"}
RULES = [
    ("private-key-file", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "high", "A private-key header was observed, not verified key material. Confirm whether this is real material or a harmless string/test fixture; rotate exposed credentials through the owning process."),
    ("classical-key-exchange", re.compile(r"\b(?:RSA(?:CryptoServiceProvider|OpenSsl|[._](?:Create|GenerateKey|generate_private_key|generate_public_key|generate_key_ex|new|public_encrypt|private_decrypt))?|DSA|DH|ECDH(?:E|_compute_key|\.Create)?|ECDiffieHellman(?:\.Create)?|X25519|X448|secp(?:256|384|521)r1|rsaEncryption|RSASSA-PSS)\b", re.I), "review", "Classical public-key use may be quantum-vulnerable depending on purpose. Trace actual use and protocol; inventory evidence alone does not establish exposure."),
    ("classical-signature", re.compile(r"\b(?:ECDSA(?:[._](?:Create|SignData|generate_private_key|sign|verify))?|Ed25519(?:PrivateKey|PublicKey)?|Ed448(?:PrivateKey|PublicKey)?|SHA(?:256|384|512)with(?:RSA|ECDSA)|RS(?:256|384|512)|ES(?:256|384|512)|EVP_PKEY_(?:RSA|EC|ED25519)|ec\.generate_private_key)\b", re.I), "review", "Potential classical signature reference. Confirm signing or verification use, certificate/dependency lifetime, and standardized PQ signature compatibility; an inventory observation is not confirmed vulnerable use."),
    ("legacy-tls", re.compile(r"TLSv?1\.[01]\b|TLSv1\b(?!\.)|SslProtocols\.(?:Tls(?:11)?|Default)\b|\bTLS_1_[01]\b|\bVersionTLS1[01]\b", re.I), "high", "Review protocol policy and supported clients. Prefer currently supported TLS configurations; PQ key exchange specifically requires a supported TLS 1.3 path."),
    ("weak-hash", re.compile(r"\b(?:MD5|SHA-?1)\b", re.I), "review", "Determine whether this is security-sensitive use or a compatibility/checksum reference; replace security-sensitive uses with current approved algorithms."),
    ("obsolete-pqc-draft", re.compile(r"\b(?:Kyber-?\d{3}|Dilithium[0-9-]*|SPHINCS\+?)\b", re.I), "review", "Check whether this refers to a pre-standard draft or a current standardized implementation; confirm algorithm and encoding against current standards."),
]


class ScanResult(list):
    """Keep the original list API while exposing collection coverage."""

    def __init__(self, source, target):
        super().__init__()
        self.coverage = {
            "source": source, "target": str(target), "status": "complete",
            "discovered": 0, "scanned": 0, "excluded": 0, "failed": 0,
            "collection_errors": 0, "reasons": {}, "diagnostics": [], "pruned_directories": 0,
            "bytes_read": 0, "bytes_budgeted": 0,
        }

    def record(self, outcome, reason, path=None, collection_error=False):
        self.coverage["collection_errors" if collection_error else outcome] += 1
        reasons = self.coverage["reasons"]
        reasons[reason] = reasons.get(reason, 0) + 1
        if outcome == "failed":
            # Exception text can contain source bytes, credentials or response bodies.
            if len(self.coverage["diagnostics"]) < 100:
                self.coverage["diagnostics"].append({"reason": reason, "path": str(path) if path is not None else None})
            self.coverage["status"] = "partial" if self.coverage["scanned"] else "failed"

    def finish(self):
        if self.coverage["failed"] or self.coverage["collection_errors"]:
            self.coverage["status"] = "partial" if self.coverage["scanned"] else "failed"
        analysis = self.coverage.get("analysis")
        if analysis:
            python = analysis["python_ast"]
            python["status"] = (
                "not-applicable" if not python["attempted_files"] else
                "partial" if python["fallback_files"] or python["unresolved_calls"] else "complete"
            )
        return self


class CollectionError(RuntimeError):
    def __init__(self, message, result):
        super().__init__(message)
        self.result = result.finish()


def _positive_integer(value):
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("limit must be a positive integer")
    number = int(value)
    if number <= 0:
        raise ValueError("limit must be a positive integer")
    return number


def _finding_limit(value):
    number = _positive_integer(value)
    if number > DEFAULT_MAX_FINDINGS:
        raise ValueError(f"finding limit must not exceed {DEFAULT_MAX_FINDINGS}")
    return number


def _strict_json(value):
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = item
        return result

    def constant(_):
        raise ValueError("non-finite JSON number")

    return json.loads(value, object_pairs_hook=pairs, parse_constant=constant)


def _azure_cli_command():
    executable = shutil.which("az")
    if not executable:
        raise RuntimeError("Azure CLI is not installed or is not on PATH")
    path = Path(executable)
    if os.name == "nt" and path.suffix.lower() in (".cmd", ".bat"):
        # Do not pass an opaque continuation token through a batch-file shell.
        python = path.parent.parent / "python.exe"
        if not python.is_file():
            raise RuntimeError("Unsupported Windows Azure CLI launcher; use the standard MSI installation")
        return [str(python), "-IBm", "azure.cli"]
    return [str(path)]


def _run_bounded_command(command, timeout, *, label="Azure CLI"):
    """Drain both pipes with fixed memory bounds; never include raw output in errors."""
    buffers = [bytearray(), bytearray()]
    exceeded = threading.Event()
    read_failed = threading.Event()
    environment = {
        **os.environ,
        "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no",
        "AZURE_CORE_COLLECT_TELEMETRY": "no",
        "AZURE_CORE_NO_COLOR": "true",
        "AZ_INSTALLER": "MSI",
        "PYTHONIOENCODING": "utf-8",
    }
    with subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=environment, shell=False,
    ) as process:
        def drain(stream, buffer, limit):
            try:
                while True:
                    chunk = stream.read(8192)
                    if not chunk:
                        break
                    remaining = limit - len(buffer)
                    buffer.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        exceeded.set()
                        process.kill()
                        break
            except OSError:
                read_failed.set()
                process.kill()
            finally:
                stream.close()

        workers = [
            threading.Thread(target=drain, args=(process.stdout, buffers[0], MAX_CLI_BYTES), daemon=True),
            threading.Thread(target=drain, args=(process.stderr, buffers[1], MAX_STDERR_BYTES), daemon=True),
        ]
        for worker in workers:
            worker.start()
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise RuntimeError(f"{label} request timed out; no success is assumed") from None
        except KeyboardInterrupt:
            process.kill()
            process.wait()
            raise
        finally:
            for worker in workers:
                worker.join(timeout=5)
        if any(worker.is_alive() for worker in workers):
            raise RuntimeError(f"{label} output streams did not close; collection is incomplete")
        if read_failed.is_set():
            raise RuntimeError(f"{label} output could not be collected")
        if exceeded.is_set():
            raise RuntimeError(f"{label} output exceeded its safety limit")
        try:
            stdout = buffers[0].decode("utf-8-sig")
            stderr = buffers[1].decode("utf-8", errors="replace")
        except UnicodeError:
            raise RuntimeError(f"{label} returned invalid UTF-8; raw response omitted") from None
        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def _run_azure_command(arguments, timeout):
    return _run_bounded_command([*_azure_cli_command(), *arguments], timeout)


def _azure_error_code(stderr):
    match = re.search(r"\bERROR:\s*\(([A-Za-z][A-Za-z0-9.]{0,79})\)", stderr or "")
    return match.group(1) if match and match.group(1) in SAFE_AZURE_CODES else "unclassified"


def _valid_metadata(value, maximum):
    return isinstance(value, str) and 0 < len(value) <= maximum and not any(
        ord(character) < 32 or ord(character) == 127 for character in value)


def _validate_resource(resource, subscription):
    if not isinstance(resource, dict):
        raise ValueError("resource is not an object")
    for field in ("id", "name", "type", "subscriptionId"):
        if not _valid_metadata(resource.get(field), 4096 if field == "id" else 512):
            raise ValueError(f"resource missing string field {field}")
    parts = resource["id"].strip("/").split("/")
    if (not resource["id"].startswith("/") or resource["id"].endswith("/")
            or len(parts) < 8 or parts[0].lower() != "subscriptions"
            or parts[1].lower() != subscription.lower()
            or resource["subscriptionId"].lower() != subscription.lower()
            or parts[2].lower() != "resourcegroups" or not parts[3]
            or parts[4].lower() != "providers" or not all(parts)
            or resource["type"].lower() not in AZURE_TYPES
            or "/".join([parts[5], *parts[6::2]]).lower() != resource["type"].lower()
            or len(parts) % 2 or resource["name"].lower() not in (
                parts[-1].lower(), "/".join(parts[7::2]).lower())):
        raise ValueError("resource identity does not match subscription/type/name")
    if resource.get("location") is not None and not _valid_metadata(resource["location"], 128):
        raise ValueError("resource location is not bounded display metadata")
    props = resource.get("properties")
    if not isinstance(props, dict):
        raise ValueError("resource properties missing or not an object")
    if resource["type"].lower() == "microsoft.apimanagement/service":
        custom = props.get("customProperties")
        if custom is not None and (not isinstance(custom, dict) or any(
                not isinstance(k, str) or not isinstance(v, str) for k, v in custom.items())):
            raise ValueError("APIM customProperties is not a string map")
    return resource


def _minimize_resource(resource):
    """Allowlist interpreted values; unexpected properties never become report evidence."""
    typ, props = resource["type"].lower(), resource["properties"]
    safe = {}
    invalid = False

    def enum(value, allowed):
        nonlocal invalid
        if value is None:
            return None
        if not isinstance(value, str) or value not in allowed:
            invalid = True
            return None
        return value

    if typ == "microsoft.cdn/profiles/customdomains":
        tls = props.get("tlsSettings")
        if tls is not None and not isinstance(tls, dict):
            invalid = True
            tls = None
        safe["tlsSettings"] = None if tls is None else {
            "certificateType": enum(tls.get("certificateType"), {
                "CustomerCertificate", "ManagedCertificate", "AzureFirstPartyManagedCertificate",
            }),
            "minimumTlsVersion": enum(tls.get("minimumTlsVersion"), {"TLS10", "TLS12", "TLS13"}),
        }
        if safe["tlsSettings"] is not None and not any(value is not None for value in safe["tlsSettings"].values()):
            safe["tlsSettings"] = None
    elif typ == "microsoft.keyvault/vaults":
        sku = props.get("sku")
        if isinstance(sku, dict):
            safe["sku"] = {"name": enum(sku.get("name"), {"standard", "premium"})}
        else:
            safe["sku"] = enum(sku, {"standard", "premium"})
        rbac = props.get("enableRbacAuthorization")
        if rbac is not None and type(rbac) is not bool:
            invalid = True
            rbac = None
        safe["enableRbacAuthorization"] = rbac
    elif typ == "microsoft.sql/servers":
        safe["minimalTlsVersion"] = enum(props.get("minimalTlsVersion"), {"1.0", "1.1", "1.2", "1.3"})
    elif typ == "microsoft.apimanagement/service":
        safe["customProperties"] = {
            key: enum(value, {"True", "False", "true", "false"})
            for key, value in (props.get("customProperties") or {}).items() if key in APIM_FLAGS
        }
    safe_resource = {key: resource.get(key) for key in ("id", "name", "type", "location", "subscriptionId")}
    safe_resource["properties"] = safe
    safe_resource["properties_available"] = bool(props)
    return safe_resource, invalid


def run_azure(subscription, *, timeout=DEFAULT_TIMEOUT, max_findings=DEFAULT_MAX_FINDINGS):
    if not re.fullmatch(UUID_PATTERN, subscription):
        raise ValueError("subscription must be an Azure subscription UUID")
    timeout, max_findings = _positive_integer(timeout), _finding_limit(max_findings)
    findings = ScanResult("azure", subscription)
    findings.coverage["pages"] = 0
    findings.coverage["retries"] = 0
    findings.coverage["limits"] = {"timeout_seconds": _positive_integer(timeout), "max_findings": _finding_limit(max_findings), "max_pages": MAX_AZURE_PAGES}
    deadline = time.monotonic() + timeout
    token, tokens, seen = None, set(), set()
    rows = []
    expected_total = None
    try:
        for _ in range(MAX_AZURE_PAGES):
            cmd = ["graph", "query", "--subscriptions", subscription, "--graph-query", AZURE_QUERY, "--first", "1000", "--output", "json", "--only-show-errors"]
            if token:
                cmd.extend(["--skip-token", token])
            for attempt in range(3):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("Azure collection exceeded its time budget")
                proc = _run_azure_command(cmd, timeout=min(60, remaining))
                code = _azure_error_code(proc.stderr)
                if not proc.returncode or code not in TRANSIENT_AZURE_CODES or attempt == 2:
                    break
                delay = 2 ** attempt
                if deadline - time.monotonic() <= delay:
                    raise RuntimeError("Azure collection exhausted its time budget before retry")
                findings.coverage["retries"] += 1
                time.sleep(delay)
            if proc.returncode:
                raise RuntimeError(f"Azure CLI query failed (exit {proc.returncode}; service code {code}); raw response omitted. Inspect Azure CLI authentication, permissions and Resource Graph availability")
            try:
                data = _strict_json(proc.stdout)
            except (ValueError, RecursionError) as exc:
                raise RuntimeError("Azure CLI returned invalid JSON") from exc
            if not isinstance(data, dict) or not isinstance(data.get("data"), list):
                raise RuntimeError("Resource Graph response must contain a data array")
            page = data["data"]
            if "count" not in data or not any(key in data for key in ("total_records", "totalRecords")):
                raise RuntimeError("Resource Graph response is missing explicit row counts")
            count = data["count"]
            totals = [data[key] for key in ("total_records", "totalRecords") if key in data]
            if any(type(value) is not int for value in totals) or any(value != totals[0] for value in totals):
                raise RuntimeError("Resource Graph returned conflicting total counts")
            total = totals[0]
            if (type(count) is not int or count != len(page) or len(page) > 1000
                    or total < findings.coverage["discovered"] + len(page)):
                raise RuntimeError("Resource Graph returned inconsistent row counts")
            if expected_total is not None and total != expected_total:
                raise RuntimeError("Resource Graph total changed between pages; collection is not a stable snapshot")
            expected_total = total
            findings.coverage["pages"] += 1
            for resource in page:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Azure collection exceeded its time budget")
                if len(rows) >= max_findings:
                    raise RuntimeError("Azure collection reached the finding safety limit")
                findings.coverage["discovered"] += 1
                try:
                    _validate_resource(resource, subscription)
                except ValueError as exc:
                    findings.record("failed", str(exc))
                    continue
                identity = resource["id"].lower()
                if identity in seen:
                    findings.record("failed", "repeated-resource")
                    raise RuntimeError("Resource Graph repeated a resource across pages; collection is not a stable snapshot")
                seen.add(identity)
                resource, invalid = _minimize_resource(resource)
                rows.append(resource)
                if invalid:
                    findings.record("failed", "unrecognized-service-setting", resource["id"])
                else:
                    findings.coverage["scanned"] += 1
            token_fields = [data[key] for key in ("skip_token", "skipToken", "$skipToken") if key in data]
            if token_fields and any(value != token_fields[0] for value in token_fields):
                raise RuntimeError("Resource Graph returned conflicting continuation tokens")
            token = token_fields[0] if token_fields else None
            if token is not None and (not _valid_metadata(token, 16384) or not token.strip()):
                raise RuntimeError("Resource Graph returned an invalid continuation token")
            if not token:
                if total != findings.coverage["discovered"]:
                    raise RuntimeError("Resource Graph ended before the reported total was collected")
                break
            if token in tokens or not page:
                raise RuntimeError("Resource Graph repeated a continuation token or returned an empty continuation page")
            tokens.add(token)
        else:
            raise RuntimeError(f"Resource Graph exceeded the {MAX_AZURE_PAGES}-page safety limit")
    except (OSError, RuntimeError, UnicodeError, subprocess.TimeoutExpired) as exc:
        findings.record("failed", "azure-collection-incomplete", collection_error=True)
        collection_error = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
    else:
        collection_error = None
    for r in rows:
        typ = r.get("type", "").lower()
        props = r.get("properties") or {}
        base = {"source": "azure", "resource_id": r.get("id"), "resource_type": typ, "resource_name": r.get("name"), "location": r.get("location"), "subscription_id": r.get("subscriptionId")}
        if typ == "microsoft.cdn/profiles/customdomains":
            findings.append({**base, "rule": "frontdoor-domain-review", "severity": "review", "status": "observed" if props.get("tlsSettings") else "tls-settings-unknown", "evidence": {"tlsSettings": props.get("tlsSettings")}, "recommendation": "Review the domain key-exchange policy in Front Door. This inventory does not establish support for hybrid groups, the effective policy or negotiation. Validate client-to-edge and the separate Front Door-to-origin TLS connection.", "reference": "https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy"})
        elif typ == "microsoft.keyvault/vaults":
            findings.append({**base, "rule": "keyvault-key-inventory-gap", "severity": "info", "status": "inventory-only", "evidence": {"sku": props.get("sku"), "enableRbacAuthorization": props.get("enableRbacAuthorization")}, "recommendation": "Vault inventory does not enumerate key algorithms or key usage. Review key metadata and dependent services with authorized, service-specific checks; do not infer PQC readiness from vault SKU.", "reference": "https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys"})
        elif typ == "microsoft.sql/servers":
            minimum = props.get("minimalTlsVersion")
            old = isinstance(minimum, str) and minimum in ("1.0", "1.1")
            known = isinstance(minimum, str) and minimum in ("1.0", "1.1", "1.2", "1.3")
            findings.append({**base, "rule": "sql-server-tls-floor", "severity": "high" if old else "review", "status": "legacy-tls-floor" if old else ("tls-floor-observed-pqc-unknown" if known else "tls-settings-unknown"), "evidence": {"minimalTlsVersion": minimum if known else None}, "recommendation": "The minimum TLS setting is a protocol floor, not proof of post-quantum key exchange. Investigate legacy TLS floors; separately verify the Azure SQL service PQC roadmap, client support, and negotiated cryptography before claiming readiness.", "reference": "https://learn.microsoft.com/en-us/security/saf/foundations/post-quantum-cryptography-readiness"})
        elif typ == "microsoft.apimanagement/service":
            custom = props.get("customProperties") or {}
            legacy = {key: value for key, value in custom.items() if key in APIM_FLAGS}
            invalid = any(value is None for value in legacy.values())
            enabled = {key: value for key, value in legacy.items() if str(value).lower() == "true"}
            findings.append({**base, "rule": "apim-legacy-tls-flags", "severity": "review" if not enabled else "high", "status": "legacy-flags-enabled" if enabled else ("legacy-flags-disabled" if legacy and not invalid else "tls-settings-unknown"), "evidence": legacy, "recommendation": "Review gateway-to-client and gateway-to-backend TLS separately. The listed flags cover legacy protocol enablement only; they do not prove TLS 1.3 or PQ key exchange. Validate current service settings and real endpoint handshakes.", "reference": "https://learn.microsoft.com/en-us/security/saf/foundations/post-quantum-cryptography-readiness"})
        else:
            findings.append({**base, "rule": "service-crypto-review", "severity": "unknown", "status": "not-exposed-by-inventory", "evidence": {"properties_available": r["properties_available"]}, "recommendation": "This resource type is inventoried, but this scan does not establish its effective cryptographic configuration. Inspect service-specific TLS, certificates, and origin/backend settings."})
    findings.finish()
    if collection_error:
        raise CollectionError(collection_error, findings)
    return findings


def _is_report_directory(path):
    return (path / OUTPUT_MARKER).is_file() or all(
        (path / name).is_file() for name in ("findings.json", "report.md", "report.html"))


def _read_source_file(path, expected):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode)
                or getattr(before, "st_file_attributes", 0) & 0x400
                or (before.st_dev, before.st_ino) != (expected.st_dev, expected.st_ino)
                or (before.st_size, before.st_mtime_ns) != (expected.st_size, expected.st_mtime_ns)):
            raise RuntimeError("file-changed-during-read")
        content = stream.read(min(before.st_size, MAX_FILE_BYTES + 1))
        after = os.fstat(stream.fileno())
        if (len(content) != before.st_size
                or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns)):
            raise RuntimeError("file-changed-during-read")
        return content


def scan_repo(root, exclude_paths=(), *, timeout=DEFAULT_TIMEOUT,
              max_entries=DEFAULT_MAX_ENTRIES, max_findings=DEFAULT_MAX_FINDINGS):
    timeout, max_entries, max_findings = _positive_integer(timeout), _positive_integer(max_entries), _finding_limit(max_findings)
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"Repository path is not a directory: {root}")
    findings = ScanResult("repository", root)
    findings.coverage["analysis"] = {
        "lexical_files": 0,
        "python_ast": {"status": "not-applicable", "attempted_files": 0, "analyzed_files": 0,
                       "fallback_files": 0, "unresolved_calls": 0, "reasons": {}, "diagnostics": [],
                       "limits": {"max_file_bytes": MAX_AST_BYTES, "max_node_visits": MAX_AST_NODES,
                                  "max_constant_depth": MAX_VALUE_DEPTH}},
    }
    findings.coverage["entries_enumerated"] = 0
    findings.coverage["limits"] = {
        "timeout_seconds": _positive_integer(timeout), "max_entries": _positive_integer(max_entries),
        "max_findings": _finding_limit(max_findings), "max_file_bytes": MAX_FILE_BYTES,
        "max_total_bytes": MAX_TOTAL_BYTES,
    }
    deadline = time.monotonic() + timeout
    excluded = {Path(p).resolve() for p in exclude_paths}
    root_is_report = _is_report_directory(root)
    root_info = root.stat()
    stack = [(root, root_info.st_dev, root_info.st_ino)]

    def finish():
        findings.sort(key=lambda f: (f["file"], f["line"], f["column"], f["rule"]))
        return findings.finish()

    def halt(reason, path=None, file_in_progress=False):
        if file_in_progress:
            findings.record("failed", "file-not-fully-scanned", path)
        findings.record("failed", reason, path, collection_error=True)
        return finish()

    while stack:
        directory, device, inode = stack.pop()
        if time.monotonic() >= deadline:
            return halt("collection-timeout")
        try:
            current = directory.lstat()
            if (not stat.S_ISDIR(current.st_mode)
                    or getattr(current, "st_file_attributes", 0) & 0x400
                    or (current.st_dev, current.st_ino) != (device, inode)
                    or not directory.resolve().is_relative_to(root)):
                findings.record("failed", "directory-changed-during-traversal", directory.relative_to(root), collection_error=True)
                continue
            with os.scandir(directory) as entries:
                bounded_entries = []
                for entry in entries:
                    if time.monotonic() >= deadline:
                        return halt("collection-timeout")
                    if findings.coverage["entries_enumerated"] >= max_entries:
                        return halt("entry-limit-reached")
                    bounded_entries.append(entry)
                    findings.coverage["entries_enumerated"] += 1
                entries = sorted(bounded_entries, key=lambda e: e.name)
        except OSError:
            findings.record("failed", "directory-read-error", directory.relative_to(root), collection_error=True)
            continue
        for entry in entries:
            if time.monotonic() >= deadline:
                return halt("collection-timeout")
            path = Path(entry.path)
            relative = path.relative_to(root)
            discovered = False
            try:
                info = entry.stat(follow_symlinks=False)
                # Windows DirEntry.stat reports zero device/inode IDs; lstat supplies file identity.
                if os.name == "nt" and not entry.is_symlink() and not getattr(info, "st_file_attributes", 0) & 0x400:
                    info = path.lstat()
                if entry.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400 or stat.S_ISLNK(info.st_mode):
                    findings.coverage["discovered"] += 1
                    discovered = True
                    findings.record("excluded", "symlink-or-reparse-point")
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if (entry.name in SKIP_DIRS or path in excluded
                            or _is_report_directory(path)
                            or (directory == root and root_is_report and entry.name == "scripts")):
                        findings.coverage["pruned_directories"] += 1
                        reasons = findings.coverage["reasons"]
                        reasons["directory-pruned"] = reasons.get("directory-pruned", 0) + 1
                    else:
                        stack.append((path, info.st_dev, info.st_ino))
                    continue
                findings.coverage["discovered"] += 1
                discovered = True
                if (path in excluded or entry.name in (OUTPUT_MARKER, REPORT_LOCK)
                        or (root_is_report and directory == root
                            and entry.name in ("findings.json", "report.md", "report.html", REPORT_MANIFEST))):
                    findings.record("excluded", "report-artifact")
                    continue
                if not entry.is_file(follow_symlinks=False):
                    findings.record("excluded", "non-regular-file")
                    continue
                if path.suffix.lower() not in TEXT_SUFFIXES:
                    findings.record("excluded", "unsupported-extension")
                    continue
                if info.st_size > MAX_FILE_BYTES:
                    findings.record("failed", "oversized-file", relative)
                    continue
                if findings.coverage["bytes_budgeted"] + info.st_size > MAX_TOTAL_BYTES:
                    return halt("byte-limit-reached", relative, file_in_progress=True)
                if not path.resolve().is_relative_to(root):
                    findings.record("failed", "path-escaped-root", relative)
                    continue
                findings.coverage["bytes_budgeted"] += info.st_size
                content = _read_source_file(path, info)
                findings.coverage["bytes_read"] += len(content)
                if len(content) > MAX_FILE_BYTES:
                    findings.record("failed", "oversized-file", relative)
                    continue
                text = content.decode("utf-8")
                lines = source_lines(text) if path.suffix.lower() == ".py" else text.splitlines()
            except UnicodeDecodeError:
                findings.record("failed", "invalid-utf8", relative)
                continue
            except RuntimeError:
                findings.record("failed", "file-changed-during-read", relative)
                continue
            except OSError:
                if not discovered:
                    findings.coverage["discovered"] += 1
                findings.record("failed", "file-read-error", relative)
                continue
            file_findings_start = len(findings)
            for number, line in enumerate(lines, 1):
                if time.monotonic() >= deadline:
                    return halt("collection-timeout", relative, file_in_progress=True)
                if line.lstrip().startswith(("//", "#", "/*", "*", "<!--")):
                    continue
                for rule, pattern, severity, recommendation in RULES:
                    for match in pattern.finditer(line):
                        if len(findings) >= max_findings:
                            return halt("finding-limit-reached", relative, file_in_progress=True)
                        findings.append({"source": "repository", "repository_root": str(root), "file": str(relative), "line": number, "column": match.start() + 1, "end_column": match.end() + 1, "rule": rule, "severity": severity, "status": "pattern-match", "evidence": match.group(0), "recommendation": recommendation})
            findings.coverage["analysis"]["lexical_files"] += 1
            if path.suffix.lower() == ".py":
                analysis = findings.coverage["analysis"]["python_ast"]
                analysis["attempted_files"] += 1
                # Allow enrichment of existing lexical observations even at the finding limit.
                observations, reason = analyze_python(text, deadline=deadline, max_findings=max_findings)
                if reason:
                    analysis["fallback_files"] += 1
                    analysis["reasons"][reason] = analysis["reasons"].get(reason, 0) + 1
                    if len(analysis["diagnostics"]) < 100:
                        analysis["diagnostics"].append({"path": str(relative), "reason": reason})
                else:
                    analysis["analyzed_files"] += 1
                lexical_by_line = {}
                for lexical_finding in findings[file_findings_start:]:
                    lexical_by_line.setdefault(lexical_finding["line"], []).append(lexical_finding)
                for observation in observations:
                    if time.monotonic() >= deadline:
                        return halt("collection-timeout", relative, file_in_progress=True)
                    if observation["rule"] == "crypto-api-review":
                        analysis["unresolved_calls"] += 1
                    overlaps = [
                        previous for previous in lexical_by_line.get(observation["line"], ())
                        if previous["column"] < observation["end_column"]
                        and observation["column"] < previous["end_column"]
                        and previous["rule"] in ("weak-hash", "legacy-tls", "classical-signature", "classical-key-exchange")
                    ]
                    recommendation = (
                        "A recognized Python crypto API has an unresolved algorithm or configuration. "
                        "Trace its inputs, actual library identity, callers and runtime behavior; no vulnerable algorithm is established."
                        if observation["rule"] == "crypto-api-review" else
                        next(rule[3] for rule in RULES if rule[0] == observation["rule"])
                    )
                    if overlaps:
                        previous = overlaps[0]
                        previous.update({"analysis": observation["analysis"], "status": observation["status"],
                                         "rule": observation["rule"], "severity": observation["severity"],
                                         "recommendation": recommendation})
                        lexical_by_line[observation["line"]].remove(previous)
                        for duplicate in overlaps[1:]:
                            findings.remove(duplicate)
                            lexical_by_line[observation["line"]].remove(duplicate)
                    else:
                        if len(findings) >= max_findings:
                            return halt("finding-limit-reached", relative, file_in_progress=True)
                        findings.append({"source": "repository", "repository_root": str(root), "file": str(relative),
                                         **observation, "recommendation": recommendation})
                if reason in ("collection-timeout", "finding-limit-reached"):
                    return halt(reason, relative, file_in_progress=True)
                if time.monotonic() >= deadline:
                    return halt("collection-timeout", relative, file_in_progress=True)
            findings.coverage["scanned"] += 1
    return finish()


def finding_risk(f):
    rule = f.get("rule")
    risks = {
        "private-key-file": "If this is a real private key, unauthorized parties may impersonate a service or decrypt protected data, depending on how the key is used.",
        "classical-key-exchange": "If used for protecting long-lived sensitive traffic, recorded ciphertext may be exposed to future decryption; the match may also be unrelated or test-only.",
        "classical-signature": "Confirmed classical signature use will need a migration plan for future forgery resistance; this token alone does not establish use or a vulnerability.",
        "legacy-tls": "Older protocol settings may permit weaker connections or prevent modern cryptographic negotiation, subject to service and client behavior.",
        "weak-hash": "Security-sensitive use may enable forgery or collision attacks; impact depends on whether the hash protects signatures, passwords, integrity, or only checksums.",
        "crypto-api-review": "A known cryptographic API was referenced, but its algorithm or configuration could not be resolved statically. Actual use and exposure remain unknown.",
        "obsolete-pqc-draft": "A pre-standard algorithm or encoding may lack interoperability or current security assurance; the pattern may also be a harmless reference.",
        "keyvault-key-inventory-gap": "Uninspected key algorithms and dependent services leave cryptographic exposure and migration scope unknown.",
        "sql-server-tls-floor": "The configured TLS floor does not show the negotiated key exchange, so harvest-now-decrypt-later exposure and PQC readiness remain unverified.",
        "apim-legacy-tls-flags": "These flags do not show TLS 1.3, PQ key exchange, client compatibility, or the effective gateway-to-backend handshake.",
        "frontdoor-domain-review": "Edge key exchange and the separate origin connection may differ; configuration inventory alone cannot establish protection for either path.",
    }
    return risks.get(rule, "Cryptographic behavior is not established by this inventory; the affected service or code path needs direct review.")


def _ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def write_text_atomic(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            if os.name != "nt":
                os.fchmod(stream.fileno(), 0o600)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _remediation_identity(f, provider, resource_type):
    parts = str(f.get("resource_id", "")).strip("/").split("/")
    if (not str(f.get("resource_id", "")).startswith("/")
            or len(parts) != 8 or parts[0].lower() != "subscriptions"
            or not re.fullmatch(UUID_PATTERN, parts[1])
            or parts[2].lower() != "resourcegroups" or not parts[3]
            or parts[4].lower() != "providers" or parts[5].lower() != provider.lower()
            or parts[6].lower() != resource_type.lower() or not parts[7]
            or str(f.get("subscription_id", "")).lower() != parts[1].lower()):
        return None
    return parts[1], parts[3], parts[7]


def remediation_scripts(f, script_dir, stem):
    """Write paired opt-in scripts only for bounded, reversible Azure settings."""
    if not re.fullmatch(r"finding-(?:\d+-[0-9a-f]{10}|[0-9a-f]{24})", str(stem)):
        return None
    resource_id = str(f.get("resource_id", ""))
    sql_identity = _remediation_identity(f, "Microsoft.Sql", "servers")
    apim_identity = _remediation_identity(f, "Microsoft.ApiManagement", "service")
    identity = sql_identity if f.get("rule") == "sql-server-tls-floor" else apim_identity
    if not identity:
        return None
    script_dir = Path(script_dir)
    subscription, group, name = identity
    shared = f"""[CmdletBinding()]
param([switch]$Apply, [switch]$ExclusiveAccessConfirmed)
$ErrorActionPreference = 'Stop'
Write-Warning 'EXPERIMENTAL remediation artifact: outside the production read-only inventory profile. Review and test before use.'
$SubscriptionId = {_ps_quote(subscription)}
$ResourceName = {_ps_quote(name)}
$ResourceGroup = {_ps_quote(group)}
$StatePath = Join-Path $PSScriptRoot '{stem}.state.json'
function Invoke-AzJson([string[]]$AzArgs) {{
    $PSNativeCommandUseErrorActionPreference = $false
    $errorFile = [IO.Path]::GetTempFileName()
    try {{
        $output = & az @AzArgs 2>$errorFile
        $code = $LASTEXITCODE
        if ($code -ne 0) {{
            $detail = [IO.File]::ReadAllText($errorFile)
            $safeCode = [regex]::Match($detail, '\\bERROR:\\s*\\(([A-Za-z][A-Za-z0-9.]{{0,79}})\\)').Groups[1].Value
            throw "Azure CLI failed (exit $code; service code: $safeCode). Raw response omitted to avoid disclosing secrets. No success is assumed."
        }}
        if ($output) {{
            try {{ return ($output -join "`n") | ConvertFrom-Json -AsHashtable }}
            catch {{ throw 'Azure CLI returned invalid JSON; raw response omitted.' }}
        }}
        return $null
    }} finally {{ Remove-Item -LiteralPath $errorFile -ErrorAction SilentlyContinue }}
}}
function Save-State([hashtable]$State) {{
    $bytes = [Text.Encoding]::UTF8.GetBytes(($State | ConvertTo-Json -Depth 50))
    $file = [IO.File]::Open($StatePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {{ $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) }} finally {{ $file.Dispose() }}
}}
function Read-State {{
    try {{ return Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json -AsHashtable }}
    catch {{ throw 'Rollback state is unreadable or invalid JSON; no change made.' }}
}}
function Assert-Identity($Resource, [string]$ExpectedId) {{
    if ($Resource -isnot [System.Collections.IDictionary] -or $Resource.id -isnot [string] -or $Resource.id -ine $ExpectedId) {{
        throw 'Azure resource identity missing or mismatched; no success is assumed.'
    }}
}}
function Assert-State($State, [string]$ExpectedId, [string]$Kind) {{
    if ($State -isnot [System.Collections.IDictionary] -or $State.Count -ne 5 -or
        ($State.schemaVersion -isnot [int] -and $State.schemaVersion -isnot [long]) -or
        $State.schemaVersion -ne 1 -or $State.kind -isnot [string] -or $State.kind -cne $Kind -or
        $State.resourceId -isnot [string] -or $State.resourceId -ine $ExpectedId -or
        -not $State.Contains('original') -or -not $State.Contains('applied')) {{
        throw 'Invalid rollback state structure or resource identity.'
    }}
}}
function Confirm-Apply([string]$Prompt) {{
    if (-not $Apply) {{ Write-Host 'Dry run only. Re-run with -Apply to continue.'; return $false }}
    $answer = Read-Host $Prompt
    if ($answer -cne "APPLY $ResourceName") {{ throw 'Confirmation did not match; no change made.' }}
    return $true
}}
"""
    if f.get("rule") == "sql-server-tls-floor" and str((f.get("evidence") or {}).get("minimalTlsVersion")) in ("1.0", "1.1"):
        if any((script_dir / name).exists() for name in ("remediate.ps1", "undo.ps1", f"{stem}.state.json")):
            raise FileExistsError("Refusing to overwrite existing remediation artifacts or rollback state")
        old = str(f["evidence"]["minimalTlsVersion"])
        risk = "Clients limited to TLS 1.0 or 1.1 may fail to connect after the change. Test application drivers and integrations first. This raises the TLS floor to 1.2; it does not enable PQ key exchange."
        fix = shared + f"""$ServerId = {_ps_quote(resource_id)}
$ObservedVersion = {_ps_quote(old)}
$risk = {_ps_quote(risk)}
Write-Output "Target: $ServerId"
Write-Output "Risk: $risk"
Write-Output "Change: minimalTlsVersion $ObservedVersion -> 1.2"
if (-not (Confirm-Apply "Type APPLY $ResourceName to set Azure SQL minimum TLS to 1.2")) {{ exit 0 }}
$account = Invoke-AzJson @('account','show','--output','json')
if ($account.id -ne $SubscriptionId) {{ throw 'Select the scanned subscription with az account set before applying.' }}
$current = Invoke-AzJson @('sql','server','show','--name',$ResourceName,'--resource-group',$ResourceGroup,'--subscription',$SubscriptionId,'--output','json')
Assert-Identity $current $ServerId
if ($current.minimalTlsVersion -isnot [string] -or $current.minimalTlsVersion -cne $ObservedVersion) {{ throw 'The resource changed since the scan; re-scan and review before applying.' }}
if (Test-Path $StatePath) {{ throw "State file already exists: $StatePath. Preserve it; do not overwrite rollback state." }}
Save-State @{{ schemaVersion = 1; kind = 'sql'; resourceId = $ServerId; original = $ObservedVersion; applied = '1.2' }}
$null = Invoke-AzJson @('sql','server','update','--name',$ResourceName,'--resource-group',$ResourceGroup,'--subscription',$SubscriptionId,'--set','minimalTlsVersion=1.2','--output','json')
$verified = Invoke-AzJson @('sql','server','show','--name',$ResourceName,'--resource-group',$ResourceGroup,'--subscription',$SubscriptionId,'--output','json')
Assert-Identity $verified $ServerId
if ($verified.minimalTlsVersion -isnot [string] -or $verified.minimalTlsVersion -cne '1.2') {{ throw "TLS floor verification failed. Preserve rollback state: $StatePath" }}
Write-Output "TLS floor verified at 1.2. Test application connectivity separately. Rollback state: $StatePath"
"""
        undo = shared + f"""if (-not (Test-Path -LiteralPath $StatePath)) {{ throw "Rollback state not found: $StatePath" }}
$state = Read-State
Assert-State $state {_ps_quote(resource_id)} 'sql'
if ($state.original -isnot [string] -or $state.applied -isnot [string] -or
    $state.original -cne {_ps_quote(old)} -or $state.applied -cne '1.2') {{ throw 'Invalid SQL rollback values.' }}
Write-Output "Undo target: $($state.resourceId)"
Write-Output "Restore minimalTlsVersion: $($state.original)"
Write-Output 'Risk: restoring a TLS 1.0/1.1 floor can re-enable weak protocol connections.'
if (-not (Confirm-Apply "Type APPLY $ResourceName to restore the previous TLS floor")) {{ exit 0 }}
$account = Invoke-AzJson @('account','show','--output','json')
if ($account.id -ne $SubscriptionId) {{ throw 'Select the scanned subscription with az account set before undo.' }}
$current = Invoke-AzJson @('sql','server','show','--name',$ResourceName,'--resource-group',$ResourceGroup,'--subscription',$SubscriptionId,'--output','json')
Assert-Identity $current {_ps_quote(resource_id)}
if ($current.minimalTlsVersion -isnot [string] -or $current.minimalTlsVersion -cne $state.applied) {{ throw 'Current value differs from the value set by this script; refusing to overwrite drift.' }}
$null = Invoke-AzJson @('sql','server','update','--name',$ResourceName,'--resource-group',$ResourceGroup,'--subscription',$SubscriptionId,'--set',"minimalTlsVersion=$($state.original)",'--output','json')
$verified = Invoke-AzJson @('sql','server','show','--name',$ResourceName,'--resource-group',$ResourceGroup,'--subscription',$SubscriptionId,'--output','json')
Assert-Identity $verified {_ps_quote(resource_id)}
if ($verified.minimalTlsVersion -isnot [string] -or $verified.minimalTlsVersion -cne $state.original) {{ throw 'Undo verification failed; preserve rollback state.' }}
Write-Output 'Restored TLS floor verified. Test client connectivity separately.'
"""
        script_dir.mkdir(parents=True, exist_ok=True)
        write_text_atomic(script_dir / "remediate.ps1", fix)
        write_text_atomic(script_dir / "undo.ps1", undo)
        return {"remediate": f"scripts/{stem}/remediate.ps1", "undo": f"scripts/{stem}/undo.ps1", "possible_risk": risk}

    if f.get("rule") == "apim-legacy-tls-flags" and f.get("status") == "legacy-flags-enabled":
        observed = f.get("evidence") or {}
        if any(not isinstance(value, str) or value.lower() not in ("true", "false") for value in observed.values()):
            return None
        targets = {k: v for k, v in observed.items() if k in APIM_FLAGS and isinstance(v, str) and v.lower() == "true"}
        if not targets:
            return None
        if any((script_dir / name).exists() for name in ("remediate.ps1", "undo.ps1", f"{stem}.state.json")):
            raise FileExistsError("Refusing to overwrite existing remediation artifacts or rollback state")
        encoded_targets = json.dumps(targets).replace("'", "''")
        risk = "Clients or backend services that only support the disabled legacy TLS/SSL protocols may stop connecting. APIM changes can take 15–45 minutes or longer; Developer tier instances can experience downtime. The service update API does not document If-Match protection: full-map updates have a concurrent-write race. Coordinate exclusive access, including disabling other writers, throughout apply/undo. Drift checks are not atomic. Validate every gateway and backend path before applying."
        api_url = f"https://management.azure.com{quote(resource_id, safe='/')}?api-version=2024-05-01"
        apim_shared = shared + f"""$ResourceId = {_ps_quote(resource_id)}
$Url = {_ps_quote(api_url)}
$ExpectedEnabled = '{encoded_targets}' | ConvertFrom-Json -AsHashtable
function Assert-Map($Map) {{
    if ($Map -isnot [System.Collections.IDictionary]) {{ throw 'Missing or invalid custom properties map.' }}
    foreach ($key in $Map.Keys) {{
        if ($key -isnot [string] -or $Map[$key] -isnot [string]) {{ throw 'Custom properties must be strings.' }}
    }}
}}
function Assert-SameMap($Actual, $Expected) {{
    Assert-Map $Actual
    Assert-Map $Expected
    if ($Actual.Count -ne $Expected.Count) {{ throw 'Custom properties drifted; refusing to overwrite later changes.' }}
    foreach ($key in $Expected.Keys) {{
        if (-not $Actual.Contains($key) -or $Actual[$key] -cne $Expected[$key]) {{ throw 'Custom properties drifted; refusing to overwrite later changes.' }}
    }}
}}
function Get-Service {{
    $service = Invoke-AzJson @('rest','--method','get','--url',$Url,'--output','json')
    Assert-Identity $service $ResourceId
    if ($service.properties.provisioningState -cne 'Succeeded') {{
        throw 'APIM is not in Succeeded state; wait for its current operation and re-run.'
    }}
    Assert-Map $service.properties.customProperties
    return $service
}}
function Confirm-Exclusive {{
    if (-not $ExclusiveAccessConfirmed) {{ throw 'APIM requires -ExclusiveAccessConfirmed after coordinating exclusive access. Read/check/write is not atomic.' }}
}}
function Wait-Properties($Expected) {{
    for ($attempt = 0; $attempt -lt 120; $attempt++) {{
        $service = Invoke-AzJson @('rest','--method','get','--url',$Url,'--output','json')
        Assert-Identity $service $ResourceId
        $status = $service.properties.provisioningState
        if ($status -in @('Failed','Canceled')) {{ throw 'APIM provisioning failed; preserve rollback state and inspect the operation.' }}
        if ($status -ceq 'Succeeded') {{
            Assert-SameMap $service.properties.customProperties $Expected
            Write-Output 'APIM provisioning and intended properties verified. Test handshakes separately.'
            return
        }}
        if ($status -notin @('Updating','Activating','Creating','Accepted','InProgress')) {{ throw 'Unknown APIM provisioning state; no success is assumed.' }}
        Start-Sleep -Seconds 30
    }}
    throw 'APIM verification timed out after 60 minutes; outcome is unconfirmed. Preserve rollback state and inspect before retrying.'
}}
function Set-Properties($Properties) {{
    $bodyFile = [IO.Path]::GetTempFileName()
    try {{
        $body = @{{ properties = @{{ customProperties = $Properties }} }} | ConvertTo-Json -Depth 50 -Compress
        [IO.File]::WriteAllText($bodyFile, $body)
        $null = Invoke-AzJson @('rest','--method','patch','--url',$Url,'--body',"@$bodyFile",'--output','json')
    }} finally {{ Remove-Item -LiteralPath $bodyFile -ErrorAction SilentlyContinue }}
}}
"""
        fix = apim_shared + f"""
$Risk = {_ps_quote(risk)}
Write-Output "Target: $ResourceId"
Write-Output "Risk: $Risk"
Write-Output "Change: disable only observed enabled legacy protocol flags; preserve other custom properties."
if (-not (Confirm-Apply "Type APPLY $ResourceName to disable the listed legacy protocols")) {{ exit 0 }}
Confirm-Exclusive
$account = Invoke-AzJson @('account','show','--output','json')
if ($account.id -ne $SubscriptionId) {{ throw 'Select the scanned subscription with az account set before applying.' }}
$service = Get-Service
$properties = $service.properties.customProperties
foreach ($key in $ExpectedEnabled.Keys) {{ if ([string]$properties[$key] -ne [string]$ExpectedEnabled[$key]) {{ throw "Observed setting drifted: $key. Re-scan before applying." }} }}
if (Test-Path $StatePath) {{ throw "State file already exists: $StatePath. Preserve it; do not overwrite rollback state." }}
$appliedProperties = @{{}}
if ($properties) {{ foreach ($key in $properties.Keys) {{ $appliedProperties[$key] = $properties[$key] }} }}
foreach ($key in $ExpectedEnabled.Keys) {{ $appliedProperties[$key] = 'False' }}
Save-State @{{ schemaVersion = 1; kind = 'apim'; resourceId = $ResourceId; original = $properties; applied = $appliedProperties }}
$latest = Get-Service
Assert-SameMap $latest.properties.customProperties $properties
Set-Properties $appliedProperties
Wait-Properties $appliedProperties
"""
        undo = apim_shared + """if (-not (Test-Path -LiteralPath $StatePath)) { throw "Rollback state not found: $StatePath" }
$state = Read-State
Assert-State $state $ResourceId 'apim'
Assert-Map $state.original
Assert-Map $state.applied
if ($state.original.Count -ne $state.applied.Count) { throw 'Invalid rollback map sizes.' }
foreach ($key in $ExpectedEnabled.Keys) {
    if ($state.original[$key] -cne $ExpectedEnabled[$key] -or $state.applied[$key] -cne 'False') { throw 'Invalid rollback protocol values.' }
}
foreach ($key in $state.original.Keys) {
    if (-not $state.applied.Contains($key) -or
        (-not $ExpectedEnabled.Contains($key) -and $state.original[$key] -cne $state.applied[$key])) {
        throw 'Rollback state changes unrelated custom properties.'
    }
}
Write-Output "Undo target: $ResourceId"
Write-Output 'Risk: restoring legacy protocols can allow weaker connections and may reintroduce exposure.'
Write-Output 'Concurrent-write race: coordinate exclusive access throughout undo; checks are not atomic.'
if (-not (Confirm-Apply "Type APPLY $ResourceName to restore the prior APIM protocol settings")) { exit 0 }
Confirm-Exclusive
$account = Invoke-AzJson @('account','show','--output','json')
if ($account.id -ne $SubscriptionId) { throw 'Select the scanned subscription with az account set before undo.' }
$service = Get-Service
$current = $service.properties.customProperties
Assert-SameMap $current $state.applied
$latest = Get-Service
Assert-SameMap $latest.properties.customProperties $current
Set-Properties $state.original
Wait-Properties $state.original
"""
        script_dir.mkdir(parents=True, exist_ok=True)
        write_text_atomic(script_dir / "remediate.ps1", fix)
        write_text_atomic(script_dir / "undo.ps1", undo)
        return {"remediate": f"scripts/{stem}/remediate.ps1", "undo": f"scripts/{stem}/undo.ps1", "possible_risk": risk}
    return None


def finding_id(finding):
    identity = {key: finding.get(key) for key in (
        "source", "repository_root", "file", "line", "column", "rule", "evidence")}
    if finding.get("source") == "azure":
        identity = {"source": "azure", "resource_id": str(finding.get("resource_id", "")).lower(), "rule": finding.get("rule")}
    return "finding-" + hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:24]


def finding_metadata(finding):
    category, purpose = {
        "private-key-file": ("credential-hygiene", "private-key-material"),
        "classical-key-exchange": ("classical-quantum-exposure", "public-key-purpose-unconfirmed"),
        "classical-signature": ("classical-quantum-exposure", "signature"),
        "legacy-tls": ("protocol-hygiene", "transport-protocol"),
        "weak-hash": ("hash-hygiene", "hash-purpose-unconfirmed"),
        "crypto-api-review": ("inventory-gap", "crypto-purpose-unconfirmed"),
        "obsolete-pqc-draft": ("migration-interoperability", "pqc-draft-reference"),
        "sql-server-tls-floor": ("protocol-hygiene", "transport-protocol-floor"),
        "apim-legacy-tls-flags": ("protocol-hygiene", "transport-protocol-flags"),
    }.get(finding["rule"], ("inventory-gap", "service-crypto-review"))
    token = str(finding.get("evidence", ""))
    algorithm = None
    if category in ("hash-hygiene", "migration-interoperability"):
        algorithm = token.upper().replace("SHA-1", "SHA1")
    if category == "classical-quantum-exposure":
        upper = token.upper()
        if any(part in upper for part in ("ECDSA", "ES256", "ES384", "ES512")):
            algorithm = "ECDSA"
        elif "25519" in upper:
            algorithm = "Ed25519" if "ED" in upper else "X25519"
        elif "448" in upper:
            algorithm = "Ed448" if "ED" in upper else "X448"
        elif any(part in upper for part in ("RSA", "RS256", "RS384", "RS512")):
            algorithm = "RSA"
        elif upper.startswith(("ECDH", "ECDIFFIE")):
            algorithm = "ECDH"
        elif upper.startswith(("EC", "SECP", "EVP_PKEY_EC")):
            algorithm = "elliptic-curve"
        else:
            algorithm = token.upper()
        if token.lower() == "ec.generate_private_key":
            purpose = "public-key-purpose-unconfirmed"
        elif algorithm in ("ECDH", "X25519", "X448", "DH"):
            purpose = "key-agreement-reference"
        elif algorithm == "DSA":
            purpose = "signature"
    syntax = observation_metadata(finding.get("analysis"))
    if syntax and syntax[0] == finding["rule"] and finding["source"] == "repository":
        _, algorithm, purpose = syntax
    return {
        "category": category, "crypto_purpose": purpose, "algorithm": algorithm,
        "confidence": ("syntax-resolved-api" if syntax and syntax[0] == finding["rule"] else "heuristic-reference") if finding["source"] == "repository" else (
            "unknown" if finding["status"] in ("tls-settings-unknown", "inventory-only", "not-exposed-by-inventory") else "observed-configuration"),
        "planning": {
            "owner": "unknown", "triage": "unreviewed",
            "data_protection_lifetime": "unknown",
            "dependency_and_client_compatibility": "unknown",
        },
    }


def _file_digest(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _markdown_text(value):
    value = html.escape(str(value)).replace("\r", " ").replace("\n", " ")
    return re.sub(r"([\\`*_\[\]{}()#!|])", r"\\\1", value)


def _reference_url(value):
    if not isinstance(value, str) or re.search(r"[\s<>\"']", value):
        return None
    parsed = urlsplit(value)
    if parsed.scheme != "https" or parsed.netloc != "learn.microsoft.com":
        return None
    return value


def write_report(findings, outdir, scope, coverage=None, *, experimental_scripts=False):
    """Serialize writers and publish an integrity manifest only after every artifact succeeds."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    lock = outdir / REPORT_LOCK
    try:
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise RuntimeError("Report directory is locked; another writer or a stale lock requires operator review") from None
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as stream:
            stream.write(str(os.getpid()))
        (outdir / REPORT_MANIFEST).unlink(missing_ok=True)
        report = _write_report(findings, outdir, scope, coverage, experimental_scripts=experimental_scripts)
        artifacts = ["findings.json", "report.md", "report.html"]
        for finding in report["findings"]:
            if finding["scripts"]:
                artifacts.extend(finding["scripts"][key] for key in ("remediate", "undo"))
        manifest = {
            "manifest_version": 1, "schema_version": SCHEMA_VERSION, "run_id": report["run_id"],
            "collection_status": report["collection_status"],
            "files": {name: {"sha256": _file_digest(outdir / name), "bytes": (outdir / name).stat().st_size} for name in artifacts},
        }
        write_text_atomic(outdir / REPORT_MANIFEST, json.dumps(manifest, indent=2) + "\n")
        return report
    finally:
        lock.unlink()


def verify_report(outdir):
    """Check a completed bundle, without executing scripts or following artifact links."""
    outdir = Path(outdir).resolve(strict=True)
    manifest_path = outdir / REPORT_MANIFEST
    if (outdir / REPORT_LOCK).exists():
        raise ValueError("Report is locked or publication was interrupted")
    manifest_info = manifest_path.lstat()
    if (stat.S_ISLNK(manifest_info.st_mode) or getattr(manifest_info, "st_file_attributes", 0) & 0x400
            or not stat.S_ISREG(manifest_info.st_mode) or manifest_info.st_size > 8_000_000):
        raise ValueError("Invalid report manifest file")
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
        manifest = _strict_json(manifest_text)
    except (ValueError, RecursionError):
        raise ValueError("Invalid report manifest JSON") from None
    if (not isinstance(manifest, dict) or type(manifest.get("manifest_version")) is not int
            or manifest["manifest_version"] != 1
            or not re.fullmatch(r"[0-9a-f]{32}", str(manifest.get("run_id", "")))
            or manifest.get("schema_version") not in SUPPORTED_REPORT_SCHEMAS
            or manifest.get("collection_status") not in ("complete", "partial", "failed", "unknown")
            or not isinstance(manifest.get("files"), dict)
            or not 3 <= len(manifest["files"]) <= 4 * DEFAULT_MAX_FINDINGS + 3
            or not {"findings.json", "report.md", "report.html"} <= manifest["files"].keys()):
        raise ValueError("Invalid report manifest structure")
    total_bytes = 0
    for name, metadata in manifest["files"].items():
        if name not in ("findings.json", "report.md", "report.html") and not re.fullmatch(
                rf"scripts/{manifest['run_id']}/finding-[0-9a-f]{{24}}/(?:remediate|undo)\.ps1", name):
            raise ValueError("Invalid artifact path in report manifest")
        if (not isinstance(metadata, dict) or set(metadata) != {"sha256", "bytes"}
                or not re.fullmatch(r"[0-9a-f]{64}", str(metadata.get("sha256", "")))
                or type(metadata.get("bytes")) is not int or metadata["bytes"] < 0):
            raise ValueError("Invalid artifact metadata")
        total_bytes += metadata["bytes"]
        if total_bytes > MAX_VERIFY_BYTES:
            raise ValueError("Report bundle exceeds verification byte limit")
        artifact = outdir.joinpath(*name.split("/"))
        current = outdir
        for part in name.split("/"):
            current = current / part
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("Report artifacts must not be links or reparse points")
        if (not artifact.is_file() or artifact.stat().st_size != metadata["bytes"]
                or _file_digest(artifact) != metadata["sha256"]):
            raise ValueError("Report artifact integrity check failed")
    if (outdir / REPORT_LOCK).exists() or manifest_path.read_text(encoding="utf-8") != manifest_text:
        raise ValueError("Report changed during verification")
    return manifest


def _html_report(report):
    esc = lambda value: html.escape(str(value), quote=True)
    findings, summary = report["findings"], report["summary"]
    pretty = lambda value: str(value).replace("-", " ").replace("_", " ")
    counts = {level: summary["by_severity"].get(level, 0) for level in SEVERITIES}
    largest = max(counts.values(), default=0)
    severity_chart = "".join(
        f"<button class='bar-filter severity-{level}' type='button' data-severity='{level}' aria-pressed='false' "
        f"aria-label='Filter by {level}: {counts[level]} findings'><span class='severity-name'><i></i>{level.title()}</span>"
        f"<b>{counts[level]}</b><span class='track'><span style='width:{counts[level] * 100 / largest if largest else 0:.1f}%'></span></span></button>"
        for level in SEVERITIES
    )

    def breakdown(field, title):
        values = summary[field]
        rows = "".join(
            f"<div class='mix-row'><div><span>{esc(pretty(name))}</span><b>{count}</b></div>"
            f"<span class='mix-track'><span style='width:{count * 100 / len(findings) if findings else 0:.1f}%'></span></span></div>"
            for name, count in values.items()
        )
        return f"<div class='breakdown'><h3>{esc(title)}</h3>{rows or '<p class=muted>No observations to summarize.</p>'}</div>"

    coverage_cards = []
    for source in report["coverage"]:
        status = source.get("status", "unknown")
        counters = "".join(
            f"<div><dt>{label}</dt><dd>{esc(source.get(key, 'unknown'))}</dd></div>"
            for key, label in (("discovered", "Discovered"), ("scanned", "Scanned"),
                               ("excluded", "Excluded"), ("failed", "Failed"))
        )
        reasons = "".join(
            f"<li>{esc(pretty(reason))}: <b>{esc(count)}</b></li>"
            for reason, count in sorted(source.get("reasons", {}).items())
        )
        notes = f"<ul class='collection-notes' aria-label='Collection reasons'>{reasons}</ul>" if reasons else ""
        if source.get("analysis"):
            python = source["analysis"]["python_ast"]
            notes += (
                f"<p class='panel-intro'>Python AST analysis: <strong>{esc(python['status'])}</strong>; "
                f"{esc(python['analyzed_files'])} analyzed, {esc(python['fallback_files'])} lexical fallback, "
                f"{esc(python['unresolved_calls'])} unresolved API calls. Other languages: lexical patterns only.</p>"
                "<ul class='collection-notes' aria-label='Python analysis reasons'>"
                + "".join(f"<li>{esc(pretty(reason))}: <b>{esc(count)}</b></li>"
                          for reason, count in sorted(python["reasons"].items()))
                + "</ul>"
            )
        coverage_cards.append(
            f"<article class='source-card'><div class='source-heading'><h3>{esc(pretty(source['source']))}</h3>"
            f"<span class='collection-badge status-{esc(status)}'>{esc(status)}</span></div>"
            f"<code class='source-target'>{esc(source['target'])}</code><dl class='coverage-counts'>{counters}</dl>{notes}"
            f"<details><summary>Collection detail &amp; diagnostics</summary><pre>{esc(json.dumps(source, indent=2))}</pre></details></article>"
        )
    coverage_html = "".join(coverage_cards) or (
        "<div class='empty-coverage'><h3>Coverage not supplied</h3>"
        "<p>Collection is unknown. Finding counts cannot establish what was inspected or missed.</p></div>"
    )
    scope_html = "".join(f"<li><code>{esc(value)}</code></li>" for value in report["scope"])
    titles = {
        "classical-key-exchange": "Classical public-key reference",
        "classical-signature": "Classical signature reference",
        "legacy-tls": "Legacy TLS reference",
        "weak-hash": "Hash purpose needs review",
        "crypto-api-review": "Cryptographic API needs review",
        "private-key-file": "Possible private-key material",
        "obsolete-pqc-draft": "PQC draft interoperability review",
        "sql-server-tls-floor": "SQL server TLS floor",
        "apim-legacy-tls-flags": "API Management protocol settings",
        "frontdoor-domain-review": "Front Door key exchange review",
        "keyvault-key-inventory-gap": "Key Vault inventory gap",
        "service-crypto-review": "Service cryptography review",
    }

    def playbook(plan):
        blocks = []
        for field, title in (("prerequisites", "Before you start"), ("steps", "Proposed path"),
                             ("validation", "Validate the outcome"), ("rollback", "Rollback considerations"),
                             ("blockers", "Resolve before deployment")):
            tag = "ol" if field == "steps" else "ul"
            items = "".join(f"<li>{esc(value)}</li>" for value in plan[field])
            blocks.append(f"<section><h5>{title}</h5><{tag}>{items}</{tag}></section>")
        if plan["helper_commands"]:
            commands = "\n".join(plan["helper_commands"])
            blocks.append(f"<section><h5>Helper commands &middot; dry-run first</h5><pre>{esc(commands)}</pre></section>")
        references = "".join(f"<li><a rel='noreferrer' href='{esc(url)}'>{esc(url)}</a></li>" for url in plan["references"])
        return (
            f"<h4 class='playbook-title'>{esc(plan['title'])}</h4>"
            f"<p class='playbook-note'>Candidate only &middot; no automatic migration &middot; owner validation required.<br>"
            f"Path: <code>{esc(plan['path_id'])}</code> &middot; {esc(pretty(plan['kind']))} &middot; documentation checked {esc(plan['documentation_checked'])}</p>"
            f"<div class='playbook-grid'>{''.join(blocks)}</div><h5>First-party references</h5><ul class='references'>{references}</ul>"
        )

    cards = []
    for finding in findings:
        severity = finding["severity"] if finding["severity"] in SEVERITIES else "unknown"
        subject = finding.get("resource_id") or f"{finding.get('file', '')}:{finding.get('line', '')}:{finding.get('column', '')}"
        search = " ".join(str(finding.get(key, "")) for key in (
            "rule", "source", "status", "category", "crypto_purpose", "algorithm", "evidence")) + " " + subject
        if finding["confidence"] == "syntax-resolved-api":
            search += " " + finding["analysis"]["api"]
        planning = "".join(
            f"<div><dt>{esc(pretty(key))}</dt><dd>{esc(value)}</dd></div>"
            for key, value in finding["planning"].items()
        )
        automation = f"<p class='automation-note'>{esc(finding.get('automation_note', ''))}</p>"
        if finding["scripts"]:
            automation = (
                f"<div class='script-warning'><strong>Experimental scripts &middot; not a PQC migration</strong>"
                f"<p>{esc(finding['scripts']['possible_risk'])}</p>"
                f"<a href='{esc(finding['scripts']['remediate'])}'>Remediation script (dry-run by default)</a>"
                f" &middot; <a href='{esc(finding['scripts']['undo'])}'>Undo script</a></div>"
            )
        reference = (
            f"<a rel='noreferrer' href='{esc(finding['reference'])}'>Reference guidance &rarr;</a>"
            if finding.get("reference") else ""
        )
        syntax = (
            f"<p class='muted'>Python AST API: <code>{esc(finding['analysis']['api'])}</code>"
            " &middot; syntax observation, not confirmed execution.</p>"
            if finding["confidence"] == "syntax-resolved-api" else ""
        )
        cards.append(
            f"<article class='finding severity-{severity}' id='{esc(finding['id'])}' "
            f"data-severity='{severity}' data-source='{esc(finding['source'])}' data-category='{esc(finding['category'])}' data-search='{esc(search.lower())}'>"
            f"<div class='finding-top'><div class='finding-tags'><span class='badge severity-{severity}'>{esc(severity)}</span>"
            f"<span class='source-tag'>{esc(finding['source'])}</span>"
            f"<span class='algorithm-tag'>{esc(finding['algorithm'] or 'algorithm unknown')}</span></div>"
            f"<a class='permalink' href='#{esc(finding['id'])}' aria-label='Link to finding {esc(finding['id'])}'>#{esc(finding['id'][-8:])}</a></div>"
            f"<h3>{esc(titles.get(finding['rule'], pretty(finding['rule'])))}</h3>"
            f"<p class='finding-subject'><code>{esc(subject)}</code></p>"
            f"<div class='finding-meta'><span>{esc(pretty(finding['category']))}</span>"
            f"<span>{esc(pretty(finding['crypto_purpose']))}</span><span>{esc(pretty(finding['confidence']))}</span>"
            f"<span>{esc(pretty(finding['status']))}</span></div>{syntax}"
            f"<div class='finding-brief'><section><h4>Risk context</h4><p>{esc(finding['risk'])}</p></section>"
            f"<section><h4>Remediation guidance</h4><p>{esc(finding['recommendation'])}</p></section></div>{automation}"
            f"<div class='finding-details'><details><summary>Minimized evidence</summary><pre>{esc(json.dumps(finding.get('evidence'), ensure_ascii=False, indent=2))}</pre></details>"
            f"<details><summary>Owner &amp; migration planning</summary><dl class='planning-fields'>{planning}</dl></details>"
            f"<details class='migration-playbook'><summary>Candidate migration playbook <span>Explore the path &rarr;</span></summary>"
            f"{playbook(finding['migration_plan'])}</details></div>"
            f"<footer class='finding-footer'><code>{esc(finding['rule'])}</code>{reference}</footer></article>"
        )
    source_options = "".join(f"<option value='{esc(source)}'>{esc(pretty(source).title())}</option>" for source in sorted({f["source"] for f in findings}))
    category_options = "".join(f"<option value='{esc(category)}'>{esc(pretty(category).title())}</option>" for category in summary["by_category"])
    steps = [re.sub(r"^\d+\.\s*", "", step) for step in report["prioritized_next_steps"]]
    next_steps = "".join(f"<li><span>{number}</span><p>{esc(step)}</p></li>" for number, step in enumerate(steps, 1))
    limitations = "".join(f"<li>{esc(value)}</li>" for value in report["limitations"])
    scanned = (
        sum(c["scanned"] for c in report["coverage"])
        if report["coverage"] and all(type(c.get("scanned")) is int for c in report["coverage"]) else None
    )
    paths = len({finding["migration_plan"]["path_id"] for finding in findings})
    metrics = "".join(
        f"<article class='metric'><span>{label}</span><strong>{value}</strong><small>{caption}</small></article>"
        for label, value, caption in (
            ("Observations", len(findings), "Candidates to investigate, not confirmed vulnerabilities"),
            ("High / critical", counts["high"] + counts["critical"], "Triage priority, not an exposure score"),
            ("Items scanned", scanned if scanned is not None else "&mdash;", "Within the declared collection policy" if scanned is not None else "Coverage accounting not available"),
            ("Candidate pathways", paths, "Owner validation required before deployment"),
        )
    )
    style = """
:root{color-scheme:light;--page:#f2f5fa;--panel:#fff;--soft:#f6f8fc;--ink:#17243b;--muted:#5d6b82;--line:#dce4ef;--accent:#365fca;--shadow:0 6px 26px #162b4c08;--hero:#111e36}
:root[data-theme=dark]{color-scheme:dark;--page:#101724;--panel:#182233;--soft:#1e2b3f;--ink:#edf2fc;--muted:#b0bfd5;--line:#324157;--accent:#9ab8ff;--shadow:0 8px 26px #0002;--hero:#101c32}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:100px}body{margin:0;background:var(--page);color:var(--ink);font:15px/1.6 'Segoe UI Variable','Segoe UI',system-ui,sans-serif}
a{color:var(--accent);text-underline-offset:3px}button,input,select{font:inherit}button,select{cursor:pointer}button:focus-visible,a:focus-visible,summary:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid var(--accent);outline-offset:4px}
button{color:inherit}h1,h2,h3,h4,h5,p{margin:0}h2{font-size:24px;letter-spacing:-.7px;line-height:1.3}h3{font-size:18px;line-height:1.4}h4,h5{font-size:12px;letter-spacing:.07em;text-transform:uppercase}code{font:12px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--soft);border:1px solid var(--line);border-radius:10px;padding:16px;max-height:360px;overflow:auto;font:12px/1.7 ui-monospace,Consolas,monospace}
[hidden]{display:none!important}.muted{color:var(--muted)}.shell{width:min(1240px,100% - 64px);margin:auto}.skip-link{position:fixed;top:-100px;left:20px;z-index:20;background:var(--panel);padding:12px}.skip-link:focus{top:12px}
.topbar{position:sticky;top:0;z-index:10;background:var(--panel);border-bottom:1px solid var(--line)}.topbar .shell{min-height:72px;display:flex;align-items:center;justify-content:space-between;gap:24px}.brand{display:flex;align-items:center;gap:12px;color:var(--ink);text-decoration:none;font-size:16px;font-weight:750;letter-spacing:-.5px}.brand-mark{display:grid;place-items:center;width:34px;height:34px;border-radius:11px;background:#365fca;color:white;font-size:12px;letter-spacing:1px;box-shadow:0 4px 12px #365fca35}.brand small{font-size:11px;font-weight:500;letter-spacing:.1em;color:var(--muted);border-left:1px solid var(--line);padding-left:12px}
.nav-links{display:flex;align-items:center;gap:24px}.nav-links a{font-size:13px;font-weight:600;color:var(--muted);text-decoration:none}.nav-links a:hover{color:var(--accent)}.button{border:1px solid var(--line);background:var(--panel);border-radius:9px;padding:9px 14px;font-size:12px;font-weight:650;transition:background .15s,transform .15s}.button:hover{background:var(--soft);transform:translateY(-1px)}#theme-toggle[aria-pressed=true]{background:var(--accent);border-color:var(--accent);color:var(--page)}
main{padding:32px 0 56px}.hero{position:relative;overflow:hidden;padding:38px 42px;border-radius:22px;background:radial-gradient(ellipse at 93% 20%,#284b6f 0,transparent 52%),linear-gradient(115deg,var(--hero),#17334e);color:#fff;display:flex;align-items:center;justify-content:space-between;gap:36px}.hero:after{content:'';position:absolute;right:-45px;top:-90px;width:340px;height:340px;border:1px solid #ffffff0f;border-radius:50%;box-shadow:0 0 0 45px #ffffff04,0 0 0 90px #ffffff03;pointer-events:none}
.eyebrow{font-size:10px;letter-spacing:.17em;font-weight:750;text-transform:uppercase;color:#9eb8de;margin-bottom:12px}.hero h1{font-size:44px;line-height:1.12;letter-spacing:-1.8px;font-weight:720}.hero-description{max-width:570px;font-size:14px;color:#c5d5e9;margin-top:16px}.hero-side{min-width:220px;position:relative;z-index:1}.hero-side p{font-size:12px;color:#c5d5e9;margin:12px 0 18px;max-width:235px}.hero-link{display:inline-flex;align-items:center;gap:22px;color:#fff;text-decoration:none;font-size:12px;font-weight:650;border-bottom:1px solid #7494b5;padding-bottom:5px}
.collection-badge{display:inline-flex;align-items:center;gap:7px;padding:5px 10px;border:1px solid var(--line);border-radius:999px;font-size:10px;letter-spacing:.04em;font-weight:750;text-transform:uppercase;background:var(--soft)}.collection-badge:before{content:'';width:6px;height:6px;border-radius:50%;background:#687b96}.hero .collection-badge{color:#d6e8fa;background:#ffffff0b;border-color:#7899ba55}.status-complete:before{background:#40bfa5}.status-partial:before{background:#de9a35}.status-failed:before{background:#e16e6a}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin:20px 0 32px}.metric{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px 22px;box-shadow:var(--shadow)}.metric>span{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.07em;font-weight:650;color:var(--muted)}.metric strong{display:block;font-size:38px;line-height:1.35;letter-spacing:-1.5px;font-weight:720;margin:5px 0}.metric small{display:block;font-size:11px;color:var(--muted);line-height:1.5;max-width:220px}
.section-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:20px;margin-bottom:20px}.section-heading p{font-size:13px;color:var(--muted);margin-top:5px}.section-label{font-size:10px;color:var(--accent);font-weight:750;text-transform:uppercase;letter-spacing:.12em;margin-bottom:7px}.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:26px;box-shadow:var(--shadow);min-width:0}.overview-grid{display:grid;grid-template-columns:1.1fr 1fr;gap:20px;align-items:start}.panel h2{font-size:20px}.panel-intro{font-size:12px;color:var(--muted);margin:7px 0 20px}
.source-card{border:1px solid var(--line);border-radius:12px;padding:17px;margin-top:14px;background:var(--panel)}.source-heading{display:flex;align-items:center;justify-content:space-between;gap:12px}.source-heading h3{text-transform:capitalize;font-size:14px}.source-target{display:block;color:var(--muted);margin:10px 0;font-size:11px}.coverage-counts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:15px 0}.coverage-counts dt{font-size:10px;color:var(--muted)}.coverage-counts dd{margin:3px 0 0;font-size:22px;letter-spacing:-.5px;font-weight:650}.source-card summary{font-size:11px;color:var(--muted)}.source-card pre{margin-bottom:0}.scope-details{border-top:1px solid var(--line);margin-top:20px;padding-top:16px}.scope-details summary{font-size:12px;font-weight:600}.scope-details ul{padding-left:20px}.empty-coverage{background:var(--soft);padding:20px;border-radius:12px}.empty-coverage h3{font-size:15px}.empty-coverage p{color:var(--muted);font-size:13px;margin-top:8px}
.collection-notes{display:flex;flex-wrap:wrap;gap:6px;list-style:none;padding:0;margin:12px 0;font-size:10px;color:var(--muted)}.collection-notes li{background:var(--soft);border:1px solid var(--line);border-radius:5px;padding:2px 6px}.playbook-title{font-size:15px;letter-spacing:0;text-transform:none;margin:8px 0 12px}
.breakdown h3{font-size:11px;color:var(--muted);font-weight:650;text-transform:uppercase;letter-spacing:.06em;margin-bottom:13px}.mix-row{margin-top:13px}.mix-row>div{display:flex;justify-content:space-between;gap:15px;font-size:12px}.mix-row>div span{text-transform:capitalize}.mix-row b{font-size:12px}.mix-track{display:block;height:5px;background:var(--soft);border-radius:8px;margin-top:7px;overflow:hidden}.mix-track span{display:block;background:linear-gradient(90deg,#4265c6,#60a2ba);height:100%;border-radius:8px}.breakdown-small{display:grid;grid-template-columns:1fr 1fr;gap:22px;margin-top:24px;padding-top:22px;border-top:1px solid var(--line)}
.findings-section{margin-top:36px}.chart{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:10px;margin-bottom:18px}.bar-filter{border:1px solid var(--line);border-radius:11px;background:var(--panel);padding:13px 15px;text-align:left;position:relative;min-width:0;transition:border-color .15s,transform .15s}.bar-filter:hover{transform:translateY(-2px);border-color:var(--sev)}.bar-filter[aria-pressed=true]{border-color:var(--sev);outline:2px solid var(--sev);outline-offset:2px;background:var(--tint)}.severity-name{display:flex;align-items:center;gap:6px;font-size:10px;color:var(--muted);font-weight:650;text-transform:uppercase;letter-spacing:.03em}.severity-name i{height:6px;width:6px;background:var(--sev);border-radius:50%;flex:none}.bar-filter b{display:block;font-size:25px;line-height:1.5;font-weight:680;letter-spacing:-.7px}.track{display:block;height:3px;background:var(--soft);border-radius:6px;overflow:hidden}.track span{display:block;height:100%;background:var(--sev)}
.severity-critical{--sev:#a32244;--tint:#fff0f4}.severity-high{--sev:#b63c32;--tint:#fff1ed}.severity-medium{--sev:#92620d;--tint:#fff8e6}.severity-review{--sev:#365fbd;--tint:#edf3ff}.severity-info{--sev:#187462;--tint:#eaf8f3}.severity-unknown{--sev:#5a697d;--tint:#eff2f7}
[data-theme=dark] .severity-critical{--sev:#ff9db7;--tint:#3d2534}[data-theme=dark] .severity-high{--sev:#ffad9e;--tint:#3d2c2d}[data-theme=dark] .severity-medium{--sev:#eac67f;--tint:#393325}[data-theme=dark] .severity-review{--sev:#a7c3ff;--tint:#253452}[data-theme=dark] .severity-info{--sev:#89d7be;--tint:#203c39}[data-theme=dark] .severity-unknown{--sev:#bbc9dd;--tint:#303d50}
.toolbar{display:flex;flex-wrap:wrap;align-items:end;gap:12px;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin:0 0 12px;position:sticky;top:83px;z-index:5;box-shadow:var(--shadow)}.toolbar label{display:block;font-size:10px;text-transform:uppercase;letter-spacing:.06em;font-weight:650;color:var(--muted);margin-bottom:6px}.search-control{flex:1;min-width:190px}.select-control{flex:0 1 190px;min-width:140px}.toolbar input,.toolbar select{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;color:var(--ink);background:var(--soft);font-size:12px;min-height:40px}.toolbar .button{min-height:40px}.filter-caption{display:flex;justify-content:space-between;align-items:center;gap:15px;color:var(--muted);font-size:11px;margin:12px 2px 18px}.filter-caption span:last-child{text-align:right}
.finding{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--sev);border-radius:14px;padding:25px 28px;margin-top:16px;box-shadow:var(--shadow);min-width:0;scroll-margin-top:185px}.finding-top{display:flex;align-items:center;justify-content:space-between;gap:15px;margin-bottom:14px}.finding-tags{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.badge,.source-tag,.algorithm-tag{font-size:10px;font-weight:650;border-radius:6px;padding:4px 8px}.badge{background:var(--tint);color:var(--sev);text-transform:capitalize}.source-tag{color:var(--muted);background:var(--soft);text-transform:uppercase;letter-spacing:.04em}.algorithm-tag{color:var(--muted);border:1px solid var(--line);font-family:ui-monospace,Consolas,monospace}.permalink{font:10px ui-monospace,Consolas,monospace;color:var(--muted);text-decoration:none;flex:none}.finding h3{font-size:21px;letter-spacing:-.4px}.finding-subject{margin-top:7px;color:var(--muted);overflow-wrap:anywhere}.finding-meta{display:flex;flex-wrap:wrap;gap:7px 16px;margin-top:13px;font-size:10px;color:var(--muted)}.finding-meta span{text-transform:capitalize}.finding-meta span+span:before{content:'';display:inline-block;width:3px;height:3px;background:var(--line);border-radius:50%;margin:0 10px 3px 0}
.finding-brief{display:grid;grid-template-columns:1fr 1fr;gap:30px;margin:22px 0 15px;padding-top:20px;border-top:1px solid var(--line)}.finding-brief h4{font-size:10px;color:var(--muted);margin-bottom:9px}.finding-brief p{font-size:13px;line-height:1.75}.automation-note{font-size:11px;color:var(--muted);background:var(--soft);border-radius:8px;padding:11px 13px}.script-warning{font-size:12px;padding:15px;border:1px solid #ca873b;border-radius:9px}.script-warning p{margin:8px 0}
.finding-details{margin-top:17px;border-top:1px solid var(--line)}details>summary{cursor:pointer;list-style-position:outside;padding:12px 0;margin-left:15px;font-size:12px;font-weight:600}details>summary::marker{color:var(--muted)}.finding-details>details+details{border-top:1px solid var(--line)}.finding-details pre{margin-top:3px}.migration-playbook>summary{display:list-item}.migration-playbook>summary span{float:right;font-size:10px;color:var(--accent);font-weight:500}.planning-fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:15px;background:var(--soft);padding:18px;border-radius:10px;margin:4px 0 14px}.planning-fields dt{font-size:10px;text-transform:capitalize;color:var(--muted)}.planning-fields dd{margin:4px 0 0;font-size:12px;overflow-wrap:anywhere}.playbook-note{font-size:11px;color:var(--muted);background:var(--soft);padding:15px;border-radius:9px;margin:5px 0 20px}.playbook-grid{display:grid;grid-template-columns:1fr 1fr;gap:24px}.playbook-grid h5,.migration-playbook>h5{font-size:10px;color:var(--muted);margin:0 0 10px}.playbook-grid ul,.playbook-grid ol,.references{padding-left:20px;margin:0;font-size:12px}.playbook-grid li,.references li{padding-left:3px;margin:8px 0}.playbook-grid pre{margin:0;font-size:11px}.references{margin:12px 0 18px;overflow-wrap:anywhere}.migration-playbook>h5{margin-top:22px}.finding-footer{display:flex;justify-content:space-between;align-items:center;gap:20px;border-top:1px solid var(--line);margin-top:6px;padding-top:14px;color:var(--muted)}.finding-footer code,.finding-footer a{font-size:10px}
.empty-state{text-align:center;border:1px dashed var(--line);border-radius:14px;padding:48px 24px;background:var(--panel);color:var(--muted)}.empty-symbol{display:grid;place-items:center;width:46px;height:46px;border-radius:14px;background:var(--soft);color:var(--accent);font-size:24px;margin:0 auto 15px}.empty-state h3{color:var(--ink);margin-bottom:8px}.empty-state p{font-size:13px}
.next-section{margin-top:40px}.roadmap{list-style:none;padding:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:18px 0 30px}.roadmap li{display:flex;align-items:start;gap:13px;border:1px solid var(--line);border-radius:12px;padding:19px;background:var(--panel)}.roadmap li>span{display:grid;place-items:center;flex:none;width:25px;height:25px;border-radius:8px;background:var(--soft);color:var(--accent);font-size:11px;font-weight:750}.roadmap p{font-size:12px;color:var(--muted);line-height:1.7}.limitations{padding:6px 22px;border:1px solid var(--line);border-radius:12px;background:var(--panel)}.limitations summary{font-size:13px}.limitations ul{font-size:12px;line-height:1.8;padding:0 18px 15px;color:var(--muted)}.limitations li{margin:12px 0}.report-footer{display:flex;flex-wrap:wrap;justify-content:space-between;gap:15px;color:var(--muted);font-size:10px;margin-top:28px;padding-top:20px;border-top:1px solid var(--line)}.report-footer nav{display:flex;gap:16px}.run-meta{display:flex;flex-wrap:wrap;gap:7px 20px;font-size:10px;color:var(--muted);margin:18px 3px 0}.run-meta code{font-size:10px}
@media(max-width:1000px){.hero h1{font-size:36px}.overview-grid{grid-template-columns:1fr}.source-cards{display:grid;grid-template-columns:1fr 1fr;gap:14px}.source-card{margin-top:0}.source-target{min-height:36px}.metrics{gap:12px}.metric{padding:18px}.roadmap{grid-template-columns:1fr 1fr}}
@media(max-width:700px){.shell{width:calc(100% - 32px)}.topbar{position:static}.topbar .shell{min-height:68px;flex-wrap:wrap;gap:14px;padding:15px 0}.brand small{display:none}.nav-links{gap:16px}.nav-links a{display:none}main{padding-top:18px}.hero{padding:27px 24px;display:block;border-radius:16px}.hero h1{font-size:34px;letter-spacing:-1.3px}.hero-side{margin-top:24px}.hero-side p{max-width:none}.hero-description{font-size:13px}.metrics{grid-template-columns:1fr 1fr;margin-bottom:26px}.metric strong{font-size:31px}.metric small{font-size:10px}.metric>span{font-size:10px}.panel{padding:20px}.source-cards{display:block}.source-card{margin-top:13px}.breakdown-small{gap:16px}.chart{grid-template-columns:repeat(3,minmax(0,1fr))}.bar-filter{padding:11px}.toolbar{position:static;gap:10px;padding:13px}.search-control{flex-basis:100%}.select-control{flex:1;min-width:110px}.toolbar .button{width:100%}.filter-caption{display:block}.filter-caption span{display:block;margin:4px 0}.filter-caption span:last-child{text-align:left}.finding{padding:21px 18px;scroll-margin-top:20px}.finding h3{font-size:19px}.finding-brief,.playbook-grid{grid-template-columns:1fr;gap:18px}.migration-playbook>summary span{display:none}.finding-footer{flex-wrap:wrap;gap:10px}.roadmap{grid-template-columns:1fr}.section-heading{display:block}.planning-fields{grid-template-columns:1fr}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*:before,*:after{transition:none!important;animation:none!important}}
@media print{:root,:root[data-theme=dark]{color-scheme:light;--page:#fff;--panel:#fff;--soft:#f4f4f4;--ink:#111;--muted:#444;--line:#bbb;--accent:#24549b}.topbar,.toolbar,.chart,.filter-caption,.hero-link,.skip-link{display:none}html{scroll-behavior:auto}body{background:white;color:#111}.shell{width:100%}.hero{background:white!important;color:#111;padding:0;border-radius:0}.hero:after{display:none}.hero p,.hero .eyebrow,.hero-side p{color:#333}.hero .collection-badge{color:#111;border-color:#777}.metrics,.overview-grid,.finding-brief,.roadmap{display:block}.metric,.panel,.finding,.roadmap li{box-shadow:none;background:white;color:#111;break-inside:avoid;margin:12px 0}.metric small,.metric>span{color:#333}.finding-details{break-inside:auto}}
"""
    script = """
const buttons = Array.from(document.querySelectorAll('.bar-filter'));
const rows = Array.from(document.querySelectorAll('.finding'));
const search = document.getElementById('finding-search');
const source = document.getElementById('source-filter');
const category = document.getElementById('category-filter');
const status = document.getElementById('filter-status');
const empty = document.getElementById('no-results');
let severity = '';
function update() {
  const term = search.value.trim().toLowerCase();
  let shown = 0;
  rows.forEach(row => {
    const visible = (!severity || row.dataset.severity === severity)
      && (!source.value || row.dataset.source === source.value)
      && (!category.value || row.dataset.category === category.value)
      && (!term || row.dataset.search.includes(term));
    row.hidden = !visible;
    if (visible) shown++;
  });
  empty.hidden = shown !== 0 || rows.length === 0;
  status.textContent = severity || term || source.value || category.value
    ? `Showing ${shown} of ${rows.length} findings${severity ? ' / ' + severity : ''}`
    : 'Showing all findings';
}
buttons.forEach(button => button.addEventListener('click', () => {
  const selected = button.getAttribute('aria-pressed') === 'true';
  buttons.forEach(item => item.setAttribute('aria-pressed', 'false'));
  severity = selected ? '' : button.dataset.severity;
  if (severity) button.setAttribute('aria-pressed', 'true');
  update();
}));
search.addEventListener('input', update);
source.addEventListener('change', update);
category.addEventListener('change', update);
document.getElementById('clear-filter').addEventListener('click', () => {
  severity = ''; search.value = ''; source.value = ''; category.value = '';
  buttons.forEach(item => item.setAttribute('aria-pressed', 'false'));
  update();
});
const theme = document.getElementById('theme-toggle');
theme.addEventListener('click', () => {
  const dark = document.documentElement.dataset.theme !== 'dark';
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  theme.setAttribute('aria-pressed', String(dark));
});
update();
"""
    script_hash = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    policy = f"default-src 'none'; script-src 'sha256-{script_hash}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
    status = report["collection_status"]
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<meta http-equiv='Content-Security-Policy' content=\"{policy}\">"
        "<meta name='viewport' content='width=device-width, initial-scale=1'><title>PQC Inventory Report</title>"
        f"<style>{style}</style></head><body><a class='skip-link' href='#findings'>Skip to findings</a>"
        "<header class='topbar'><div class='shell'><a class='brand' href='#overview'><span class='brand-mark' aria-hidden='true'>PQ</span>"
        "PQC Inventory<small>FIELD REPORT</small></a><nav class='nav-links' aria-label='Report navigation'>"
        "<a href='#coverage'>Coverage</a><a href='#findings'>Findings</a><a href='#next-steps'>Next steps</a>"
        "<button id='theme-toggle' class='button' type='button' aria-pressed='false'>Dark mode</button></nav></div></header>"
        "<main id='overview' class='shell'><section class='hero' aria-labelledby='report-title'><div>"
        "<p class='eyebrow'>Evidence first. Migration minded.</p><h1 id='report-title'>Cryptography,<br>in focus.</h1>"
        "<p class='hero-description'>A clearer view of your cryptographic inventory.<br>Explore observations, understand collection gaps, and plan what comes next.</p></div>"
        f"<div class='hero-side'><span class='collection-badge status-{esc(status)}'>Collection: {esc(status)}</span>"
        "<p>The collection status is not a readiness score. Unknown coverage is not compliant.</p>"
        "<a class='hero-link' href='#findings'>Explore the findings <span aria-hidden='true'>&rarr;</span></a></div></section>"
        f"<div class='run-meta'><span>Read-only inventory &middot; v{esc(report['version'])}</span>"
        f"<span>Generated {esc(report['generated_utc'])}</span><span>Run <code>{esc(report['run_id'])}</code></span></div>"
        f"<section class='metrics' aria-label='Inventory facts'>{metrics}</section>"
        "<div id='coverage' class='section-heading'><div><p class='section-label'>01 / Understand the scope</p>"
        "<h2>Start with the evidence.</h2><p>What was collected matters as much as what was found.</p></div></div>"
        "<div class='overview-grid'><section class='panel' aria-labelledby='coverage-title'><h2 id='coverage-title'>Collection coverage</h2>"
        "<p class='panel-intro'>Complete means the declared collection policy finished, not complete cryptographic coverage.</p>"
        f"<div class='source-cards'>{coverage_html}</div><details class='scope-details'><summary>Declared scope &amp; report integrity</summary>"
        f"<ul>{scope_html}</ul><p class='muted'>Schema {esc(report['schema_version'])}. Verify {esc(report['integrity_manifest'])} before consuming artifacts.</p></details></section>"
        "<section class='panel' aria-labelledby='mix-title'><h2 id='mix-title'>The observation mix</h2>"
        "<p class='panel-intro'>Actual finding counts, not a measure of compliance or confirmed exposure.</p>"
        f"{breakdown('by_category', 'By category')}<div class='breakdown-small'>{breakdown('by_crypto_purpose', 'By purpose')}"
        f"{breakdown('by_confidence', 'By confidence')}</div></section></div>"
        "<section id='findings' class='findings-section' aria-labelledby='findings-title'><div class='section-heading'><div>"
        "<p class='section-label'>02 / Explore the observations</p><h2 id='findings-title'>Your triage workspace.</h2>"
        "<p>Select a severity to filter. Search observations, then open the evidence or migration playbook.</p></div></div>"
        f"<div class='chart' aria-label='Filter findings by severity'>{severity_chart}</div>"
        "<div class='toolbar' role='search' aria-label='Filter findings'><div class='search-control'><label for='finding-search'>Search observations</label>"
        "<input id='finding-search' type='search' placeholder='Rule, algorithm, location, evidence...' autocomplete='off'></div>"
        "<div class='select-control'><label for='source-filter'>Source</label><select id='source-filter'><option value=''>All sources</option>"
        f"{source_options}</select></div><div class='select-control'><label for='category-filter'>Category</label>"
        f"<select id='category-filter'><option value=''>All categories</option>{category_options}</select></div>"
        "<button id='clear-filter' class='button' type='button'>Clear filters</button></div>"
        "<div class='filter-caption'><span id='filter-status' role='status' aria-live='polite'>Showing all findings</span>"
        "<span>Highest severity first &middot; candidates, not verified vulnerabilities</span></div>"
        "<noscript><p class='panel-intro'>JavaScript is disabled. All findings remain available; interactive filters and theme switching require JavaScript.</p></noscript>"
        f"<div class='findings-list'>{''.join(cards)}</div>"
        "<div id='no-results' class='empty-state' hidden><span class='empty-symbol' aria-hidden='true'>&#8981;</span>"
        "<h3>No matching observations</h3><p>Try a broader search or clear the filters.</p></div>"
        + ("" if findings else "<div class='empty-state'><span class='empty-symbol' aria-hidden='true'>&#8981;</span><h3>No observations in this report</h3><p>Review collection status, exclusions and limitations before interpreting an absence of findings.</p></div>")
        + "</section><section id='next-steps' class='next-section' aria-labelledby='next-title'><p class='section-label'>03 / Move forward deliberately</p>"
        "<h2 id='next-title'>Prioritized next steps</h2><p class='panel-intro'>Turn observations into owner-validated decisions, not automatic changes.</p>"
        f"<ol class='roadmap'>{next_steps}</ol><details class='limitations'><summary>Known limitations &amp; safety boundaries</summary>"
        f"<ul>{limitations}</ul></details></section>"
        "<footer class='report-footer'><span>PQC Inventory Report &middot; an inventory aid, not a compliance certification.</span>"
        "<nav aria-label='Report exports'><a href='findings.json'>JSON data</a><a href='report.md'>Markdown</a>"
        "<a href='report-manifest.json'>Integrity manifest</a></nav></footer></main>"
        f"<script>{script}</script></body></html>"
    )


def _write_report(findings, outdir, scope, coverage=None, *, experimental_scripts=False):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    run_id = uuid4().hex
    write_text_atomic(outdir / OUTPUT_MARKER, json.dumps({"tool": "PQC Inventory", "run_id": run_id}) + "\n")
    enriched = []
    for finding in findings:
        item = {**finding, **finding_metadata(finding), "id": finding_id(finding), "risk": finding.get("risk") or finding_risk(finding)}
        stem = item["id"]
        scripts = remediation_scripts(item, outdir / "scripts" / run_id / stem, stem) if experimental_scripts else None
        if scripts:
            for key in ("remediate", "undo"):
                scripts[key] = scripts[key].replace("scripts/", f"scripts/{run_id}/", 1)
        item["scripts"] = scripts
        item["migration_plan"] = migration_plan(item)
        if not _reference_url(item.get("reference")):
            item.pop("reference", None)
        if not scripts:
            item["automation_note"] = (
                "Experimental script generation is disabled. Read-only inventory is the supported operational profile; validate recommendations manually."
                if not experimental_scripts else
                "No experimental automated remediation applies to this evidence; validate recommendations manually."
            )
        enriched.append(item)
    findings = sorted(enriched, key=lambda f: (
        SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else len(SEVERITIES), f["id"]))
    coverage = coverage if coverage is not None else []
    statuses = [c["status"] for c in coverage]
    collection_status = ("complete" if all(s == "complete" for s in statuses) else (
        "partial" if any(s in ("complete", "partial") for s in statuses) else "failed")) if statuses else "unknown"
    summary = {"finding_count": len(findings), **{
        f"by_{field}": dict(sorted(Counter(f[field] for f in findings).items()))
        for field in ("severity", "category", "crypto_purpose", "confidence")
    }}
    report = {
        "tool": "PQC Inventory", "version": VERSION, "schema_version": SCHEMA_VERSION,
        "run_id": run_id, "generated_utc": datetime.now(timezone.utc).isoformat(),
        "scope": scope, "read_only": True, "collection_status": collection_status,
        "operational_profile": "read-only-inventory",
        "experimental_remediation_scripts": experimental_scripts,
        "integrity_manifest": REPORT_MANIFEST,
        "coverage": coverage, "summary": summary,
        "limitations": [
            "Complete collection means the declared policy finished, not complete cryptographic coverage. Unknown is not compliant.",
            "Excluded directories are pruned; files inside them are not discovered or counted. Unsupported extensions and links are intentionally excluded. Eligible oversized/unreadable files make collection incomplete.",
            "Regex references are heuristic, not confirmed use or vulnerabilities. Full-line comments are skipped; strings, inline comments and documentation can still match.",
            "Python AST observations resolve selected imported APIs, aliases and bounded constants without executing source. They do not prove execution, library identity, whole-program data flow or caller reachability. Other languages remain lexical-only.",
            "Python parsing failures and AST resource limits retain lexical findings and appear as partial analysis coverage; complete collection does not imply complete syntax analysis. Unresolved recognized selectors are unknown API-review findings, never assumed-safe algorithms.",
            "No TLS handshakes, key enumeration, whole-program data-flow/dependency resolution, external services or client interoperability checks are performed.",
            "Resource Graph can lag and pagination is not an immutable snapshot. Local traversal does not follow observed links/reparse points but is not a snapshot of a concurrently or adversarially modified filesystem.",
            "APIM full-map writes have a residual concurrent-write race; no If-Match protection is documented for service update. SQL read/check/write is also not atomic.",
            "Only this run's linked scripts correspond to this report. Prior run directories and rollback states are retained, never silently replaced; do not use old scripts as current recommendations.",
            "Remediation is experimental and excluded from production readiness. It is not generated unless explicitly requested, and is never executed by a scan.",
            "Migration playbooks are candidate guidance, not validated applicability or automatic conversion. Separate helper checks/canaries and endpoint probes require explicit execution; no helper is run by a scan.",
        ],
        "prioritized_next_steps": [
            "1. Resolve failed/partial collection and Python analysis gaps, and review exclusions before interpreting absence of findings.",
            "2. Triage possible real private-key material with its owner; do not copy it into tickets or reports.",
            "3. Validate observed legacy TLS/hash hygiene and test compatibility before any opt-in changes; these changes do not deliver PQC.",
            "4. Confirm classical cryptographic purposes and owners; prioritize long-lived confidentiality and signature/dependency lifetimes.",
            "5. Record data-protection lifetime, dependent libraries/services, supported clients, PQ algorithm/encoding compatibility, and a tested migration/rollback plan. All planning fields start unknown/unreviewed, not inferred.",
        ],
        "findings": findings,
    }
    sections = [
        ("Scope and collection coverage", [
            f"Schema: {SCHEMA_VERSION}; run: {run_id}; collection status: {collection_status}.",
            f"Operational profile: read-only inventory; experimental remediation scripts: {'enabled' if experimental_scripts else 'disabled'}. Verify {REPORT_MANIFEST} before consuming artifacts.",
            *scope,
            *[
                f"{c['source']} {c['target']}: {c['status']}; discovered={c.get('discovered', 0)}, "
                f"scanned={c.get('scanned', 0)}, excluded={c.get('excluded', 0)}, failed={c.get('failed', 0)}, collection errors={c.get('collection_errors', 0)}, "
                f"pruned directories={c.get('pruned_directories', 0)}; reasons={json.dumps(c.get('reasons', {}))}; "
                f"diagnostics (up to 100)={json.dumps(c.get('diagnostics', []))}"
                f"; limits={json.dumps(c.get('limits', {}))}; bytes read={c.get('bytes_read', 0)}; bytes budgeted={c.get('bytes_budgeted', 0)}; retries={c.get('retries', 0)}"
                for c in coverage
            ],
        ]),
        ("Repository analysis coverage", [
            f"Lexical files: {c['analysis']['lexical_files']}; Python AST analysis: {c['analysis']['python_ast']['status']}; "
            f"details={json.dumps(c['analysis']['python_ast'])}. Other languages: lexical patterns only."
            for c in coverage if c.get("analysis")
        ] or ["Python analysis coverage is reported only for collected repository sources."]),
        ("Finding breakdowns", [
            f"{field}: " + (", ".join(f"{key}={value}" for key, value in summary[field].items()) or "none")
            for field in ("by_severity", "by_category", "by_crypto_purpose", "by_confidence")
        ]),
        ("Prioritized next steps", report["prioritized_next_steps"]),
        ("Known limitations", report["limitations"]),
    ]
    write_text_atomic(outdir / "findings.json", json.dumps(report, indent=2) + "\n")
    md = ["# PQC Inventory Report", "", f"Generated: {report['generated_utc']}", "", f"Findings: {len(findings)}", "", "This read-only inventory is not a compliance certification. Unknown coverage is not compliant.", ""]
    for title, lines in sections:
        md += [f"## {title}", "", *[f"- {_markdown_text(line)}" for line in lines], ""]
    for f in findings:
        subject = f.get("resource_id") or f"{f.get('file')}:{f.get('line')}"
        md += [f"## [{_markdown_text(f['severity'])}] {_markdown_text(f['rule'])} — {_markdown_text(subject)}", "", f"- ID: {f['id']}", f"- Source/status: {_markdown_text(f['source'])} / {_markdown_text(f['status'])}", f"- Category/purpose/confidence: {_markdown_text(f['category'])} / {_markdown_text(f['crypto_purpose'])} / {_markdown_text(f['confidence'])}", f"- Algorithm: {_markdown_text(f['algorithm'] or 'unknown/not applicable')}; column: {_markdown_text(f.get('column', 'not applicable'))}", f"- Planning: {_markdown_text(json.dumps(f['planning']))}", f"- Risk: {_markdown_text(f['risk'])}", f"- Evidence: {_markdown_text(json.dumps(f.get('evidence'), ensure_ascii=False)[:500])}", f"- Remediation: {_markdown_text(f['recommendation'])}"]
        if f["confidence"] == "syntax-resolved-api":
            md.append(f"- Python AST API: {_markdown_text(f['analysis']['api'])}; syntax observation, not confirmed execution.")
        migration = f["migration_plan"]
        md += ["", f"### Candidate migration: {_markdown_text(migration['title'])}", "",
               f"- Path/kind: {migration['path_id']} / {migration['kind']}; automatic migration: false",
               f"- Documentation checked: {migration['documentation_checked']}; applicability requires owner validation."]
        for field in ("prerequisites", "steps", "validation", "rollback", "blockers", "helper_commands", "references"):
            md += [f"- {_markdown_text(field)}: {_markdown_text(json.dumps(migration[field]))}"]
        if f.get("scripts"):
            md += [f"- Possible risk if run: {f['scripts']['possible_risk']}", f"- Remediation script: [{f['scripts']['remediate']}]({f['scripts']['remediate']})", f"- Undo script: [{f['scripts']['undo']}]({f['scripts']['undo']})"]
        else:
            md.append(f"- Automation: {f['automation_note']}")
        if f.get("reference"):
            md.append(f"- Reference: {f['reference']}")
        md.append("")
    write_text_atomic(outdir / "report.md", "\n".join(md))
    write_text_atomic(outdir / "report.html", _html_report(report))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only post-quantum readiness inventory")
    parser.add_argument("--version", action="version", version=f"PQC Inventory {VERSION} (report schema {SCHEMA_VERSION})")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan selected Azure subscription and/or repository")
    scan.add_argument("--subscription", help="explicit Azure subscription ID; uses current az login")
    scan.add_argument("--repo", help="local repository or source tree to inspect")
    scan.add_argument("--out", default="./pqc-report", help="output directory (default: ./pqc-report)")
    scan.add_argument("--timeout", type=_positive_integer, default=DEFAULT_TIMEOUT, help="collection time budget in seconds per source (default: 300)")
    scan.add_argument("--max-entries", type=_positive_integer, default=DEFAULT_MAX_ENTRIES, help="repository file/directory entries enumerated before stopping (default: 100000)")
    scan.add_argument("--max-findings", type=_finding_limit, default=DEFAULT_MAX_FINDINGS, help="findings per source, 1..10000 (default: 10000)")
    scan.add_argument("--experimental-remediation-scripts", action="store_true", help="generate EXPERIMENTAL opt-in apply/undo scripts; excluded from production readiness")
    verify = sub.add_parser("verify", help="verify report-bundle hashes; does not establish collection completeness or authenticity")
    verify.add_argument("--out", default="./pqc-report", help="report directory to verify")
    args = parser.parse_args(argv)
    if args.command == "verify":
        try:
            manifest = verify_report(args.out)
        except (OSError, ValueError) as exc:
            print(f"error: report verification failed ({type(exc).__name__}): {exc}", file=sys.stderr)
            return 2
        print(f"Verified report run {manifest['run_id']}; collection: {manifest['collection_status']}. Integrity is not authenticity or completeness.")
        return 0
    if not args.subscription and not args.repo:
        scan.error("at least one of --subscription or --repo is required")
    findings, scope, coverage = [], [], []
    try:
        for source, target in (("azure", args.subscription), ("repository", args.repo)):
            if not target:
                continue
            scope.append(f"{source} {target}")
            try:
                result = run_azure(target, timeout=args.timeout, max_findings=args.max_findings) if source == "azure" else scan_repo(
                    target, exclude_paths=[args.out], timeout=args.timeout,
                    max_entries=args.max_entries, max_findings=args.max_findings)
            except CollectionError as exc:
                result = exc.result
                print(f"error: {source}: {exc}", file=sys.stderr)
            except (OSError, ValueError) as exc:
                result = ScanResult(source, target)
                result.record("failed", type(exc).__name__, collection_error=True)
                print(f"error: {source} collection failed ({type(exc).__name__}); check target and access", file=sys.stderr)
            findings.extend(result)
            coverage.append(result.coverage)
            python = result.coverage.get("analysis", {}).get("python_ast", {})
            if python.get("status") == "partial":
                print("warning: repository Python AST analysis is partial; lexical findings are retained. "
                      "Inspect analysis fallback reasons and unresolved API calls separately from collection status.",
                      file=sys.stderr)
        report = write_report(findings, args.out, scope, coverage, experimental_scripts=args.experimental_remediation_scripts)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("error: collection interrupted; no new successful report is claimed", file=sys.stderr)
        return 130
    print(f"Wrote {len(findings)} findings to {Path(args.out).resolve()}; collection: {report['collection_status']}")
    if report["collection_status"] != "complete":
        print("error: collection incomplete; inspect report coverage and diagnostics", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
