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

VERSION = "0.4.0"
SCHEMA_VERSION = "2.2"
SUPPORTED_REPORT_SCHEMAS = ("2.1", SCHEMA_VERSION)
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
    ("classical-signature", re.compile(r"\b(?:ECDSA(?:[._](?:Create|SignData|generate_private_key|sign|verify))?|Ed25519(?:PrivateKey|PublicKey)?|Ed448(?:PrivateKey|PublicKey)?|SHA(?:256|384|512)with(?:RSA|ECDSA)|RS(?:256|384|512)|ES(?:256|384|512)|EVP_PKEY_(?:RSA|EC|ED25519)|ec\.generate_private_key)\b", re.I), "review", "Potential classical signature reference. Confirm signing or verification use, certificate/dependency lifetime, and standardized PQ signature compatibility; a regex observation is not confirmed vulnerable use."),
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
                lines = content.decode("utf-8").splitlines()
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
    return {
        "category": category, "crypto_purpose": purpose, "algorithm": algorithm,
        "confidence": "heuristic-reference" if finding["source"] == "repository" else (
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
            "No TLS handshakes, key enumeration, data-flow/dependency resolution, external services or client interoperability checks are performed.",
            "Resource Graph can lag and pagination is not an immutable snapshot. Local traversal does not follow observed links/reparse points but is not a snapshot of a concurrently or adversarially modified filesystem.",
            "APIM full-map writes have a residual concurrent-write race; no If-Match protection is documented for service update. SQL read/check/write is also not atomic.",
            "Only this run's linked scripts correspond to this report. Prior run directories and rollback states are retained, never silently replaced; do not use old scripts as current recommendations.",
            "Remediation is experimental and excluded from production readiness. It is not generated unless explicitly requested, and is never executed by a scan.",
            "Migration playbooks are candidate guidance, not validated applicability or automatic conversion. Separate helper checks/canaries and endpoint probes require explicit execution; no helper is run by a scan.",
        ],
        "prioritized_next_steps": [
            "1. Resolve failed/partial collection and review exclusions before interpreting absence of findings.",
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
    levels = SEVERITIES
    counts = {level: sum(f["severity"] == level for f in findings) for level in levels}
    max_count = max(counts.values(), default=0)
    chart = "".join(f"<button class='bar-filter severity-{level}' type='button' data-severity='{level}' aria-pressed='false' aria-label='Filter by {level}: {counts[level]} findings'><span>{level.title()} <b>{counts[level]}</b></span><span class='track'><span style='width:{round(counts[level] * 100 / max_count) if max_count else 0}%'></span></span></button>" for level in levels if counts[level])
    rows = []
    for f in findings:
        esc = lambda value: html.escape(str(value), quote=True)
        subject = f.get("resource_id") or f"{f.get('file', '')}:{f.get('line', '')}:{f.get('column', '')}"
        row = (
            f"<tr data-severity='{esc(f['severity'])}'><td><span class='badge severity-{esc(f['severity'])}'>{esc(f['severity'])}</span></td>"
            f"<td>{esc(f['rule'])}<small>{esc(f['source'])} · {esc(f['status'])}</small><code>{esc(f['id'])}</code>"
            f"<small>{esc(f['category'])} / {esc(f['crypto_purpose'])} / {esc(f['confidence'])}</small>"
            f"<small>Algorithm: {esc(f['algorithm'] or 'unknown/not applicable')}</small></td>"
            f"<td><code>{esc(subject)}</code></td><td><strong>Risk</strong><p>{esc(f['risk'])}</p>"
            f"<strong>Remediation</strong><p>{esc(f['recommendation'])}</p>"
        )
        if f["scripts"]:
            row += (
                f"<p><strong>Possible risk if run:</strong> {esc(f['scripts']['possible_risk'])}</p>"
                f"<p><a href='{esc(f['scripts']['remediate'])}'>Remediation script (dry-run by default)</a> · "
                f"<a href='{esc(f['scripts']['undo'])}'>Undo script</a></p>"
            )
        else:
            row += f"<p>{esc(f['automation_note'])}</p>"
        if f.get("reference"):
            row += f"<p><a rel='noreferrer' href='{esc(f['reference'])}'>Reference guidance</a></p>"
        row += (
            f"<details><summary>Evidence</summary><pre>{esc(json.dumps(f.get('evidence'), ensure_ascii=False, indent=2))}</pre></details>"
            f"<details><summary>Migration planning (unknown until triaged)</summary><pre>{esc(json.dumps(f['planning'], indent=2))}</pre></details>"
            f"<details><summary>Candidate migration playbook (not automatic)</summary><pre>{esc(json.dumps(f['migration_plan'], indent=2))}</pre></details></td></tr>"
        )
        rows.append(row)
    rows = "".join(rows)
    page = """<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>PQC Inventory Report</title><style>
body{font:16px/1.5 system-ui,sans-serif;max-width:1280px;margin:2rem auto;padding:0 1rem;color:#17233b}h1{line-height:1.2}.note{padding:1rem;background:#fff3cd;border-left:4px solid #b7791f}.chart{display:flex;flex-wrap:wrap;gap:.65rem;margin:1.25rem 0}.bar-filter{font:inherit;text-align:left;background:#f5f8fc;border:1px solid #cbd5e1;border-radius:8px;padding:.65rem;min-width:145px;cursor:pointer}.bar-filter[aria-pressed=true]{outline:3px solid #2563eb}.bar-filter:focus-visible,button:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid #2563eb;outline-offset:2px}.track{display:block;height:9px;background:#dce4ef;border-radius:8px;margin-top:.4rem;overflow:hidden}.track span{display:block;height:100%;background:#4779bd}.severity-high .track span{background:#b42318}.severity-medium .track span{background:#c77700}.severity-review .track span{background:#4779bd}.severity-info .track span{background:#16836b}.severity-unknown .track span{background:#667085}.severity-critical .track span{background:#6f1010}.toolbar{margin:1rem 0}#clear-filter{font:inherit;padding:.45rem .7rem;cursor:pointer}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.7rem;border-bottom:1px solid #ccd5e2}th{background:#edf3fa;position:sticky;top:0}td p{margin:.2rem 0 .7rem}td small{display:block;color:#526174}code,pre{overflow-wrap:anywhere;white-space:pre-wrap}pre{background:#f5f8fc;padding:.6rem;max-height:18rem;overflow:auto}.badge{display:inline-block;padding:.1rem .5rem;border-radius:1rem;background:#e8eef8;text-transform:capitalize}.badge.severity-high,.badge.severity-critical{background:#fee4e2;color:#8f1710}.badge.severity-medium{background:#fff0d6;color:#754300}.badge.severity-info{background:#dcf4ed;color:#075e4e}a{color:#1454a3}@media(max-width:760px){table,tbody,tr,td{display:block}thead{position:absolute;width:1px;height:1px;overflow:hidden}tr{padding:.5rem 0;border-bottom:2px solid #aeb9c8}td{border:0;padding:.3rem}}
</style><h1>PQC Inventory Report</h1><p>Generated """ + html.escape(report["generated_utc"]) + " · Read-only · " + str(len(findings)) + " findings</p><p class='note'>Inventory aid only. Unknown coverage is not compliant; validate effective behavior and interoperability.</p><h2>Findings by severity</h2><p>Select a bar to filter findings. Select it again or use Clear filter to show all.</p><div class='chart' aria-label='Clickable findings chart by severity'>" + chart + "</div><div class='toolbar'><button id='clear-filter' type='button'>Clear filter</button> <span id='filter-status' aria-live='polite'>Showing all findings</span></div><table><thead><tr><th>Severity</th><th>Check</th><th>Resource / location</th><th>Risk, remediation, and evidence</th></tr></thead><tbody>" + rows + "</tbody></table><script>document.querySelectorAll('.bar-filter').forEach(button=>button.addEventListener('click',()=>{const selected=button.getAttribute('aria-pressed')==='true';document.querySelectorAll('.bar-filter').forEach(item=>item.setAttribute('aria-pressed','false'));const severity=selected?'':button.dataset.severity;if(severity)button.setAttribute('aria-pressed','true');let shown=0;document.querySelectorAll('tbody tr').forEach(row=>{const visible=!severity||row.dataset.severity===severity;row.hidden=!visible;if(visible)shown++});document.getElementById('filter-status').textContent=severity?`Showing ${shown} ${severity} findings`:'Showing all findings'}));document.getElementById('clear-filter').addEventListener('click',()=>{document.querySelectorAll('.bar-filter').forEach(item=>item.setAttribute('aria-pressed','false'));document.querySelectorAll('tbody tr').forEach(row=>row.hidden=false);document.getElementById('filter-status').textContent='Showing all findings'});</script></html>"
    overview_html = "".join(
        f"<h2>{html.escape(title)}</h2><ul>" + "".join(f"<li>{html.escape(line)}</li>" for line in lines) + "</ul>"
        for title, lines in sections
    )
    page = page.replace("<h2>Findings by severity</h2>", overview_html + "<h2>Findings by severity</h2>")
    page = page.replace("</style>", "[hidden]{display:none!important}</style>")
    page = page.replace("<table><thead>", "<table><caption>Findings, highest severity first</caption><thead>")
    page = page.replace("<th>", "<th scope='col'>")
    script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
    script_hash = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    policy = f"default-src 'none'; script-src 'sha256-{script_hash}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
    page = page.replace("<meta charset='utf-8'>", f"<meta charset='utf-8'><meta http-equiv='Content-Security-Policy' content=\"{policy}\">")
    write_text_atomic(outdir / "report.html", page)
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
