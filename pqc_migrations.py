#!/usr/bin/env python3
"""Finding-linked migration planning and explicitly opted-in validation, never deployment."""

import argparse
import hmac
import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

CATALOG_VERSION = "1.0"
DOCUMENTATION_CHECKED = "2026-12-08"
PQC_GUIDANCE = "https://learn.microsoft.com/en-us/security/saf/foundations/post-quantum-cryptography-readiness"
FRONTDOOR_GUIDANCE = "https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy"
DOTNET_GUIDANCE = "https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography#post-quantum-cryptography"
OPENSSL_GUIDANCE = "https://docs.openssl.org/3.5/man1/openssl-pkeyutl/"
OPENSSL_LIST_GUIDANCE = "https://docs.openssl.org/3.5/man1/openssl-list/"
OPENSSL_TLS_GUIDANCE = "https://docs.openssl.org/3.5/man1/openssl-s_client/"
HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
CANARY_ALGORITHMS = ("ML-KEM-768", "ML-DSA-65")
CHECK_COMMAND = "python pqc_migrations.py check-openssl"
TLS_COMMAND = "python pqc_migrations.py probe-tls --host example.invalid --group X25519MLKEM768"
KEM_COMMAND = "python pqc_migrations.py canary --algorithm ML-KEM-768"
SIGNATURE_COMMAND = "python pqc_migrations.py canary --algorithm ML-DSA-65"


def migration_plan(finding):
    """Return candidate guidance, not an assertion that the observed code needs replacing."""
    rule, algorithm = finding.get("rule"), finding.get("algorithm")
    title = "Confirm cryptographic purpose and owner"
    path, kind = "purpose-review", "triage"
    prerequisites = ["Confirm production use, owner, cryptographic purpose and data/signature lifetime."]
    steps = ["Trace the observation to its actual runtime, dependencies and consumers before selecting an algorithm."]
    validation = ["Record confirmed use or a false-positive disposition; inventory tokens do not prove execution."]
    rollback = ["Do not change or remove existing keys, data, signatures or configuration during triage."]
    blockers = ["Runtime/library versions, owner, interoperability requirements and approved change window are unknown."]
    references = [PQC_GUIDANCE]
    checks = []
    if rule == "frontdoor-domain-review":
        path, kind, title = "frontdoor-hybrid-tls", "pqc-migration", "Validate Front Door client-to-edge hybrid TLS"
        prerequisites += ["Confirm Front Door Standard/Premium tier, domain policy, TLS versions and representative clients."]
        steps = [
            "The documented Standard key exchange policy already includes hybrid ML-KEM groups for new and existing profiles; do not assume a policy change is necessary.",
            "Review the custom-domain policy. Default Front Door domains always use Standard and cannot customize this policy.",
            "If a policy change is genuinely needed, review and stage it through the service's supported configuration workflow; no API write is synthesized here.",
            "Retain classical groups when TLS 1.2 clients are supported. Hybrid key exchange requires TLS 1.3 and a compatible client.",
            "Assess the separate Front Door-to-origin TLS connection; the domain's policy does not configure it.",
        ]
        validation = [
            "Use an authorized endpoint probe for each intended client-to-edge hybrid group; test real clients, handshake size, errors and latency.",
            "A forced-group probe proves one tested connection only, not the domain's default policy, every client, origin TLS or post-quantum certificate signatures.",
        ]
        rollback = ["If policy is changed through change control, retain its exact prior configuration and restore it on compatibility regressions; do not guess a previous policy."]
        references += [FRONTDOOR_GUIDANCE, OPENSSL_TLS_GUIDANCE]
        checks = [CHECK_COMMAND, TLS_COMMAND]
    elif rule in ("sql-server-tls-floor", "apim-legacy-tls-flags"):
        sql = rule == "sql-server-tls-floor"
        legacy = finding.get("status") == ("legacy-tls-floor" if sql else "legacy-flags-enabled")
        path = "sql-tls-hardening" if sql else "apim-protocol-hardening"
        kind, title = "protocol-hardening", "Review legacy TLS settings (not a PQC migration)"
        prerequisites += ["Confirm effective service settings, dependent clients/backends, permissions and an approved maintenance window."]
        steps = [
            "Raise a confirmed legacy SQL TLS floor to 1.2." if sql else "Disable only explicitly enabled legacy APIM protocol flags after client/backend review.",
            "Use only this finding's linked experimental remediate/undo scripts if generated; inspect their dry run, preserve original state, and explicitly approve any apply.",
            "SQL read/check/write is not atomic; APIM full-map writes require coordinated exclusive access and still have a residual race.",
            "Separately establish the service's documented PQC capabilities and negotiated behavior; protocol hardening alone does not provide PQ key exchange.",
        ] if legacy else [
            "No confirmed legacy setting is established by this finding. Re-read missing/unknown settings; do not synthesize a downgrade or rewrite.",
            "Review the managed service PQC roadmap and client compatibility independently of the observed TLS floor/flags.",
        ]
        validation = ["Verify live resulting configuration and representative client/backend connectivity under approved change control; scanner evidence is not a handshake test."]
        rollback = ["Retain the matching versioned rollback state. Use its undo only after drift and identity checks; restoring legacy settings reintroduces risk."]
    elif rule in ("keyvault-key-inventory-gap", "service-crypto-review"):
        path, kind, title = "managed-service-review", "provider-review", "Establish a service-supported PQC path"
        steps = [
            "Obtain authorized service-specific algorithm, key-usage, TLS and dependency metadata; inventory gaps do not establish an available migration.",
            "Confirm current provider support, key import/export/HSM restrictions and consumer compatibility before choosing a replacement.",
            "Design new key/version identifiers and staged consumer rotation only where documented; no automatic conversion or Azure write is generated.",
        ]
        validation = ["Test the complete service/client workflow and recovery in an approved environment; do not infer support from SKU or resource type."]
        rollback = ["Preserve prior key versions and reader compatibility according to retention and incident policy; never delete a key needed for existing data."]
    elif (rule in ("classical-signature", "classical-key-exchange") and finding.get("crypto_purpose") == "signature"
          and str(finding.get("evidence", "")).upper() not in ("EVP_PKEY_RSA", "EVP_PKEY_EC")):
        path, kind, title = "application-signature-mldsa", "pqc-migration", "Design classical-signature migration to ML-DSA"
        prerequisites += ["Confirm a supported signing/verifying library, wire format, trust model and every verifier; a token alone is not confirmed signature use."]
        steps = [
            "Evaluate standardized ML-DSA using a supported library, for example OpenSSL 3.5+; .NET 10 platform support must be checked with MLDsa.IsSupported.",
            ".NET signature APIs may be experimental and platform-dependent; check the current support table and compiler diagnostics rather than suppressing them blindly.",
            "Generate new signing keys through the approved key lifecycle; RSA/ECDSA/EdDSA keys and historical signatures cannot be converted into ML-DSA equivalents.",
            "Stage versioned/parallel verification and authenticated algorithm negotiation; do not invent a hybrid combiner or silently fall back after a verification failure.",
            "Retain historical verification keys and formats for the required signature lifetime before any signer cutover.",
        ]
        validation = ["Run the disposable ML-DSA canary, then application interoperability, tamper, performance, size and historical-verification tests; a local canary is not application acceptance."]
        rollback = ["Retain versioned formats and old verifiers. Roll back the signer through change control without accepting invalid signatures or losing verification of already-issued new signatures."]
        references += [OPENSSL_GUIDANCE, DOTNET_GUIDANCE]
        checks = [CHECK_COMMAND, SIGNATURE_COMMAND]
    elif rule == "classical-key-exchange" and finding.get("crypto_purpose") == "key-agreement-reference":
        path, kind, title = "application-key-establishment-mlkem", "pqc-migration", "Design supported hybrid TLS or ML-KEM key establishment"
        steps = [
            "For TLS, prefer a supported TLS 1.3 library/protocol hybrid group such as X25519MLKEM768; OpenSSL 3.5+ is one candidate, not an automatic application upgrade.",
            "For non-TLS uses, use an approved authenticated protocol and key schedule built on ML-KEM; ML-KEM establishes a shared secret and is not bulk encryption or a signature algorithm.",
            "Confirm the application's actual linked crypto library, peer support, authentication, key derivation, parameter sets and encodings. Never implement a custom hybrid combiner.",
            "Stage supported runtime/library updates with compatibility tests; a separate openssl executable does not prove the application's linked library supports PQC.",
        ]
        validation = ["Run an ML-KEM canary and, for authorized TLS endpoints, a hybrid probe; separately test peer interoperability, authentication, downgrade behavior, handshake size and performance."]
        rollback = ["Retain the tested old deployment/configuration and compatible formats; any temporary classical fallback needs explicit risk acceptance, not silent downgrade."]
        references += [OPENSSL_GUIDANCE, OPENSSL_TLS_GUIDANCE, DOTNET_GUIDANCE, "https://csrc.nist.gov/pubs/fips/203/final"]
        checks = [CHECK_COMMAND, KEM_COMMAND, TLS_COMMAND]
    elif rule in ("classical-key-exchange", "classical-signature"):
        steps += [
            "RSA and generic EC references can represent signatures, key transport, agreement, certificates or unrelated text; choose a migration only after purpose is confirmed.",
            "For confirmed key establishment evaluate supported hybrid TLS/ML-KEM; for confirmed signatures evaluate ML-DSA with all verifiers and retained historical keys.",
            "RSA encryption is not a drop-in ML-KEM replacement: redesign the authenticated envelope/protocol and key lifecycle rather than search-and-replacing algorithm names.",
        ]
        references += [OPENSSL_GUIDANCE, DOTNET_GUIDANCE]
        checks = [CHECK_COMMAND]
    elif rule == "obsolete-pqc-draft":
        path, kind, title = "pqc-draft-to-standard", "pqc-migration", "Replace confirmed draft interfaces with standardized formats"
        steps = [
            "After confirming actual use, map Kyber to ML-KEM, Dilithium to ML-DSA, or SPHINCS+ to SLH-DSA as appropriate to the exact implementation.",
            "Use documented standardized APIs/parameter sets and fresh key lifecycle/format identifiers; draft keys, signatures and ciphertexts are not assumed wire-compatible.",
            "Stage dual-format readers only under an authenticated versioning design; do not relabel old key material or disable failed verification.",
        ]
        validation = ["Test standardized interoperability and rejection of incompatible draft encodings; retain required draft-era readers for historical data/signatures."]
        rollback = ["Preserve versioned deployments, old-format readers and historical keys until retention permits retirement; no key conversion is automated."]
        references += [OPENSSL_GUIDANCE, DOTNET_GUIDANCE]
        checks = [CHECK_COMMAND]
    elif rule == "legacy-tls":
        path, kind, title = "application-tls-upgrade", "protocol-hardening", "Upgrade legacy TLS and separately validate hybrid key exchange"
        steps = [
            "Confirm an effective legacy TLS configuration rather than a comment or compatibility string.",
            "Upgrade the owning runtime/proxy configuration through its supported mechanism and stage representative client tests before disabling legacy versions.",
            "TLS 1.2 hardening is not PQC; TLS 1.3 also requires a mutually supported PQ/hybrid group. Evaluate supported library upgrades without global config rewrites.",
        ]
        validation = ["Validate client connectivity and negotiated versions/groups; opt-in probes test only the named endpoint and group."]
        rollback = ["Retain the exact previous deployment/configuration for controlled rollback; restoring legacy TLS reintroduces its risks."]
        references += [OPENSSL_TLS_GUIDANCE]
        checks = [CHECK_COMMAND, TLS_COMMAND]
    elif rule == "weak-hash":
        path, kind, title = "hash-purpose-review", "hash-hygiene", "Select a purpose-appropriate hash migration"
        steps = [
            "Establish whether the reference is a checksum, password hash, MAC, signature component or unrelated text; do not blindly replace it.",
            "Choose approved purpose-specific constructions with the owning team, and version stored hashes/protocols; password hashes require password-specific migration, not a bare SHA-256 substitution.",
        ]
        validation = ["Test old/new data and protocol compatibility and security-specific cases. This hygiene task is not a public-key PQC migration."]
    elif rule == "private-key-file":
        path, kind, title = "private-key-triage", "incident-triage", "Confirm and handle possible key exposure"
        steps = [
            "Confirm whether the header is a harmless fixture or real key material through the owning security process without copying the key.",
            "If exposure is confirmed, follow approved revocation/rotation and dependent-service recovery; changing algorithm names does not remediate disclosed credentials.",
        ]
        validation = ["Obtain owner/security disposition and test replacement credentials through the approved incident workflow."]
        rollback = ["Do not restore exposed credentials as a rollback; coordinate safe recovery with the incident owner."]
    if checks:
        references.append(OPENSSL_LIST_GUIDANCE)
    return {
        "catalog_version": CATALOG_VERSION, "documentation_checked": DOCUMENTATION_CHECKED,
        "path_id": path, "title": title, "kind": kind, "algorithm_observed": algorithm,
        "applicability": "candidate-requires-owner-validation", "automatic_migration": False,
        "prerequisites": prerequisites, "steps": steps, "validation": validation,
        "rollback": rollback, "blockers": blockers, "helper_commands": checks,
        "references": references,
    }


def _openssl_path(value):
    executable = shutil.which(value)
    if not executable or (os.name == "nt" and Path(executable).suffix.lower() != ".exe"):
        raise ValueError("A trusted native OpenSSL executable is required; batch launchers are not supported")
    return str(Path(executable).resolve(strict=True))


def _openssl_session(executable, timeout):
    from pqc_inventory import _run_bounded_command

    deadline = time.monotonic() + timeout

    def run(arguments, *, failure_expected=False):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("OpenSSL validation time budget exhausted")
        result = _run_bounded_command([executable, *arguments], remaining, label="OpenSSL")
        if result.returncode and not failure_expected:
            raise RuntimeError(f"OpenSSL {arguments[0]} failed (exit {result.returncode}); raw diagnostics omitted, no success assumed")
        return result

    version = run(["version"]).stdout
    match = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)(?:\s|$)", version)
    if not match or tuple(map(int, match.groups())) < (3, 5, 0):
        raise ValueError("A release build of OpenSSL 3.5 or newer is required")
    return run, ".".join(match.groups())


def check_openssl(executable, timeout):
    run, version = _openssl_session(executable, timeout)
    kem = run(["list", "-kem-algorithms"]).stdout
    signatures = run(["list", "-signature-algorithms"]).stdout
    groups = run(["list", "-tls-groups", "-tls1_3"]).stdout
    available = {
        "ML-KEM-768": bool(re.search(r"(?<![\w-])ML-KEM-768(?![\w-])", kem)),
        "ML-DSA-65": bool(re.search(r"(?<![\w-])ML-DSA-65(?![\w-])", signatures)),
        **{group: bool(re.search(rf"\b{group}\b", groups)) for group in HYBRID_GROUPS},
    }
    return {
        "openssl_version": version, "available": available,
        "checks_passed": available["ML-KEM-768"] and available["ML-DSA-65"] and any(available[g] for g in HYBRID_GROUPS),
        "scope": "local CLI capabilities only; application linkage, interoperability, FIPS validation and migration readiness are not established",
    }


def crypto_canary(executable, timeout, algorithm):
    if algorithm not in CANARY_ALGORITHMS:
        raise ValueError("Unsupported canary algorithm")
    run, version = _openssl_session(executable, timeout)
    with tempfile.TemporaryDirectory(prefix="pqc-canary-") as temp:
        root = Path(temp)
        key, public = str(root / "test-key.pem"), str(root / "test-public.pem")
        run(["genpkey", "-algorithm", algorithm, "-out", key])
        run(["pkey", "-in", key, "-pubout", "-out", public])
        if algorithm == "ML-KEM-768":
            ciphertext, first, second = (str(root / name) for name in ("ciphertext.bin", "first.bin", "second.bin"))
            run(["pkeyutl", "-encap", "-pubin", "-inkey", public, "-out", ciphertext, "-secret", first])
            run(["pkeyutl", "-decap", "-inkey", key, "-in", ciphertext, "-secret", second])
            with open(first, "rb") as stream:
                first_secret = stream.read(33)
            with open(second, "rb") as stream:
                second_secret = stream.read(33)
            if len(first_secret) != 32 or not hmac.compare_digest(first_secret, second_secret):
                raise RuntimeError("ML-KEM canary shared-secret verification failed; secret values omitted")
        else:
            message, tampered, signature = (str(root / name) for name in ("message.txt", "tampered.txt", "signature.bin"))
            Path(message).write_bytes(b"Disposable PQC migration canary; not production data.\n")
            Path(tampered).write_bytes(b"Tampered disposable canary.\n")
            run(["pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", message, "-out", signature])
            verify = ["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public, "-sigfile", signature, "-in"]
            run([*verify, message])
            rejection = run([*verify, tampered], failure_expected=True)
            if rejection.returncode != 1 or "Signature Verification Failure" not in rejection.stdout:
                raise RuntimeError("ML-DSA canary did not confirm expected tamper rejection")
    return {
        "openssl_version": version, "algorithm": algorithm, "checks_passed": True,
        "scope": "disposable local primitive canary only; no existing keys, source, application or Azure configuration migrated",
    }


def _dns_host(value):
    if len(value) > 253:
        raise ValueError("Endpoint must be a DNS hostname, not a URL or IP address")
    value = value[:-1] if value.endswith(".") else value
    if not value or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                        for label in value.split(".")):
        raise ValueError("Endpoint must be a DNS hostname, not a URL or IP address")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("Endpoint must be a DNS hostname, not a URL or IP address")


def probe_tls(executable, timeout, host, port, group, ca_file=None):
    host = _dns_host(host)
    if type(port) is not int or not 1 <= port <= 65535 or group not in HYBRID_GROUPS:
        raise ValueError("Invalid endpoint port or hybrid group")
    run, version = _openssl_session(executable, timeout)
    command = ["s_client", "-connect", f"{host}:{port}", "-servername", host,
               "-verify_hostname", host, "-verify_return_error", "-tls1_3",
               "-groups", group, "-brief", "-no_ign_eof"]
    if ca_file:
        ca_path = Path(ca_file).resolve(strict=True)
        if not ca_path.is_file():
            raise ValueError("CA file must be a local regular file")
        command.extend(["-CAfile", str(ca_path)])
    result = run(command)
    output = result.stdout + "\n" + result.stderr
    if (not re.search(r"(?m)^\s*Protocol version: TLSv1\.3\s*$", output)
            or not re.search(r"(?m)^\s*Verification: OK\s*$", output)
            or not re.search(rf"(?m)^\s*Negotiated TLS1\.3 group: {re.escape(group)}\s*$", output)):
        raise RuntimeError("Could not confirm certificate-verified TLS 1.3 and the requested hybrid group; raw handshake omitted")
    return {
        "openssl_version": version, "host": host, "port": port, "group": group,
        "checks_passed": True,
        "scope": "one forced-group, certificate-verified client-to-endpoint connection; not default negotiation, origin TLS or PQ certificate signatures",
    }


def export_plan(report_dir, output, finding_ids=()):
    from pqc_inventory import (
        OUTPUT_MARKER, _markdown_text, _strict_json, finding_id, finding_metadata,
        verify_report, write_text_atomic,
    )

    report_dir = Path(report_dir).resolve(strict=True)
    manifest = verify_report(report_dir)
    path = report_dir / "findings.json"
    if path.stat().st_size > 64_000_000:
        raise ValueError("Inventory report exceeds the 64 MB migration input limit; split the inventory")
    try:
        report = _strict_json(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("Invalid inventory report JSON") from None
    if (not isinstance(report, dict) or report.get("read_only") is not True
            or any(report.get(key) != manifest[key] for key in ("run_id", "schema_version", "collection_status"))
            or not isinstance(report.get("scope"), list)
            or any(not isinstance(value, str) or len(value) > 8192 for value in report["scope"])
            or not isinstance(report.get("coverage", []), list)
            or any(not isinstance(value, dict) for value in report.get("coverage", []))
            or not isinstance(report.get("findings"), list) or len(report["findings"]) > 20_000):
        raise ValueError("Inventory report does not match the verified bundle contract")
    python_statuses = []
    for source in report.get("coverage", []):
        if source.get("source") != "repository":
            continue
        analysis = source.get("analysis")
        python = analysis.get("python_ast") if isinstance(analysis, dict) else None
        status = python.get("status") if isinstance(python, dict) else None
        python_statuses.append(status if status in ("complete", "partial", "not-applicable") else "unknown")
    python_status = (
        "partial" if "partial" in python_statuses else "unknown" if "unknown" in python_statuses else
        "complete" if "complete" in python_statuses else "not-applicable" if report.get("coverage") else "unknown"
    )
    selected, known = [], set()
    for finding in report["findings"]:
        if (not isinstance(finding, dict) or finding.get("source") not in ("repository", "azure")
                or not all(isinstance(finding.get(key), str) for key in ("id", "rule", "status"))
                or not re.fullmatch(r"finding-[0-9a-f]{24}", finding["id"])
                or finding["id"] != finding_id(finding) or finding["id"] in known):
            raise ValueError("Invalid or repeated finding identity in inventory report")
        known.add(finding["id"])
        subject = finding.get("resource_id") if finding["source"] == "azure" else finding.get("file")
        if not isinstance(subject, str) or len(subject) > 8192:
            raise ValueError("Invalid finding subject metadata")
        if finding_ids and finding["id"] not in finding_ids:
            continue
        selected.append({
            "finding_id": finding["id"], "source": finding["source"], "subject": subject,
            "plan": migration_plan({**finding, **finding_metadata(finding)}),
        })
    if set(finding_ids) - known:
        raise ValueError("Requested finding ID is not in the inventory report")
    if verify_report(report_dir) != manifest:
        raise ValueError("Inventory report changed while planning")
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    write_text_atomic(output / OUTPUT_MARKER, json.dumps({"tool": "PQC migration planning", "run_id": report["run_id"]}) + "\n")
    plan = {
        "plan_schema_version": "1.0", "catalog_version": CATALOG_VERSION,
        "documentation_checked": DOCUMENTATION_CHECKED, "inventory_run_id": report["run_id"],
        "inventory_scope": report["scope"],
        "inventory_collection_status": report["collection_status"],
        "inventory_python_ast_status": python_status,
        "deployment_authorized": False, "plans": selected,
        "limitations": [
            "Candidate guidance only. Resolve incomplete inventory and unknown ownership/runtime/purpose before deployment.",
            "Python syntax analysis is bounded, not whole-program proof; other languages remain lexical-only. Review AST gaps separately from collection status.",
            "No commands from the report are executed. This plan is not a signed artifact or proof of application/provider support.",
            "Existing credentials, keys, signatures and ciphertexts are never automatically converted or overwritten.",
        ],
    }
    write_text_atomic(output / "migration-plan.json", json.dumps(plan, indent=2) + "\n")
    lines = ["# Candidate migration plan", "", f"Inventory run: {report['run_id']}",
             f"Inventory collection: {report['collection_status']}",
             f"Inventory Python AST analysis: {python_status}; other languages remain lexical-only.",
             *[f"Inventory scope: {_markdown_text(value)}" for value in report["scope"]],
             f"Documentation checked: {DOCUMENTATION_CHECKED}", "",
             "Planning only; no deployment authorized. Re-check current provider/runtime documentation before changes.",
             "Resolve incomplete inventory before treating this plan as comprehensive.", ""]
    for item in selected:
        entry = item["plan"]
        lines += [f"## {_markdown_text(entry['title'])}", "",
                  f"- Finding: {item['finding_id']}", f"- Subject: {_markdown_text(item['subject'])}",
                  f"- Kind/path: {entry['kind']} / {entry['path_id']}", ""]
        for field in ("prerequisites", "steps", "validation", "rollback", "blockers", "helper_commands"):
            lines += [f"### {field.replace('_', ' ').title()}", "",
                      *[f"- {_markdown_text(value)}" for value in entry[field]], ""]
        lines += ["### References", "", *[f"- <{url}>" for url in entry["references"]], ""]
    write_text_atomic(output / "migration-plan.md", "\n".join(lines))
    return plan


def _timeout(value):
    number = int(value)
    if not 1 <= number <= 300:
        raise ValueError("validation timeout must be from 1 to 300 seconds")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="Candidate migration plans and opt-in validation; never production deployment")
    sub = parser.add_subparsers(dest="command", required=True)
    plan = sub.add_parser("plan", help="export guidance from a verified inventory bundle; no commands executed")
    plan.add_argument("--report", required=True, help="directory containing a schema 2.1/2.2/2.3 inventory and integrity manifest")
    plan.add_argument("--out", required=True, help="new, separate output directory; existing directories are refused")
    plan.add_argument("--finding-id", action="append", default=[], help="select one finding; repeat to select more")
    check = sub.add_parser("check-openssl", help="inspect local OpenSSL capabilities only")
    canary = sub.add_parser("canary", help="disposable local primitive tests; never converts existing keys")
    canary.add_argument("--algorithm", choices=CANARY_ALGORITHMS, required=True)
    probe = sub.add_parser("probe-tls", help="one authorized, certificate-verified hybrid TLS probe; no application traffic")
    probe.add_argument("--host", type=_dns_host, required=True, help="explicit authorized DNS hostname; never inferred from findings")
    probe.add_argument("--port", type=int, default=443)
    probe.add_argument("--group", choices=HYBRID_GROUPS, default=HYBRID_GROUPS[0])
    probe.add_argument("--ca-file", help="optional trusted CA bundle for this one probe")
    for command in (check, canary, probe):
        command.add_argument("--openssl", default="openssl", help="trusted native OpenSSL 3.5+ executable")
        command.add_argument("--timeout", type=_timeout, default=30, help="shared validation time budget, 1..300 seconds")
        command.add_argument("--execute", action="store_true", help="explicitly run this check; probe-tls authorizes network contact to the named host")
    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            result = export_plan(args.report, args.out, args.finding_id)
            print(f"Wrote {len(result['plans'])} candidate plans; inventory collection: {result['inventory_collection_status']}; no deployment authorized")
            return 0
        if args.command == "probe-tls" and not 1 <= args.port <= 65535:
            raise ValueError("Endpoint port must be from 1 to 65535")
        if not args.execute:
            print(f"Dry run: {args.command}; no process or network request executed. Add --execute only after reviewing scope and authorization.")
            return 0
        executable = _openssl_path(args.openssl)
        if args.command == "check-openssl":
            result = check_openssl(executable, args.timeout)
        elif args.command == "canary":
            result = crypto_canary(executable, args.timeout, args.algorithm)
        else:
            result = probe_tls(executable, args.timeout, args.host, args.port, args.group, args.ca_file)
        print(json.dumps(result, indent=2))
        return 0 if result["checks_passed"] else 2
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: migration planning/validation failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("error: migration validation interrupted; no successful migration is claimed", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
