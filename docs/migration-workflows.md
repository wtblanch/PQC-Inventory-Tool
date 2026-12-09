# Candidate migration workflows

The scanner attaches a playbook to every finding; `pqc_migrations.py` exports these into a reviewable plan and provides opt-in validation tools. These are candidate migration paths, not automatic changes or proof that a lexical or syntax observation is production crypto use. Export accepts verified report schemas 2.1, 2.2 and 2.3 and retains collection and Python AST analysis status separately. Unresolved Python algorithm selectors stay purpose-review triage; older inventories without AST accounting have unknown analysis coverage.

Documentation was checked on **2026-12-08**. Revalidate service, library, platform and API support before any change. An algorithm standard is not proof that a specific module is FIPS validated, that your service supports it, or that its consumers can interoperate.

## What is actionable

| Observation | Candidate path | Executable support and boundary |
| --- | --- | --- |
| Front Door custom domain | Review Standard/Enhanced/Custom key exchange policy and client-to-edge hybrid TLS | Helper can verify a named endpoint/group. Standard already includes hybrid groups by default; no policy write is generated. |
| Confirmed SQL/APIM legacy TLS settings | Client-compatible TLS/protocol hardening | Existing opt-in experimental PowerShell apply/undo; not a PQC migration. Unknown settings get no invented update. |
| Key Vault, Application Gateway or other service inventory gaps | Authorized service-specific key/TLS inventory and provider-supported rotation design | Planning only. No assumed PQ algorithm support or unsupported Azure API writes. |
| ECDH/X25519/key-agreement reference | Supported TLS 1.3 hybrid groups, or an approved authenticated ML-KEM protocol/key schedule | Local OpenSSL capability/canary checks and opted-in endpoint validation; no automatic application/library upgrade. |
| ECDSA/Ed25519/signature reference | ML-DSA evaluation with all signing/verifying consumers | Disposable signature/tamper canary. Application formats, trust and key lifecycle must be redesigned/validated before cutover. |
| Generic RSA/EC reference | Confirm signature, key transport/agreement, encryption, certificate or false-positive purpose first | No algorithm replacement selected automatically. |
| Kyber/Dilithium/SPHINCS+ draft use | Evaluate ML-KEM/ML-DSA/SLH-DSA interfaces and standardized encodings | Planning only; no assumed key/ciphertext/signature format compatibility. |
| MD5/SHA-1 or key headers | Purpose-specific hygiene or incident triage | No blind hash substitutions or restoration of exposed credentials. |

## Review a generated plan

Run from the checkout containing both Python files:

```powershell
python .\pqc_migrations.py plan --report C:\reports\inventory --out C:\reports\migration-review-01
```

For macOS/Linux use:

```sh
python3 ./pqc_migrations.py plan --report ./inventory --out ./migration-review-01
```

The input must be a trusted, manifest-backed schema 2.1/2.2 inventory. The helper verifies it, validates finding identities, recomputes the catalog guidance and checks the bundle again before writing. Unsigned hashes provide integrity, not authenticity. Embedded commands or plans are never executed. Input is capped at 64,000,000 bytes/20,000 findings; split large inventories deliberately.

Use `--finding-id` repeatedly to select findings. Unknown IDs and existing output directories are errors. Output contains `migration-plan.json`, `migration-plan.md` and the report-directory marker that makes later source scans prune this generated tree. Exported plans are not scanner report bundles and are not inputs to `pqc_inventory.py verify`; retain the original inventory bundle alongside them.

The plan preserves source run ID and collection status, owner-validation requirements, blockers, prerequisites, steps, validation and rollback guidance. Exporting an intact partial/failed/unknown inventory is allowed for triage, but does not make it complete. No plan grants deployment approval. Each plan's helper commands intentionally omit `--execute` and use `example.invalid` as an endpoint placeholder.

## Application migration workflow

1. Confirm real purpose and production reachability. Record the actual linked library/runtime, service/client owners, data-protection or signature lifetime and all persisted/wire formats. An installed `openssl` executable can be different from the library linked into Python, Java, .NET, a proxy or a native application.
2. Select a provider-supported design. For TLS prefer a supported standardized hybrid group rather than constructing a custom combiner. For non-TLS ML-KEM use an approved authenticated protocol and key schedule: a KEM establishes a shared secret; it is not bulk encryption or a signature. For ML-DSA establish verifier/trust/format support before generating production signing keys.
3. Use a staged test deployment with versioned key IDs, formats and authenticated negotiation. Existing RSA/EC keys and historical signatures cannot be converted by renaming algorithms. Do not silently downgrade after signature verification, authentication or decapsulation errors. Draft formats must not be relabeled as standardized encodings.
4. Validate performance, message/handshake size, peer interoperability, tamper rejection, rollback, old-data decryption and historical-signature verification as applicable. A local primitive canary tests none of the application-specific integration by itself.
5. Canary deploy under change control and monitor real clients. Preserve historical readers/verifiers and keys needed for retention. Any classical fallback needs explicit risk acceptance and monitoring, not a hidden success path.

OpenSSL 3.5+ exposes ML-KEM/ML-DSA primitives and hybrid TLS groups. Use a maintained, fully patched vendor build: the minimum feature version is not a security approval. This does not instruct the script to install or replace your system libraries. Choose supported vendor packages and upgrade the owning application through its normal release process.

.NET 10 adds PQ primitives but relies on platform crypto support. Check `MLKem.IsSupported`/`MLDsa.IsSupported` on the actual deployment platform and review current experimental API diagnostics and the support table. Do not infer Apple, Windows or Linux support simply from a .NET version, and do not assume a .NET primitive automatically changes TLS behavior.

## Use the validation helper

All three validation commands **default to dry-run**, without subprocess or network execution. `--execute` runs only the named operation. Use a trusted native OpenSSL 3.5+ executable; pass its path through `--openssl` when needed. Batch launchers are refused on Windows. The shared process budget defaults to 30 seconds; `--timeout` accepts 1-300 seconds. Pipe output is bounded and raw output is not printed on failures.

```powershell
python .\pqc_migrations.py check-openssl --execute
python .\pqc_migrations.py canary --algorithm ML-KEM-768 --execute
python .\pqc_migrations.py canary --algorithm ML-DSA-65 --execute
```

`check-openssl` reports only allowlisted capability names/version and whether the selected local baseline is available. Missing capabilities return exit 2. A pass establishes neither application linkage nor compliance/readiness.

The canaries create fresh **disposable test keys** in a temporary directory, never import an existing key and never receive production data. ML-KEM checks encapsulation/decapsulation produce the same 32-byte secret. ML-DSA signs/verifies a synthetic message and requires expected tamper rejection. Output contains no private keys, ciphertexts, signatures or shared-secret values. Temporary files are removed on normal completion and handled exceptions; a hard crash may leave temporary test files. Removal is not guaranteed secure erasure. Never reuse these test keys as production credentials.

### Optional endpoint check

Replace the reserved placeholder with an endpoint you are explicitly authorized to contact:

```powershell
# Preview only.
python .\pqc_migrations.py probe-tls --host example.invalid --group X25519MLKEM768

# After replacing the hostname and authorizing the connection:
# add --execute to the reviewed command.
```

The helper takes DNS names, not URLs/IPs, and supports `--port` and an optional trusted `--ca-file` for this single probe. It does not infer a hostname from resource names, enumerate targets, send HTTP requests, disable certificate validation, use client credentials or fall back to classical key exchange.

The probe requires successful OpenSSL exit, certificate/hostname verification, TLS 1.3 and an explicit negotiated-group confirmation. It checks one forced group: `X25519MLKEM768`, `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`. An absent/unrecognized confirmation is a failure, never an inferred pass. An incompatible group may fail even when a different hybrid group is supported. It is not a test of default negotiation, all client populations, origin TLS or post-quantum certificate signatures.

Helper exit 0 means the requested check passed, or the explicitly labeled dry-run/plan export completed. Exit 2 means invalid input, unavailable capabilities, failed checks or I/O errors; exit 130 means interruption. Inspect output scope/status, not just exit zero.

## Azure rollout boundary

Front Door Standard/Premium's documented Standard key exchange policy already includes hybrid groups for new and existing profiles. Default Front Door domains always use Standard and cannot customize it. Custom domains can select policies; Enhanced excludes X25519-based groups. Hybrid groups require TLS 1.3. Keep a classical group if TLS 1.2 clients must connect, and test actual consumers and middleboxes before any policy restriction.

Front Door client-to-edge policy does not configure the separate edge-to-origin connection. No Front Door policy writer is generated without a verified API contract, observed current state and a scoped deployment/rollback design.

The existing SQL/APIM scripts can perform only their documented, experimental legacy-protocol changes after explicit opt-in, confirmation and state/drift checks. They do not enable PQ key exchange, provide atomic concurrency protection or establish application compatibility. Use their exact current report links and preserve saved state. Do not restore exposed keys or delete data-retention keys as a generic rollback.

## First-party references

- [Microsoft PQC readiness guidance](https://learn.microsoft.com/en-us/security/saf/foundations/post-quantum-cryptography-readiness)
- [Front Door TLS key exchange policy and connection scope](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy)
- [.NET cross-platform PQ cryptography support](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography#post-quantum-cryptography)
- [OpenSSL 3.5 algorithm/group listing](https://docs.openssl.org/3.5/man1/openssl-list/)
- [OpenSSL 3.5 key encapsulation and signature operations](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
- [OpenSSL TLS client verification and group options](https://docs.openssl.org/3.5/man1/openssl-s_client/)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
