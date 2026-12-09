# PQC Inventory

A read-only, evidence-first post-quantum readiness inventory for Azure subscriptions and local repositories. It combines Azure resource inventory, repository pattern scanning and bounded Python syntax analysis, and emits JSON, Markdown, and standalone HTML reports. It does not change Azure resources or edit scanned files.

Use it to start a cryptographic inventory and migration conversation: identify candidate classical algorithms in source, observe selected Azure TLS settings, assign follow-up ownership, and make collection gaps visible. A finding is evidence to investigate, not proof of vulnerable use. A report with no findings is not a PQC-readiness certification.

The scanner uses only the Python standard library. Azure access is optional: repository-only scans run locally without Azure CLI or a cloud login. Generated remediation scripts are separate, opt-in artifacts and are never executed by a scan.

**Release profile:** version 0.5.0 adds Python AST observations and explicit syntax-analysis coverage to **read-only inventory and reporting**, alongside candidate migration playbooks and a separately invoked validation helper for Windows, Linux and macOS. Remediation is experimental, disabled by default, and outside that profile. Offline validation does not replace operational acceptance against your authorized Azure environment; see [production operation and acceptance](docs/production-operation.md). This is not a PQC certification or an unconditional production-readiness guarantee.

## What's new in 0.5.0

Python scanning now combines the existing lexical rules with the standard library's abstract syntax tree (AST). No extra dependency, configuration flag or execution of scanned code is required.

| Change | What it means |
| --- | --- |
| Alias-aware Python calls | Recognizes selected crypto APIs through imported module/member aliases and callable assignments. |
| Multiline calls and bounded constants | Resolves supported algorithm arguments across lines, including short string concatenations and bound algorithm lists. |
| More precise observation metadata | Labels supported calls `syntax-resolved-api` and distinguishes signature, key-agreement and unknown-purpose evidence without claiming runtime execution. |
| Explicit unknowns and fallback | Dynamic selectors become unknown `crypto-api-review` findings. Parser/analysis gaps retain lexical findings and are reported separately from text collection. |
| Updated reports and migration export | Schema `2.3` includes Python analysis coverage and canonical API metadata; exported plans preserve the analysis status and keep unresolved calls in triage. |

**Scope:** Python is the first syntax-aware language. C#/.NET, JavaScript/TypeScript, Java, Go, C/C++ and Rust still use lexical patterns. Cross-file wrappers and runtime behavior are not resolved. See [Python syntax analysis](#python-syntax-analysis) for supported behavior and limits, and [coverage and exit status](#coverage-schema-and-exit-status) before using results in automation.

## Features at a glance

- Repository observations with minimized token, line and column evidence, deterministic ordering, and stable finding IDs.
- Python import/callable aliases, multiline calls and bounded algorithm constants resolved with the standard-library AST; explicit lexical fallback and unresolved-selector accounting.
- Explicitly scoped Azure Resource Graph inventory with bounded pagination, transient-only retries and allowlisted evidence.
- Collection accounting that distinguishes successful collection from exclusions, unreadable files, failed pages and unknown service settings.
- JSON for downstream processing, Markdown for review, and a self-contained HTML dashboard with visual breakdowns, combined filters, search and light/dark themes.
- Category, cryptographic-purpose and confidence breakdowns; prioritized follow-up steps and explicitly unknown migration-planning fields.
- Finding-specific Azure/application migration playbooks, with prerequisites, staged steps, validation, rollback, blockers and dated documentation references.
- Per-source collection budgets, report-writer exclusion, completed-bundle integrity verification, and offline cross-platform CI.
- Experimental SQL/APIM remediation and undo scripts only when explicitly requested, with saved rollback state and post-update verification.

## Requirements

- Python 3.10+ (standard library only)
- Azure CLI and its `resource-graph` extension only for Azure scans
- An Azure login with Reader access at the selected subscription scope for the intended resource inventory
- PowerShell 7+ only if you intend to run generated remediation/undo scripts
- A trusted native OpenSSL 3.5+ executable only for the optional migration helper's executable capability checks, disposable crypto canaries or explicitly authorized TLS probe

On Windows, Azure scanning supports the installed Azure CLI MSI layout (`wbin\az.cmd` with its adjacent `python.exe` runtime), or a directly executable `az.exe`. The scanner invokes that runtime without a command shell so continuation tokens stay opaque; unsupported `.cmd`/`.bat` layouts fail explicitly. Repository-only scans have no Azure CLI requirement on any platform.

Azure Resource Graph requires read access to the queried resources; results are limited by the signed-in identity's permissions. A successful response cannot establish visibility into resources that identity cannot read. Use subscription-scoped Reader for the intended coverage and have an administrator confirm access when coverage matters. The scan does not enumerate Key Vault keys and does not need Key Vault data-plane access. Applying generated scripts requires separate write permissions for the particular SQL server or APIM service; Reader is not sufficient.

For Azure use, prepare the CLI explicitly:

```powershell
az login
az extension add --name resource-graph
az account list --output table
```

These are setup commands for you to run; the Python scanner does not log in, select an account, or grant permissions. Use the actual subscription UUID from the account list. CLI extension setup can require internet access; repository-only scans do not require these steps. The scanner disables Azure CLI dynamic extension installation and telemetry for its child process: preinstall the extension, resolve CLI authentication first, and use a trusted CLI installation.

## Quick start

Run commands from the downloaded or cloned project directory. Keep `pqc_inventory.py`, `pqc_python.py` and `pqc_migrations.py` together; all use only the standard library and there is no package installation step. Scan only source trees and subscriptions you are authorized to inspect. Choose a separate output directory rather than mixing reports with source.

### Windows PowerShell

Repository only:

```powershell
python .\pqc_inventory.py scan --repo C:\src\my-app --out .\pqc-report
```

Azure only:

```powershell
python .\pqc_inventory.py scan --subscription 11111111-2222-4333-8444-555555555555 --out .\azure-report
```

Combined inventory:

```powershell
python .\pqc_inventory.py scan --repo C:\src\my-app --subscription 11111111-2222-4333-8444-555555555555 --out .\combined-report
$LASTEXITCODE
```

### macOS or Linux shell

```sh
# Repository only
python3 pqc_inventory.py scan --repo "$HOME/src/my-app" --out ./pqc-report

# Azure only
python3 pqc_inventory.py scan --subscription 11111111-2222-4333-8444-555555555555 --out ./azure-report

# Combined
python3 pqc_inventory.py scan --repo "$HOME/src/my-app" --subscription 11111111-2222-4333-8444-555555555555 --out ./combined-report
echo $?
```

Replace the example paths and subscription UUID. At least one of `--subscription` or `--repo` is required; each accepts one target. Azure scans call `az graph query` using the current Azure CLI login with the subscription passed explicitly. The scanner never selects a subscription implicitly.

| Option | Meaning |
| --- | --- |
| `--repo` | Local source directory to inspect; no Git history is required or scanned. |
| `--subscription` | One explicit Azure subscription UUID, using the current Azure CLI login. |
| `--out` | Report directory; defaults to `./pqc-report`. |
| `--timeout` | Cooperative collection budget in seconds **per source**; default `300`. |
| `--max-entries` | Repository file/directory entries enumerated; default `100000`. |
| `--max-findings` | Maximum findings **per source**, from `1` to `10000`; default `10000`. |
| `--experimental-remediation-scripts` | Generate experimental scripts for eligible findings; **off by default**, never executed by scanning. |
| `--help` | Show help; use `python pqc_inventory.py scan --help` for scan options. |

Use `python pqc_inventory.py --version` for the tool and report-schema versions. For larger approved inventories, increase time/entry budgets explicitly or split the source scope; hitting a safety limit makes collection incomplete, never a successful truncated scan.

## Reading the reports

Start with collection status and coverage, then inspect the separate **Python AST analysis** status for repository sources before triaging findings by severity and category. Complete text collection can coexist with partial Python analysis; an exit code of zero is not proof that syntax analysis completed. Review possible private-key material through the owning security process without copying its contents. Treat TLS/hash hygiene separately from classical quantum exposure: raising a TLS floor does not provide post-quantum key exchange.

Outputs are `findings.json`, `report.md`, `report.html`, and `report-manifest.json` under the requested output directory. All three report formats include scope, collection coverage, severity/category/purpose/confidence breakdowns, limitations, and prioritized next steps. The standalone HTML dashboard presents collection status, factual metric cards, per-source coverage and observation-mix charts before the triage workspace. Counts are inventory facts, not readiness or compliance scores.

In the HTML workspace, combine a keyboard-accessible severity button with source/category filters and a case-insensitive search of observed rule, algorithm, location, status, minimized evidence and resolved Python API name. Select the same severity again to turn it off, or use **Clear filters** to reset all four controls. Charts and metric cards always describe the entire report; the live result count describes the filtered findings. Each finding has a stable permalink and expandable evidence, owner-planning fields and a structured candidate playbook with prerequisites, proposed steps, validation, rollback, blockers and reference links.

The dashboard adapts to narrow screens and includes a **Dark mode** toggle, visible keyboard focus, reduced-motion support and print styling. Its styles and behavior are embedded: no remote fonts, chart libraries, analytics or network requests are needed to view or filter it. Reference links are only followed when you choose them. With JavaScript disabled, all findings remain readable; filters and theme switching are unavailable. Filter/theme choices are temporary view state, not edits to inventory data or persisted triage.

Owner, triage, data-protection lifetime and dependency/client compatibility start as explicitly unknown or unreviewed; they are questions for the owning team, not inferred facts. There is no baseline-comparison feature or persistence of manually edited planning fields: export triage into your own tracking process.

Reports can include resource names, IDs, hostnames, repository roots, relative file paths, line numbers and one-based token columns (end column is exclusive). Repository evidence contains matched tokens or allowlisted canonical Python API/algorithm metadata, never whole source lines, arbitrary call arguments or key bodies. Decode/read/parser diagnostics contain reason codes and paths, not exception messages or source bytes. Store and share reports according to your organization's data handling rules.

Verify a completed bundle before ingestion or sharing:

```powershell
python .\pqc_inventory.py verify --out .\pqc-report
```

On macOS/Linux use `python3 pqc_inventory.py verify --out ./pqc-report`. Verification checks artifact paths, byte counts and SHA-256 hashes against the manifest published last, with a 1,000,000,000-byte aggregate verification cap. It returns `0` for an intact bundle, even when its recorded collection status is partial/failed/unknown; inspect that status separately. It returns `2` for missing, altered, locked, over-limit or malformed bundles. Hashes detect corruption or mixed runs, **not authenticity, malicious replacement of the whole bundle, or collection completeness**. Do not edit the reports in place and expect verification to succeed.

### Example reports (synthetic data)

These screenshots are fresh browser captures of version **0.5.0 / schema 2.3**, with experimental scripts disabled. They use **synthetic demonstration data only**: no real repository or Azure environment was scanned. Python AST observations were parsed from disposable example strings; resource metadata and coverage counts are illustrative fixtures. The sample contains six findings: one high, three review, one informational and one unknown. Its `complete` collection status and six scanned items describe the fixture, not a real environment or a clean/compliant result. Python analysis is separately **partial** because one recognized API has an unresolved algorithm.

**HTML: dashboard overview**

The dashboard opens with explicit collection status and factual summary cards. Candidate pathways include triage and hygiene guidance; their count is not a measure of PQC readiness.

![Version 0.5.0 synthetic dashboard with complete collection and cards for six observations, one high or critical finding, six scanned items and six candidate pathways](docs/images/dashboard-overview-da3510a3.png)

**HTML: filtered triage workspace**

Searching for **SHA1** narrows the sample to a Python hash observation resolved through an import alias and a concatenated algorithm name. The card identifies `hashlib.new`, labels its confidence `syntax-resolved-api`, and explicitly avoids claiming execution. Search, source and category controls can be combined with severity filtering. The screenshots are static; interaction is available when you open a generated `report.html` in a browser.

![Schema 2.3 triage workspace filtered to one SHA1 finding with syntax-resolved API metadata, search controls, risk context and remediation guidance](docs/images/dashboard-findings-bc6eef10.png)

<details>
<summary><strong>More dashboard views: AST coverage, unresolved algorithms and dark-mode migration guidance</strong></summary>

**Collection coverage and observation mix**

Per-source counts sit alongside category, cryptographic-purpose and confidence breakdowns. The repository card distinguishes **complete collection** from **partial Python AST analysis**: three examples analyzed, zero fallback files and one unresolved API call. The confidence chart includes three syntax-resolved API observations. Collection diagnostics and scope remain expandable; the bars describe observations, not confirmed exposure.

![Synthetic collection cards showing complete repository collection but partial Python AST analysis, alongside category, purpose and confidence counts](docs/images/dashboard-coverage-f9ef08ac.png)

**Unresolved algorithm: review, not a vulnerability assertion**

The dynamic-selector example identifies `hashlib.new` but leaves its algorithm and severity unknown. Expanded evidence contains only the canonical API and a null algorithm; source arguments are not disclosed. This unresolved call is why the fixture's Python analysis status is partial.

![Python crypto API review finding with unknown algorithm and severity, explicit uncertainty and minimized canonical evidence](docs/images/dashboard-unresolved-b25a5d29.png)

**Dark theme and candidate migration playbook**

This close-up shows the expanded candidate ML-DSA playbook for the syntax-resolved `Ed25519` example in dark mode. It separates prerequisites, staged steps, validation, rollback, blockers and dry-run helper commands. No command was executed by opening the report.

![Dark-theme candidate ML-DSA migration playbook with prerequisites, staged steps, validation, rollback, blockers and dry-run helper commands](docs/images/dashboard-migration-dark-99aa95ff.png)

</details>

<details>
<summary><strong>Markdown export: source preview</strong></summary>

Current `report.md` source preview from version 0.5.0/schema 2.3. It shows synthetic scope, collection counts, separate Python analysis coverage and the beginning of the finding breakdowns. The preview heading and yellow synthetic-data banner belong to the screenshot viewer, not to the exported file.

![Schema 2.3 Markdown source preview with synthetic scope, complete collection and separate partial Python AST analysis coverage](docs/images/sample-markdown-report-7eb0d672.png)

</details>

<details>
<summary><strong>JSON export: machine-readable report</strong></summary>

Current `findings.json` preview from version 0.5.0/schema 2.3, including explicit synthetic scope, read-only status and repository `analysis.python_ast` accounting. This screenshot shows the beginning of the file, including the partial-analysis status and unresolved-call count. The preview heading and yellow banner belong to the screenshot viewer.

![Synthetic JSON export showing schema 2.3, version 0.5.0, read-only scope and Python AST coverage with one unresolved call](docs/images/sample-json-report-282531a6.png)

</details>

## Coverage, schema and exit status

JSON schema version `2.3` adds repository `coverage[].analysis` accounting and minimized `analysis` metadata on syntax-resolved Python findings. Version 2.2 added a `migration_plan` candidate playbook to each finding. Version 2.1 introduced `operational_profile`, `experimental_remediation_scripts`, `integrity_manifest`, and collection budget/retry counters. Verification and migration export accept manifest-backed schemas 2.1, 2.2 and 2.3. **Behavior change from 0.2.0:** scripts are no longer generated by default; Python API callers must pass `experimental_scripts=True` to `write_report` if they deliberately need experimental artifacts.

Findings carry `id`, `category`, `crypto_purpose`, `algorithm`, `confidence` and `planning`. IDs are SHA-256-derived, independent of list order and generation time. Repository identity includes the resolved root, relative file, line, column, rule and minimized evidence; moving a checkout or changing those fields changes IDs. An overlapping lexical callee observation is enriched rather than counted twice, retaining its original token/ID when its rule stays unchanged. New AST observations use canonical API/algorithm evidence rather than argument values. Azure IDs use case-normalized resource identity plus rule, so a setting change retains the finding ID. The tool version and report schema version are separate.

Each requested source reports:

- `discovered`, `scanned`, `excluded` and `failed`: discovered files/links or resource rows and their collection outcomes. An unreadable entry is counted as a discovered failure. An Azure resource with unrecognized interpretation fields is failed, although a conservative unknown finding may still be retained.
- `collection_errors`: failures whose missing item count is unknowable, such as an unreadable directory, failed query/page, missing target or pagination safety stop. These are separate from failed item counts.
- `reasons`, up to 100 path/reason-only `diagnostics`, `pruned_directories`, declared `limits`, and Azure `pages`/`retries`. Reason counts remain complete even if the diagnostic list is capped.
- Repository `entries_enumerated`, `bytes_read` (successfully returned reads, including subsequently rejected decoding), and `bytes_budgeted` (reserved before each attempted read, including failed attempts). The conservative byte budget prevents repeatedly changed/unreadable files bypassing the read cap.
- Repository `analysis.lexical_files` and `analysis.python_ast`: `attempted_files`, `analyzed_files`, `fallback_files`, `unresolved_calls`, declared AST `limits`, reason counts and up to 100 path/reason-only fallback diagnostics. Python analysis is `partial` if any file falls back or any recognized selector remains unresolved; `complete` means the bounded declared analysis finished, not complete semantic coverage. `not-applicable` means no Python file reached AST processing and never overrides collection failures. These fields are displayed separately in Markdown/HTML, not folded into the collection status.

`complete` means the declared collection policy finished, **not** complete cryptographic coverage or a clean/compliant result. `partial` means some items were collected but other items or operations failed. `failed` means no items were successfully collected and collection encountered an error. Empty, readable targets can be complete. An unsupported-extension-only tree can be complete with zero scanned files; review exclusions before relying on any absence of findings. The overall status is partial if any requested source is incomplete while another collected successfully; it is failed if every source failed. Direct `write_report` callers that supply no coverage get `unknown`, never assumed-complete coverage.

For `scan`, exit `0` means all requested collections completed, regardless of finding severities. Exit `2` means invalid arguments, incomplete/failed collection, or report-writing failure. Ctrl+C returns `130` without claiming a new successful report. Collection errors are surfaced on stderr; reports retain successful evidence from other sources and earlier Azure pages when output can be written. Always inspect the exit code **and** coverage, not just the finding count.

Python syntax/analysis fallback retains lexical collection behavior and can therefore return `0` with `collection_status: complete` but `analysis.python_ast.status: partial`; the CLI also emits a warning. If syntax coverage is an acceptance requirement, gate on the Python analysis status separately. AST timeouts and finding-limit exhaustion still stop collection with exit `2`.

Files are atomically replaced individually, not as a multi-file transaction. An exclusive `.pqc-inventory.lock` rejects concurrent writers to the same output directory. The old manifest is invalidated before publication and a new one written only after every artifact succeeds. An interrupted writer may leave mixed files or a stale lock: do not consume them as a completed run. Confirm no writer is active, preserve evidence as required, then use a **new output directory** or deliberately recover the old one; never automatically remove another process's lock.

Traversal prunes `.git`, `.hg`, `.svn`, `node_modules`, `vendor`, `target`, `dist`, `build`, `.venv` and `venv`. Their contents are not enumerated or counted as discovered files. Observed symlinks and Windows reparse points are excluded, not followed. Unsupported extensions are intentionally excluded; eligible files exceeding 2,000,000 bytes, invalid UTF-8, unreadable or concurrently changed files make collection incomplete. File identities and size/modification times are checked around reads; this is not protection against a hostile filesystem. Default collection limits are 100,000 enumerated entries, a fixed 250,000,000-byte attempted-read budget, 10,000 findings and 300 seconds per source. Time checks are cooperative between operations; blocked OS calls and process cleanup are not hard real-time bounded.

Findings are deterministically ordered. The current output tree and earlier output directories bearing `.pqc-inventory-output` (or the legacy three-report bundle) are excluded. If output is the source root, generated report/manifest/lock files and the `scripts` tree are excluded instead. Do not mix hand-maintained source files into report directories.

Azure collection validates subscription UUID syntax, response/row structure, identity, properties and allowlisted interpretation values. Explicit `count` and `total_records` (or `totalRecords`) are required. It follows CLI `skip_token` (also accepting REST-style token spellings), up to 100 pages of 1,000 resources, with repeated-token/resource, control-character, empty-continuation and changing-total safeguards. Each child process has a maximum 60-second timeout within the source budget, with stdout capped at 16,000,000 bytes and stderr at 64,000 bytes. Only explicit transient service errors (`TooManyRequests`, `Throttled`, `Throttling`, `ServiceUnavailable`, `GatewayTimeout`, `InternalServerError`, `RequestTimeout`) are retried, at most twice with 1/2-second backoffs and only within budget. Authentication, malformed JSON, local process timeouts and ambiguous failures are not retried. Raw service bodies and arbitrary resource properties are not copied into evidence.

Resource Graph is eventually consistent and pagination is not an immutable snapshot. Permission-filtered omissions cannot be detected from row counts alone. Missing service settings remain unknown; unrecognized SQL TLS-floor values are never classified as confirmed legacy settings.

## Migration plans and usable validation script

Each JSON/Markdown/HTML finding now includes a candidate playbook, separate from the unknown owner/triage fields. The playbook distinguishes PQC migration from protocol/hash hygiene and provider-review gaps. It includes prerequisites, rollout steps, validation, rollback considerations, blockers and references checked on **2026-12-08**; re-check current support before acting.

Use the companion script to export plans from a verified inventory bundle without running Azure or application commands:

```powershell
python .\pqc_migrations.py plan --report .\pqc-report --out .\migration-plan
```

It creates `migration-plan.json` and `migration-plan.md` in a **new directory**, refusing existing directories rather than overwriting work. Use repeatable `--finding-id finding-...` arguments to select findings. It accepts verified schema 2.1, 2.2 and 2.3 inventories, recomputes guidance from the local catalog instead of trusting embedded commands, and carries forward incomplete/unknown collection status plus `inventory_python_ast_status`. Older reports without Python analysis accounting have unknown analysis coverage. Unresolved API selectors remain purpose-review triage, not a fabricated PQC migration. Export success means a plan was written, not that migration is safe or authorized. Older unmanifested example reports must be regenerated.

The same script provides practical, separately opted-in checks:

```powershell
# Dry-run: no subprocess or network contact.
python .\pqc_migrations.py check-openssl

# Local CLI capabilities only; does not establish the application's linked crypto support.
python .\pqc_migrations.py check-openssl --execute

# Disposable local test keys and synthetic data; no existing keys/data are converted.
python .\pqc_migrations.py canary --algorithm ML-KEM-768 --execute
python .\pqc_migrations.py canary --algorithm ML-DSA-65 --execute

# Preview one TLS probe. Replace example.invalid with an explicitly authorized DNS name.
python .\pqc_migrations.py probe-tls --host example.invalid --group X25519MLKEM768
# Add --execute only when authorized to contact that exact endpoint.
```

On macOS/Linux replace `python .\pqc_migrations.py` with `python3 ./pqc_migrations.py`. `--openssl` selects a trusted native executable; Windows batch launchers are refused. `--timeout` sets a shared 1-300 second check budget, default 30. `probe-tls` additionally supports `--port`, `--ca-file` and the documented hybrid groups. Executable helper commands return `0` only for confirmed requested checks, `2` for failed/unmet checks or invalid input, and `130` on interruption. A dry-run returns `0` without claiming a check passed. Raw process/handshake diagnostics and key/secret bytes are not printed.

**Front Door:** the documented Standard key exchange policy already includes hybrid groups for new and existing Standard/Premium profiles, so a change may not be needed. Enhanced excludes X25519-based groups; test `--group SecP256r1MLKEM768` where appropriate. A probe requires certificate and hostname verification, TLS 1.3 and the exact requested hybrid group; it tests one forced client-to-endpoint connection, not default negotiation, every client, the separate origin leg or PQ certificate signatures. No service policy update is synthesized.

**Applications:** candidate paths cover supported hybrid TLS/ML-KEM key establishment, ML-DSA signature migration and draft-to-standard planning. Generic RSA/EC references stay purpose-review items. Runtime/library, protocol, key lifecycle, format and consumer compatibility must be established before changing code; ML-KEM is not a drop-in RSA-encryption replacement, and existing keys/signatures/ciphertexts cannot be relabeled as standardized PQ equivalents. No source rewriting, package installation, production key generation, deployment or silent fallback is performed.

See [migration workflows and boundaries](docs/migration-workflows.md) for Azure/application path details and how to interpret the checks. SQL/APIM apply/undo remains the separate experimental feature below; TLS hardening is not PQC migration.

## Experimental remediation and undo

**Disabled by default; not part of the production read-only profile.** Scanning never executes these scripts. To generate eligible artifacts deliberately, add `--experimental-remediation-scripts` to `scan`. Review them and the report's compatibility warnings before considering an update. First test in an appropriate non-production environment, arrange the required permissions and change window, and preserve the matching state and script directory. Mocked script tests do not establish live-service safety.

For supported findings, reports link paired PowerShell scripts under `scripts/<run-id>/<finding-id>/`: `remediate.ps1` and `undo.ps1`. Scripts are generated only when evidence supports a specific, reversible setting. They print a dry-run by default; changing a resource requires `-Apply` and typing exactly `APPLY <resource-name>`. They check the selected subscription and live resource identity. Remediation saves original/applied values with exclusive file creation before the write and refuses existing state. Undo validates state schema, resource identity and permitted transitions, then refuses to overwrite observed drift. Malformed or older unversioned state is rejected; do not hand-edit it to bypass the guards. Keep state with its matching scripts and protect it as configuration data.

Use the exact script paths linked in your current report. For example, from PowerShell 7:

```powershell
# Dry-run: replace this with the exact path from your report.
$fix = 'C:\reports\pqc\scripts\<run-id>\<finding-id>\remediate.ps1'
$undo = 'C:\reports\pqc\scripts\<run-id>\<finding-id>\undo.ps1'
pwsh -NoProfile -File $fix

# SQL only: after review, select the scanned subscription explicitly.
az account set --subscription 11111111-2222-4333-8444-555555555555
pwsh -NoProfile -File $fix -Apply

# APIM instead: only after coordinating exclusive access for the entire operation.
pwsh -NoProfile -File $fix -Apply -ExclusiveAccessConfirmed

# Undo is also dry-run by default. APIM undo additionally requires exclusive access.
pwsh -NoProfile -File $undo
```

The SQL and APIM apply commands above are alternatives for the corresponding resource type, not a sequence to run against one script. An apply invocation still requires typing the exact `APPLY <resource-name>` confirmation. To perform undo after reviewing its dry run, add `-Apply`; for APIM also add `-ExclusiveAccessConfirmed`.

Every report gets a new run directory. Prior scripts and saved state are retained unchanged, while current reports link only this run's scripts. Treat older scripts as historical, not current recommendations; archive or remove them deliberately only after resolving their associated changes/rollback needs. Regeneration is not authorization to apply again.

Current supported changes are Azure SQL minimum TLS floors below 1.2 and explicitly enabled legacy TLS/SSL protocol flags on API Management. Raising the SQL floor can break old clients; disabling APIM protocols can break clients or backend services that still require them. APIM changes may take 15–45 minutes or longer, and Developer tier instances can experience downtime. Neither change provides post-quantum key exchange. Test compatibility and PQC readiness separately. Review generated scripts before use and run them only with an identity authorized to update that specific resource.

**Concurrency limitation:** the [APIM service-update API (2024-05-01)](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-management-service/update?view=rest-apimanagement-2024-05-01) does not document `If-Match` protection, even though its resource response can include an ETag. Omitted custom properties reset to defaults, so scripts must preserve the full map. APIM apply **and** undo require `-ExclusiveAccessConfirmed`: first coordinate exclusive access and suspend other portal, automation and deployment writers for the entire operation. A final full-map drift check narrows but does not eliminate the read/check/write race. SQL checks are also non-atomic. These scripts do not provide locking or atomic drift safety.

Scripts re-read SQL settings after updates. APIM scripts poll provisioning and verify the complete intended custom-property map, with a bounded 60-minute wait; failed, unknown or timed-out outcomes are errors, never reported as completed. After any error preserve state and inspect the live operation before retrying or undoing. Configuration verification does not validate network handshakes or application compatibility. CLI failures expose exit/service codes when safely extractable; raw stderr and response bodies are omitted to avoid leaking sensitive data.

## What it checks

- Azure Resource Graph inventory for Front Door, Application Gateway, Key Vault, API Management, and Azure SQL servers, with observed TLS fields where Resource Graph exposes them.
- Local source/configuration patterns for classical public-key crypto (including ECDSA, Ed25519/Ed448 and selected common language/API spellings), TLS versions, weak hashes, old PQC draft names, and private-key headers.
- Additional Python syntax observations for selected `hashlib`, `hmac`, `ssl`, PyJWT, `cryptography` and PyCryptodome APIs, including aliased imports/callables and literal algorithm selectors.
- Recommendations refer to the current Microsoft PQC readiness guidance and service documentation. Findings distinguish observed configuration, potential code use, and coverage gaps.
- Lexical matches retain token/column evidence; overlapping Python callee matches are enriched/deduplicated. Classical quantum exposure is categorized separately from legacy TLS/hash hygiene. Confidence labels distinguish `syntax-resolved-api`, heuristic references and observed configuration, not probabilities or verified vulnerabilities. Full-line comments are skipped by lexical rules, but inline comments, strings and documentation can still match.
- Reports and generated scripts are written through atomic replacement; on Unix-like systems they use owner-only permissions. On Windows they inherit directory ACLs. Separately protect the output directory, script-created rollback files and their containing directories.

### Python syntax analysis

AST analysis is automatic for collected `.py` files and never imports their dependencies or executes their code. It can recover observations that token matching misses, for example this **synthetic detection example**, not recommended hash usage:

```python
from hashlib import new as build_digest

HASH_NAME = "sha" + "1"
build_digest(
    HASH_NAME,
    b"synthetic example",
)
```

The call is identified as `hashlib.new` / `SHA1` with `syntax-resolved-api` confidence and a hash-purpose review, without copying its input bytes or constant values. Supported resolution includes ordinary module/member imports, callable aliases, short bound string concatenations/algorithm sequences and selected API arguments. Basic scopes, shadowing and conditional assignments are handled conservatively. Generic RSA/EC key generation does not establish a signature purpose. Unknown/dynamic selectors produce `crypto-api-review` findings with unknown severity/algorithm, not a vulnerable-algorithm assertion or a clean result. Syntax observations are additional evidence; lexical references in strings/imports/documentation remain heuristic and are not universally removed.

Per-file AST limits are 262,144 UTF-8 bytes, 40,000 analysis-node visits and 16 levels of constant evaluation; strings are capped at 128 characters and sequences at 32 entries. Parser syntax/recursion failures, unsupported type-alias/type-parameter bindings and AST byte/node limits produce explicit lexical fallback reasons. Parsing uses the running Python grammar: newer source syntax can fall back on an older interpreter. Time/finding limits remain shared with the repository collection. These are cooperative bounds, not a hostile-code CPU/memory sandbox.

This is not whole-program analysis: cross-file imports, wrapper return values, general instance/key flow, reflection, arbitrary expressions, external configuration, global/nonlocal mutation and general mutable-object effects are not resolved. A library may also be shadowed by a local package. An import/API name is not proof of installed-library identity, runtime execution, reachability or vulnerability. **C#/.NET, JavaScript/TypeScript, Java, Go, C/C++ and Rust remain pattern-based**; language-specific parsers for them are not included in this release.

## Boundaries

This is an inventory aid, not a compliance or quantum-safety certification. Resource Graph does not expose every service's effective TLS handshake, certificate chain, key use, client compatibility, or origin connection behavior. Repository patterns and bounded Python syntax resolution do not establish whole-program data flow, dependencies, runtime behavior, or whether generated files are authoritative. Local traversal is not a snapshot of a concurrently or adversarially modified filesystem; use a trusted, quiescent source tree. Unknown coverage is reported as unknown, not compliant. Use endpoint tests and service-specific review before making migration decisions.

No device discovery, Entra device inventory, Power BI publishing, telemetry, or automatic remediation is included. The optional helper performs only the explicitly selected endpoint handshake when `probe-tls --execute` is invoked; scanning never probes endpoints or launches the helper. Generated remediation scripts are opt-in artifacts and are limited to the cases listed above.

## Development

Run the standard-library test suite from the project root:

```powershell
python -B -m unittest discover -s tests -v
```

Or on macOS/Linux:

```sh
python3 -B -m unittest discover -s tests -v
```

Tests use temporary source fixtures, mocked Azure responses and local fake-CLI subprocesses only: pagination, malformed/repeated responses, transient retries, resource limits, evidence minimization, process timeout/output caps, partial collection, file changes, report locking/integrity, detection edge cases and rollback-state preservation. No live Azure access is needed. Where PowerShell 7 is available, generated scripts are parsed and execute apply/undo against an in-process mock `az` function; no real Azure mutations are invoked. When Node.js is available, an additional smoke test executes the report's severity-filter JavaScript against a mock DOM. These optional test runtimes are not Python application dependencies. Filesystem symlink tests may skip if the OS does not permit link creation.

Python analyzer regressions exercise aliases, multiline selectors, scope/shadowing, conservative branch/mutation handling, Unicode columns, evidence minimization, parser/resource fallback, duplicate merging, stable repeat scans, report coverage and migration-export routing. Run them alone with `python -B -m unittest tests.test_python_analysis`.

Migration tests cover purpose-aware path selection, old-bundle compatibility, tampering, default no-execution behavior, failure handling and exact TLS validation requirements. When OpenSSL 3.5+ is installed, an additional test executes disposable ML-KEM/ML-DSA canaries and a certificate-verified hybrid TLS exchange against an ephemeral **loopback-only** server. It never contacts public endpoints or Azure and removes its generated test keys/certificate.

`.github/workflows/ci.yml` runs offline validation on Windows, Linux and macOS across Python 3.10-3.15. Check the workflow results for the exact revision you deploy; configuration alone is not evidence that every job passed. The workflow uses read-only repository permissions, commit-pinned actions and no Azure credentials. Live Azure acceptance remains a separate operator-approved gate.

The `.gitignore` excludes generated report names, remediation directories, rollback state, local environments and common credential/key files. Custom output directories can contain sensitive resource metadata: inspect staged files before every commit, even when ignore rules are present.
