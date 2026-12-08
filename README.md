# PQC Inventory

A read-only, evidence-first post-quantum readiness inventory for Azure subscriptions and local repositories. It combines Azure resource inventory with repository pattern scanning and emits JSON, Markdown, and standalone HTML reports. It does not change Azure resources or edit scanned files.

Use it to start a cryptographic inventory and migration conversation: identify candidate classical algorithms in source, observe selected Azure TLS settings, assign follow-up ownership, and make collection gaps visible. A finding is evidence to investigate, not proof of vulnerable use. A report with no findings is not a PQC-readiness certification.

The scanner uses only the Python standard library. Azure access is optional: repository-only scans run locally without Azure CLI or a cloud login. Generated remediation scripts are separate, opt-in artifacts and are never executed by a scan.

## Features at a glance

- Repository observations with minimized token, line and column evidence, deterministic ordering, and stable finding IDs.
- Explicitly scoped Azure Resource Graph inventory with bounded pagination and validation of returned resources.
- Collection accounting that distinguishes successful collection from exclusions, unreadable files, failed pages and unknown service settings.
- JSON for downstream processing, Markdown for review, and a self-contained HTML report with interactive severity filtering.
- Category, cryptographic-purpose and confidence breakdowns; prioritized follow-up steps and explicitly unknown migration-planning fields.
- Guarded SQL/APIM remediation and undo scripts only for supported reversible settings, with saved rollback state and post-update verification.

## Requirements

- Python 3.10+ (standard library only)
- Azure CLI and its `resource-graph` extension only for Azure scans
- An Azure login with Reader access at the selected subscription scope for the intended resource inventory
- PowerShell 7+ only if you intend to run generated remediation/undo scripts

Azure Resource Graph requires read access to the queried resources; results are limited by the signed-in identity's permissions. A successful response cannot establish visibility into resources that identity cannot read. Use subscription-scoped Reader for the intended coverage and have an administrator confirm access when coverage matters. The scan does not enumerate Key Vault keys and does not need Key Vault data-plane access. Applying generated scripts requires separate write permissions for the particular SQL server or APIM service; Reader is not sufficient.

For Azure use, prepare the CLI explicitly:

```powershell
az login
az extension add --name resource-graph
az account list --output table
```

These are setup commands for you to run; the Python scanner does not log in, select an account, or grant permissions. Use the actual subscription UUID from the account list. CLI extension setup can require internet access; repository-only scans do not require these steps.

## Quick start

Run commands from the downloaded or cloned project directory. There is no package installation step. Scan only source trees and subscriptions you are authorized to inspect. Choose a separate output directory rather than mixing reports with source.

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
| `--help` | Show help; use `python pqc_inventory.py scan --help` for scan options. |

## Reading the reports

Start with collection status and coverage, then triage the findings by severity and category. Review possible private-key material through the owning security process without copying its contents. Treat TLS/hash hygiene separately from classical quantum exposure: raising a TLS floor does not provide post-quantum key exchange.

Outputs are `findings.json`, `report.md`, and `report.html` under the requested output directory. All three include scope, collection coverage, severity/category/purpose/confidence breakdowns, limitations, and prioritized next steps. The standalone HTML report has keyboard-accessible severity buttons that filter findings and shows each finding's risk, remediation, minimized evidence, references, and migration-planning fields. Owner, triage, data-protection lifetime and dependency/client compatibility start as explicitly unknown or unreviewed; they are questions for the owning team, not inferred facts. There is no baseline-comparison feature or persistence of manually edited planning fields: export triage into your own tracking process.

Reports can include resource names, IDs, hostnames, repository roots, relative file paths, line numbers and one-based token columns (end column is exclusive). Repository evidence contains only matched tokens, never whole source lines or key bodies. Decode/read diagnostics contain reason codes and paths, not exception messages or source bytes. Store and share reports according to your organization's data handling rules.

### Example reports (synthetic data)

These screenshots use **invented demonstration data only**: no real repository or Azure environment was scanned. The sample contains six illustrative findings: one high, four review and one informational. Its `complete` collection status describes the example fixture, not a real environment or a clean/compliant result.

**HTML: scope, collection coverage and summary**

The standalone report starts with collection status, coverage accounting, finding breakdowns and prioritized next steps.

![Synthetic HTML report showing declared scope, collection coverage, finding breakdowns and migration next steps](docs/images/sample-html-overview.png)

**HTML: severity filtering and finding details**

The actual HTML report provides clickable severity filters and expandable evidence and migration-planning details. The screenshot is a static view; interaction is available when you open a generated `report.html` in a browser.

![Synthetic HTML findings showing severity filters, a legacy TLS observation and an RSA reference with risks and recommendations](docs/images/sample-html-report.png)

<details>
<summary><strong>Markdown export: source preview</strong></summary>

The same sample exported as `report.md`, shown as Markdown source rather than a rendered document. The preview heading and yellow synthetic-data banner belong to the screenshot viewer, not to the exported file.

![Source preview of the synthetic Markdown export with coverage counts, category breakdowns and prioritized next steps](docs/images/sample-markdown-report.png)

</details>

<details>
<summary><strong>JSON export: machine-readable report</strong></summary>

The same sample exported as `findings.json`, including schema/tool versions, explicit scope, read-only status and per-source coverage. This screenshot shows the beginning of the file; findings and planning metadata follow below. The preview heading and yellow banner belong to the screenshot viewer.

![Synthetic JSON export showing schema version 2.0, explicit demonstration scope and repository and Azure coverage records](docs/images/sample-json-report.png)

</details>

## Coverage, schema and exit status

JSON schema version `2.0` adds `schema_version`, `run_id`, `collection_status`, `coverage`, `summary` and `prioritized_next_steps`. Existing `findings`, `scope`, `read_only` and tool-version fields remain. Findings add `id`, `category`, `crypto_purpose`, `algorithm`, `confidence` and `planning`. IDs are SHA-256-derived, independent of list order and generation time. Repository identity includes the resolved root, relative file, line, column, rule and token; moving a checkout or editing token locations changes IDs. Azure IDs use case-normalized resource identity plus rule, so a setting change retains the finding ID. The tool version and report schema version are separate.

Each requested source reports:

- `discovered`, `scanned`, `excluded` and `failed`: discovered files/links or resource rows and their collection outcomes. An unreadable entry is counted as a discovered failure. An Azure resource with unrecognized interpretation fields is failed, although a conservative unknown finding may still be retained.
- `collection_errors`: failures whose missing item count is unknowable, such as an unreadable directory, failed query/page, missing target or pagination safety stop. These are separate from failed item counts.
- `reasons`, up to 100 path/reason-only `diagnostics`, `pruned_directories`, and Azure `pages`. Reason counts remain complete even if the diagnostic list is capped.

`complete` means the declared collection policy finished, **not** complete cryptographic coverage or a clean/compliant result. `partial` means some items were collected but other items or operations failed. `failed` means no items were successfully collected and collection encountered an error. Empty, readable targets can be complete. An unsupported-extension-only tree can be complete with zero scanned files; review exclusions before relying on any absence of findings. The overall status is partial if any requested source is incomplete while another collected successfully; it is failed if every source failed. Direct `write_report` callers that supply no coverage get `unknown`, never assumed-complete coverage.

Exit `0` means all requested collections completed, regardless of finding severities. Exit `2` means invalid arguments, incomplete/failed collection, or report-writing failure. Collection errors are surfaced on stderr; reports retain successful evidence from other sources and earlier Azure pages when output can be written. Always inspect the exit code **and** coverage, not just the finding count. Files are atomically replaced individually, not as a multi-file transaction.

Traversal prunes `.git`, `.hg`, `.svn`, `node_modules`, `vendor`, `target`, `dist`, `build`, `.venv` and `venv`. Their contents are not enumerated or counted as discovered files. Observed symlinks and Windows reparse points are excluded, not followed. Unsupported extensions are intentionally excluded; eligible files exceeding 2,000,000 bytes, invalid UTF-8 or unreadable files make collection incomplete. Findings are deterministically ordered. The current output tree and earlier output directories bearing `.pqc-inventory-output` (or the legacy three-report bundle) are excluded. If output is the source root, generated report files and the `scripts` tree are excluded instead. Do not mix hand-maintained source files into report directories.

Azure collection validates subscription UUID syntax, response/row structure, identity, properties and interpretation values. It follows CLI `skip_token` (also accepting REST-style token spellings), up to 100 pages of 1,000 resources, with repeated-token/resource, empty-continuation and total-count safeguards. Failed queries are not retried automatically: incomplete evidence is reported rather than silently restarting a potentially changing inventory. Resource Graph is eventually consistent and pagination is not an immutable snapshot. Missing service settings remain unknown; unrecognized SQL TLS-floor values are never classified as confirmed legacy settings.

## Guarded remediation and undo

Scanning never executes these scripts. Review them and the report's compatibility warnings before considering an update. First test in an appropriate non-production environment, arrange the required permissions and change window, and preserve the matching state and script directory.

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
- Recommendations refer to the current Microsoft PQC readiness guidance and service documentation. Findings distinguish observed configuration, potential code use, and coverage gaps.
- Every match per rule per line is retained with token/column evidence. Classical quantum exposure is categorized separately from legacy TLS/hash hygiene. Confidence labels describe observed configuration or heuristic references, not probabilities or verified vulnerabilities. Full-line comments are skipped, but inline comments, strings and documentation can still match.
- Reports and generated scripts are written through atomic replacement; on Unix-like systems they use owner-only permissions. Separately protect script-created rollback files and their containing directories.

## Boundaries

This is an inventory aid, not a compliance or quantum-safety certification. Resource Graph does not expose every service's effective TLS handshake, certificate chain, key use, client compatibility, or origin connection behavior. Repository matching is heuristic and does not resolve data flow, dependencies, runtime behavior, or whether generated files are authoritative. Local traversal is not a snapshot of a concurrently or adversarially modified filesystem; use a trusted, quiescent source tree. Unknown coverage is reported as unknown, not compliant. Use endpoint tests and service-specific review before making migration decisions.

No device probing, Entra device inventory, Power BI publishing, telemetry, or automatic remediation is included. Generated remediation scripts are opt-in artifacts and are limited to the cases listed above.

## Development

Run the standard-library test suite from the project root:

```powershell
python -B -m unittest discover -s tests -v
```

Or on macOS/Linux:

```sh
python3 -B -m unittest discover -s tests -v
```

Tests use temporary source fixtures and mocked Azure responses only, including pagination, malformed/repeated responses, partial collection, repeated report generation, detection edge cases and rollback-state preservation. Where PowerShell 7 is available, generated scripts are parsed and execute apply/undo against an in-process mock `az` function; no real Azure mutations are invoked. When Node.js is available, an additional smoke test executes the report's severity-filter JavaScript against a mock DOM. These optional test runtimes are not Python application dependencies. Filesystem symlink tests may skip if the OS does not permit link creation.

The `.gitignore` excludes generated report names, remediation directories, rollback state, local environments and common credential/key files. Custom output directories can contain sensitive resource metadata: inspect staged files before every commit, even when ignore rules are present.
