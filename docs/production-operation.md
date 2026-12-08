# Production operation and acceptance

## Supported operating boundary

Version 0.4.0 is a hardened read-only inventory and migration-planning release candidate, not a compliance scanner or a certification of quantum safety. Its production profile collects local UTF-8 pattern observations and selected Azure Resource Graph metadata, then writes reports. It does not inspect live TLS handshakes, enumerate Key Vault keys, resolve dependency/data flow, or confirm that matched code executes.

Experimental remediation is outside this profile, disabled by default, and never executed by Python. Keep that flag disabled in inventory automation. Existing scripts and rollback states from earlier runs remain historical artifacts, not authorization to change anything.

The separate `pqc_migrations.py` helper exports plans without executing changes. Its capability checks and disposable crypto canaries require `--execute`; its TLS probe additionally requires an explicit authorized DNS hostname. Scanning never invokes the helper. A successful canary/probe is not permission to deploy or a finding that the application/service is migrated.

## Prepare an inventory run

1. Select the exact revision and review its offline CI results for your operating system and Python version. Use a trusted Python 3.10+ runtime, a trusted source tree and local storage. Freeze source changes during collection; use a checkout or filesystem snapshot when reproducibility matters. Network filesystems and adversarial concurrent modification are not validated operating conditions.
2. Obtain authorization for the declared source/subscription scope. For Azure, use a dedicated read-only identity with subscription-scoped Reader for the intended inventory, a working Azure CLI login, and a preinstalled Resource Graph extension. Confirm the Azure cloud/account and subscription out of band. Do not infer sufficient permissions from a successful empty query.
3. Use a restricted output directory outside source, preferably unique to the scheduled run. Unix artifact files are owner-only; Windows inherits ACLs. Paths, resource names/IDs and scope metadata remain sensitive even though source lines, key bodies and arbitrary Azure properties are omitted.
4. Choose time and entry budgets appropriate to the authorized scope. A combined run applies the time/finding limit separately to Azure and repository sources and can therefore take longer than one source budget. File size, aggregate attempted-read bytes, findings, Azure pages and CLI output also have fixed upper limits. Split large inventories deliberately rather than ignoring partial results.

The scanner does not install extensions dynamically, grant permissions or change the selected account. Child Azure CLI telemetry is disabled. Authentication expiry, missing extensions, unsupported CLI launchers and malformed service responses are explicit failures.

## Consume and retain results

Capture the scan exit status before another command overwrites it. Exit zero means declared collection completed, not that no risk exists. Exit two is an argument, collection or publication failure; exit 130 is interruption.

Run `python pqc_inventory.py verify --out <output-directory>` after collection. Verification checks the completed bundle's artifact hashes and paths, not its authenticity or completeness. It can succeed for an intact partial/failed report. Inspect `collection_status`, each source's coverage, reasons, exclusions and limits before accepting findings or interpreting their absence. Reject mixed, missing, locked or unverifiable bundles.

In automation, require **both** a successful scan exit and verified `complete` coverage for the requested sources. Never replace a failed/partial run with a success-shaped empty result. Preserve partial evidence and error status for triage according to your retention policy.

The manifest is published last; artifact replacement is not a directory-wide transaction. A crash can leave a stale `.pqc-inventory.lock` or an incomplete bundle. Stop consumers, confirm that no writer is active, preserve the failed run if needed, and rerun into a new directory. Do not automatically delete locks or overwrite rollback state. Hashes are unsigned: use your normal authenticated artifact store/access controls for provenance.

Assign confirmed observations to owners. Record actual cryptographic purpose, production reachability, data-protection/signature lifetime, dependent library/service versions, client compatibility and migration/rollback constraints in your tracking system. Report planning fields deliberately start unknown/unreviewed and manual edits do not persist across report regeneration. TLS/hash hygiene improvements are not PQC migration.

## Acceptance gates before relying on Azure production coverage

Offline tests exercise synthetic and mocked contracts only. No live Azure acceptance is claimed by this release. An operator must explicitly authorize read-only integration checks and retain evidence for these gates:

| Gate | Required evidence |
| --- | --- |
| Runtime/OS | Passing offline CI for the deployed revision and an operator smoke run on the intended Python/OS/CLI installation. Review skipped tests and optional PowerShell/Node coverage. |
| Authorization boundary | Confirm the selected tenant/cloud/subscription and Reader assignment. Compare an expected resource inventory with permission-filtered/denied/empty cases; document resources that remain invisible. |
| Service interpretation | Compare SQL, APIM, Front Door, Key Vault and Application Gateway findings with authorized service metadata. Include absent/unrecognized fields, nested resource names and supported deployment variants. No writes or handshake probes are implied. |
| Pagination | Exercise a subscription with more than 1,000 in-scope resources, compare distinct IDs and totals with an independent authorized inventory, and observe handling of throttling or changes during pagination. A stable total alone is not a snapshot guarantee. |
| Failure handling | Demonstrate expired authentication, denied access, missing extension, transient throttling, timeouts and safety-limit stops without false clean coverage or lost prior evidence. |
| Reporting/operations | Verify bundle integrity, permissions, interrupted publication, scheduling overlap, retention and consumer rejection of partial/failed results. Confirm source/resource metadata is approved for the intended audience. |
| Detection fitness | Triage representative positive/negative observations from your languages and repositories. Document false positives, missed constructs, excluded trees/extensions and unsupported generated/runtime behavior. Regex unit cases are not measured fleet-wide precision/recall. |

These are acceptance criteria, **not a record of completed live checks**. Until accepted by your owning team, use Azure results as supervised inventory/triage evidence rather than authoritative coverage. Never enable experimental remediation to satisfy these gates: live mutation testing and application compatibility require a separate change-control decision.

## Change and release discipline

Pin a tested commit, retain its CI results and rerun offline validation after rule, evidence, pagination, output-schema or launcher changes. Consumers should check `schema_version` and reject unsupported versions rather than silently interpreting new contracts. Version 0.4.0 writes schema 2.2; its verification and migration-planning commands accept manifest-backed schema 2.1 and 2.2 inventories. Candidate guidance is regenerated from the local catalog, not executed from report content.

Budget checks are cooperative between operations, not a hard real-time guarantee for blocked OS calls, report rendering or process cleanup. File identity/time checks and link exclusions reduce accidental filesystem races but are not a hostile-filesystem sandbox. Resource Graph can lag, return permission-filtered results, or change between pages. Document these limitations alongside any production decision.
