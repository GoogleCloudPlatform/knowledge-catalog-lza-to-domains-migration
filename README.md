# Knowledge Catalog LZA Migration Tool

`migrate.py` migrates a legacy Knowledge Catalog **Lake / Zones / Assets (LZA)**
hierarchy to **Data Domains**, **Subdomains**, **Domain Bindings**, standalone
**Discovery DataScans** and **Resource Manager IAM tags** with conditional IAM
policies. No data is moved and no workload is interrupted.

The migration is **forward-only and idempotent**. It runs in five sequential
stages, each of which can be safely re-run after an interruption:

```
[1. preview] -> [2. run-taxonomy] -> [3. run-gcs-migration] -> [4. run-access-control] -> [5. verify-migration]
```

Resources that already exist are skipped (or adopted), never duplicated or
overwritten. There is no rollback command: fix the cause and run forward.

## 1. Prerequisites

### Install

Python 3.10+ is required. The tool depends only on `google-auth`, `requests` and
`PyYAML`:

```bash
pip install -r requirements.txt
```

It talks to the public Google Cloud JSON APIs directly and never shells out to
`gcloud`.

### Authenticate (Application Default Credentials)

This is the only step that uses the `gcloud` CLI:

```bash
gcloud auth application-default login
gcloud auth application-default set-quota-project YOUR_PROJECT   # recommended for user credentials (or pass --quota-project)
```

To run as a service account instead, set
`GOOGLE_IMPERSONATE_SERVICE_ACCOUNT=migration-sa@PROJECT.iam.gserviceaccount.com`
or pass `--impersonate-service-account` on every command.

### Required IAM roles

Because the source lake, target Data Domains / DataScans, and underlying
BigQuery datasets or Cloud Storage buckets may live in different projects, grant
the operator or CI principal these minimum roles on the corresponding scope for
each stage:

<!-- disableFinding(LINE_OVER_80) -->

<!-- mdformat off(GFM tables for GitHub export) -->

| Stage | Where to grant | Minimum roles on the operator / CI principal |
| --- | --- | --- |
| `preview` | **Source lake project** | `roles/dataplex.viewer`, `roles/browser` (or `roles/resourcemanager.viewer` + `roles/iam.securityReviewer`) |
| `preview` | **Dataset & bucket project(s)** (including foreign asset projects) | `roles/bigquery.metadataViewer`, `roles/storage.legacyBucketReader` (or a custom role with `storage.buckets.get`), `roles/browser` (or `roles/resourcemanager.viewer` + `roles/iam.securityReviewer`) |
| `preview` | **Target domain/scan project** (if different from source lake project) | `roles/browser` (or `roles/resourcemanager.viewer` + `roles/iam.securityReviewer`) |
| `run-taxonomy` | **Target domain/scan project** (or **Organization** when `--org-id` is set for tag keys) | `roles/dataplex.dataDomainAdmin` (or `roles/dataplex.admin`), `roles/resourcemanager.tagAdmin` |
| `run-taxonomy` | **Dataset & bucket project(s)** | `roles/bigquery.dataOwner` (or `roles/bigquery.admin`) to authorize the domain service identity on dataset ACLs (plus `roles/storage.admin` if bucket bindings are configured); `dataplex.dataDomainBindings.create` is checked on the target Data Domain (`roles/dataplex.dataDomainAdmin`) |
| `run-gcs-migration` | **Target domain/scan project** | `roles/dataplex.dataScanAdmin` (or `roles/dataplex.admin`), `roles/bigquery.dataEditor` (when pre-creating BigLake publishing datasets), `roles/bigquery.connectionUser` *(optional, only with `--biglake-connection`)* |
| `run-access-control` | **Target domain/scan project** (or **Organization** when `--org-id` is set) | `roles/resourcemanager.tagUser` |
| `run-access-control` | **Dataset & bucket project(s)** | `roles/resourcemanager.tagUser`, `roles/resourcemanager.projectIamAdmin`, `roles/storage.legacyBucketReader` (or a custom role with `storage.buckets.get`; `storage.admin` / `bigquery.admin` do **not** grant `setIamPolicy` on projects) |
| `verify-migration` | **Source, target, and asset projects** | `roles/dataplex.dataDomainViewer` and `roles/dataplex.dataScanViewer` (or `roles/dataplex.viewer`) on the **Target domain/scan project**, plus the `preview` read roles and `roles/resourcemanager.tagViewer` on the tag host project/organization and asset projects |
| All stages *(optional)* | **Impersonated service account** | `roles/iam.serviceAccountTokenCreator` *(only when impersonating a service account via `--impersonate-service-account`)* |

<!-- mdformat on -->

<!-- enableFinding(LINE_OVER_80) -->

### Data Domains and Discovery platform prerequisites & limits

Before running `preview`, verify that your Google Cloud estate meets these Data
Domains and Discovery DataScan platform rules (also enforced or surfaced by the
tool; see Section 6 for full operational details):

1.  **Same Google Cloud Organization** - The target project (`--target-project`)
    and all dataset/asset projects must belong to the same Google Cloud
    Organization. Projects that do not belong to an organization are rejected by
    Data Domains.
2.  **Domain and subdomain quotas** - Data Domains allow at most **50 subdomains
    per parent domain** (including `-shard-N` subdomains created when a zone has
    more than 500 bindable assets) and enforce a default quota of **100 Data
    Domains (including subdomains) per project per region**.
3.  **Single-domain binding per BigQuery dataset** - A BigQuery dataset can only
    be bound to **one Data Domain in a given location across the entire
    organization**. If two legacy lakes reference the same BigQuery dataset, the
    second lake cannot bind it once the first lake's domain has bound it.
4.  **Cloud Storage Discovery & BigLake limits** - **`ASIA` multi-region buckets
    are not supported** by Discovery DataScans (`preview` skips `ASIA`
    multi-region bucket assets with a warning), and `--biglake-connection` is
    **single-location** (only used for DataScans whose BigQuery publishing
    location matches the connection's location).

## 2. Run the migration

All commands are `python3 migrate.py <command> [flags]`. Flags accept both
`--kebab-case` and `--snake_case` spellings; add `--verbose` to any command for
API request traces. Every mutating stage supports `--dry-run` (reports what
would change; makes no API mutation and neither creates nor modifies the state
file) and `--max-workers` (default 5 parallel API calls).

### Step 1 - Preview (read-only)

```bash
python3 migrate.py preview \
  --lake=projects/SOURCE_PROJECT/locations/LOCATION/lakes/SOURCE_LAKE \
  --owner-email=data-owner@example.com \
  --owner-name="Data Platform Team" \
  --target-project=TARGET_PROJECT \
  --target-location=TARGET_LOCATION \
  --multi-region-handling=split \
  --output-dir=./migration_workspace
```

Inspects the lake, resolves the physical location of every bucket/dataset, reads
legacy IAM policies, runs the pre-flight guardrails and writes:

<!-- disableFinding(LINE_OVER_80) -->

<!-- mdformat off(GFM tables for GitHub export) -->

| File | Contents |
| --- | --- |
| `proposed_taxonomy.yaml` | Tag keys/values, Data Domains, Subdomains and Domain Bindings |
| `proposed_discovery.yaml` | Standalone Discovery DataScans for Cloud Storage assets (with their `target_subdomain`) |
| `proposed_access_control.yaml` | Tag bindings, conditional IAM bindings, `allowed_projects` (SEC-01), `unmapped_bindings` |
| `migration_state.json` | State file (mode `0600`), `completed_stages: ["preview"]` |

<!-- mdformat on -->

<!-- enableFinding(LINE_OVER_80) -->

Flags:

*   `--lake` - full resource name of the source lake (alternatively
    `--project-id`, `--location`, `--lake-id`).
*   `--owner-email` (**required**) and `--owner-name` - owner contact recorded
    on every created Data Domain and Subdomain; `preview` refuses to run without
    an owner e-mail.
*   `--target-project` - project hosting the Data Domains (default: the lake
    project).
*   `--target-location` - *primary* location of the Data Domain (default: the
    lake location); assets that live elsewhere follow `--multi-region-handling`.
*   `--multi-region-handling` - `split` (**default**) partitions hybrid lakes
    into `<lake>-<location>` domains; `fail` aborts with the list of mismatched
    assets; `skip` excludes them (listed under `skipped_assets`). See Section 4.
*   `--org-id` - organization id for organization-scoped tag keys. **Required
    when assets span several projects** (without it `preview` fails, because
    project-scoped keys cannot be bound to resources of other projects).
*   `--include-asset-tags` - bind the third `dataplex-asset` tag to every asset;
    by default only assets with an asset-level IAM override receive it.
*   `--biglake-connection` - BigLake connection
    (`projects/P/locations/L/connections/C`) so Discovery DataScans publish
    `BIGLAKE` instead of `EXTERNAL` tables.
*   `--output-dir` / `--state-file` - where the plans and the state file go
    (defaults `./migration_workspace`, `<output-dir>/migration_state.json`). Use
    **one output directory per lake**: `project_id` and `lake` are immutable
    inside a state file.
*   `--quota-project`, `--impersonate-service-account` - available on every
    command.

**Review the YAML files before continuing.** They are the contract for the
remaining stages and can be edited (e.g. to rename a domain); every stage
re-validates them.

### Step 2 - Taxonomy

```bash
python3 migrate.py run-taxonomy \
  --config=./migration_workspace/proposed_taxonomy.yaml \
  --state-file=./migration_workspace/migration_state.json
```

Creates tag keys and values, Data Domains, Subdomains (one per zone) and Domain
Bindings for BigQuery datasets.

*   **Domain identity authorisation (expected, not an error).** Data Domains
    only accept bindings to resources their own service identity can reach.
    Before each binding the tool grants the (sub)domain identity
    (`principal://dataplex.googleapis.com/projects/NUMBER/name/locations/LOC/dataDomains/ID`)
    `roles/bigquery.dataOwner` on the dataset ACL (or `roles/storage.admin` on
    the bucket) and waits for IAM propagation. Log lines such as
    `Data domain is not authorized to bind the resource ...` (HTTP 403) are
    retried automatically for up to 420 seconds (7 minutes); propagation
    typically takes about 80 seconds per subdomain and dominates the runtime of
    this stage.
*   Every created Domain/Subdomain carries the owner contact from Step 1.
*   Pre-existing resources with the planned names are adopted (recorded in the
    state file), never overwritten.
*   Lower `--max-workers` to 2-3 if the Knowledge Catalog per-minute quota
    returns HTTP 429.

### Step 3 - Cloud Storage discovery

```bash
python3 migrate.py run-gcs-migration \
  --config=./migration_workspace/proposed_discovery.yaml \
  --state-file=./migration_workspace/migration_state.json
```

Creates one standalone `DATA_DISCOVERY` DataScan per Cloud Storage asset; the
legacy discovery settings (cron schedule, include/exclude patterns, CSV/JSON
options) are carried over.

*   Only assets whose legacy discovery was **enabled** receive a scan; pass
    `--include-disabled` to also create (on-demand) scans for the rest.
*   Tables are published as `EXTERNAL` BigQuery tables, or `BIGLAKE` when
    `--biglake-connection` was given in Step 1.
*   The first job runs at the next scheduled time; to publish immediately,
    trigger it manually
    (`gcloud dataplex datascans run SCAN_ID --location=LOCATION`) and inspect
    the migrated discovery settings with
    `gcloud dataplex datascans describe SCAN_ID`
    (`--location=LOCATION --view=FULL`).
*   Knowledge Catalog publishes into an auto-created BigQuery dataset named
    after the bucket (dashes become underscores; a `_discovered_NNN` suffix is
    added if the name is taken). Read the exact name from the scan job
    (`dataDiscoveryResult.bigqueryPublishing.dataset`): this dataset is the
    **Day-2 binding target** for the bucket's `target_subdomain` (GAP-01, see
    Section 6).

### Step 4 - Access control

```bash
python3 migrate.py run-access-control \
  --config=./migration_workspace/proposed_access_control.yaml \
  --state-file=./migration_workspace/migration_state.json
```

Attaches the `dataplex-lake` / `dataplex-zone` tag values to every bucket and
dataset (plus `dataplex-asset` where an asset-level IAM override existed) and
merges the translated, **conditional** IAM bindings (`resource.matchTag(...)`)
into the project policy in a single etag-protected write per project. The stage
refuses, before any API call, to tag or grant anything outside
`allowed_projects` (SEC-01); unconditional grants are refused. Role translation:
see Section 3. Note: `run-access-control` (including `--dry-run`) requires Step
2 (`run-taxonomy`) to have run first so the tag value resource names exist in
the state file.

### Step 5 - Verify

```bash
python3 migrate.py verify-migration \
  --config=./migration_workspace/proposed_taxonomy.yaml \
  --discovery-config=./migration_workspace/proposed_discovery.yaml \
  --access-config=./migration_workspace/proposed_access_control.yaml \
  --state-file=./migration_workspace/migration_state.json \
  --report=./migration_workspace/verification_report.json
```

Read-only audit: domains, subdomains, bindings, DataScans, tag bindings and IAM
members must all match the plans. Exit code `1` on any drift; `--report` writes
a machine-readable JSON report with every check and its outcome.

## 3. Naming and mapping reference

<!-- disableFinding(LINE_OVER_80) -->

<!-- mdformat off(GFM tables for GitHub export) -->

| Legacy LZA primitive | Modern resource created by the tool | Identifier / name |
| --- | --- | --- |
| Lake | Data Domain (owner contact from `--owner-email`; labels `dataplex-lza-source-lake`, `dataplex-lza-source-location`, `dataplex-lza-managed-by=lza-migration-tool`) | `<lake>`; one domain per location for hybrid lakes: `<lake>-<location>` (e.g. `sales-us`, `sales-us-central1`) |
| Zone | Subdomain (a Data Domain whose parent is the lake's domain; labels `dataplex-lza-source-zone`, `dataplex-lza-zone-type`) | `<lake>-<zone>`; zones with more than 500 bindable assets are sharded: `<lake>-<zone>-shard-2`, `-shard-3`, ... |
| BigQuery dataset asset | Domain Binding on the subdomain (`BIGQUERY_DATASET`) | `projects/P/locations/L/dataDomains/<lake>-<zone>/bindings/<asset>` bound to `//bigquery.googleapis.com/projects/P/datasets/D` |
| Cloud Storage bucket asset | Standalone `DATA_DISCOVERY` DataScan (buckets cannot be bound to domains - GAP-01) | `disc-<bucket>`; scans `projects/P/buckets/B` |
| Asset / zone discovery spec | DataScan `dataDiscoverySpec` + schedule | schedule, include/exclude patterns, CSV/JSON options carried over |
| Lake / zone / asset IAM | Conditional project IAM binding | `resource.matchTag('<namespace>/<tag-key>', '<tag-value>')`, where `<namespace>` is the target project id or, with `--org-id`, the organization id |

<!-- mdformat on -->

<!-- enableFinding(LINE_OVER_80) -->

Tags:

<!-- disableFinding(LINE_OVER_80) -->

<!-- mdformat off(GFM tables for GitHub export) -->

| Tag key | Scope | Value format | Attached to |
| --- | --- | --- | --- |
| `dataplex-lake` | `projects/<target-project>` or `organizations/<org-id>` | `<lake>` (`<project>__<lake>` with `--org-id`) | every migrated dataset and bucket |
| `dataplex-zone` | same | `<lake>__<zone>` (`<project>__<lake>__<zone>` with `--org-id`) | every migrated dataset and bucket |
| `dataplex-asset` | same | `<lake>__<zone>__<asset>` (`<project>__<lake>__<zone>__<asset>` with `--org-id`) | only assets with an asset-level IAM override (or all assets with `--include-asset-tags`) |

<!-- mdformat on -->

<!-- enableFinding(LINE_OVER_80) -->

Tag bindings are attached to `//storage.googleapis.com/projects/_/buckets/B` and
`//bigquery.googleapis.com/projects/P/datasets/D`; projects are not tagged. All
generated identifiers are lower-case `[a-z0-9-]`, at most 63 characters; a
longer id is truncated and a 6-character digest inserted before the suffix
(`-<location>`, `-shard-N`) so the suffix is never lost.

Legacy role translation (filtered by the resource kinds in scope):

<!-- disableFinding(LINE_OVER_80) -->

<!-- mdformat off(GFM tables for GitHub export) -->

| Legacy role | Translated roles |
| --- | --- |
| `roles/dataplex.dataReader` | `roles/bigquery.dataViewer`, `roles/storage.objectViewer` |
| `roles/dataplex.dataWriter` | `roles/bigquery.dataEditor`, `roles/storage.objectUser` |
| `roles/dataplex.dataOwner` | `roles/bigquery.dataOwner`, `roles/storage.objectAdmin` |
| `roles/dataplex.viewer` | `roles/bigquery.metadataViewer` |
| `roles/dataplex.metadataReader` | `roles/bigquery.metadataViewer` |

<!-- mdformat on -->

<!-- enableFinding(LINE_OVER_80) -->

Other roles (e.g. `roles/dataplex.admin`) and bindings that already carry an IAM
condition are listed under `unmapped_bindings` for manual follow-up.

## 4. Multi-region (hybrid) lakes

Data Domains enforce `Location(DataDomain) == Location(Resource)`. A regional
lake (`us-central1`) governing multi-region BigQuery datasets (`US`) cannot be
mapped 1:1. `--multi-region-handling` controls what happens:

*   `split` (default) - assets are partitioned by location into
    `<lake>-<location>` domains (e.g. `sales-us-central1` and `sales-us`), each
    with its own copy of the zone subdomains. A lake whose assets all share one
    location keeps the plain `<lake>` id. The legacy service only allowed a
    `us-central1` lake to hold `US` or `us-central1` datasets, so the typical
    outcome is exactly two domains.
*   `fail` - preview aborts with the list of mismatched assets.
*   `skip` - mismatched assets are excluded (listed under `skipped_assets`).

Split domains are independent governance units by design (global domain contexts
are not implemented; the duplicated subdomain hierarchy is accepted).
Post-migration stewardship and new assets belong to the domain matching the
resource's physical location.

## 5. State file and forward-only execution

*   `migration_state.json` is written atomically with POSIX mode `0600`; it
    records every created or adopted resource and the completed stages. Keep one
    per lake.
*   Re-running a stage skips what already exists (state first, then the API), so
    an interrupted run - network glitch, quota exhaustion, missing IAM role -
    resumes exactly where it stopped without duplicates: fix the cause and run
    the same command again.
*   Pre-existing resources with the planned names are **adopted**, never
    overwritten.
*   There is no rollback command. Updates are applied by editing the YAML plans
    and running forward.

## 6. Operational notes

*   **Organization requirement** - The target project (`--target-project`) and
    all dataset projects must belong to the same Google Cloud Organization;
    standalone projects without an organization (or assets in a different
    organization) are rejected by Data Domains.
*   **Limits and Data Domains quotas** - Data Domains allow at most **50
    subdomains per parent domain** (including `-shard-N` shards; enforced
    pre-flight by `preview`), enforce a default quota of **100 Data Domains
    (including subdomains) per project per region**, and allow at most **500
    bindings per (sub)domain** (larger zones are sharded into
    `<lake>-<zone>-shard-N`). Project IAM policies are capped at 64 KB
    (`preview` warns above a projected 40 KB); at most 50 tag bindings per
    resource (the tool adds 2, or 3 with an asset-level override, and warns from
    47 existing bindings). Prefer groups and zone-level access over per-asset
    grants; for very large estates apply conditional IAM at folder or
    organization level.
*   **Single-domain binding per BigQuery dataset** - A BigQuery dataset can only
    be bound to **one Data Domain in a given location across the whole
    organization**. If two legacy lakes share the same dataset, the first lake
    to run `run-taxonomy` binds it and the second lake fails with
    `400 INVALID_ARGUMENT` (with a hint indicating the dataset may already be
    bound to another domain).
*   **Discovery DataScan location rules (`ASIA`, `eu`, dual-regions, and
    `--biglake-connection`)** -
    *   **`ASIA` multi-region buckets**: Not supported by Discovery DataScans
        (only `US` and `EU` multi-regions are supported); `preview` skips `ASIA`
        multi-region bucket assets with a warning.
    *   **Predefined and custom dual-region buckets (`nam4`, `eur4`, `eur5`,
        `eur7`, `eur8`, `asia1`)**: `preview` maps dual-region buckets to their
        paired BigQuery publishing / Data Domain location and an allowed
        single-region DataScan host location (`nam4` -> domain/publishing in
        `us`, scan in `us-central1` or `us-east1`; `eur4` -> domain/publishing
        in `europe-north1` by default, scan in `europe-north1` or
        `europe-west4`; `eur5` -> `europe-west1`; `eur7` / `eur8` ->
        `europe-west3`; `asia1` -> `asia-northeast1`). For European predefined
        and custom dual-region buckets, both the target Data Domain and BigQuery
        publishing location map to the chosen `europe-*` single region
        (preferring `--target-location`, then lake location) while preserving
        `raw_location` for tag bindings.
    *   **`eu` multi-region scan placement**: DataScans for `eu` multi-region
        buckets must run in a supported EU single region, so `preview` maps both
        the target Data Domain and BigQuery publishing location for `eu` buckets
        to that chosen `europe-*` single region (while preserving `eu` for tag
        bindings); `europe-west2` and `europe-west6` cannot host `eu`
        multi-region Discovery DataScans and are automatically excluded.
    *   **Single-location `--biglake-connection`**: A BigLake connection
        (`projects/P/locations/L/connections/C`) is single-location and is only
        attached to DataScans whose BigQuery publishing location matches `L`.
*   **Foreign-project `STORAGE_BUCKET` resolution** - Because legacy
    `STORAGE_BUCKET` assets often report only a bare bucket name in
    `resourceSpec.name`, `preview` resolves the bucket's owning project from
    Cloud Storage metadata (`projectNumber` -> project ID via Resource Manager)
    so foreign-project buckets are included in `allowed_projects` (SEC-01),
    cross-project `--org-id` validation, `roles/storage.*` IAM target projects,
    and project-qualified `DataScan.data.resource` paths.
*   **API quotas** - the Knowledge Catalog per-minute API quota can return HTTP
    429 under parallel load; the tool retries with backoff (8 attempts, up to 30
    s apart). If 429s persist, lower `--max-workers` and re-run. On the legacy
    side, note the Knowledge Catalog quota of 100 assets per project per region
    when preparing test lakes.
*   **Cross-project lakes** - pass `--org-id` so tag keys are
    organization-scoped; project-scoped keys (created under the target project)
    cannot be bound to resources of other projects and `preview` fails without
    it. This also applies when `--target-project` differs from the project that
    owns the assets.
*   **SEC-01 project boundary** - `run-access-control` refuses, before any API
    call, to tag or grant anything outside `allowed_projects` (derived from the
    lake itself and its resolved asset projects); bucket ownership is re-checked
    against the owning project number at run time. Unconditional IAM grants are
    refused.
*   **SEC-02 VPC Service Controls** - perimeter violations fail immediately with
    the perimeter identifier instead of being retried.
*   **GAP-01 (buckets)** - Cloud Storage buckets cannot be bound to Data
    Domains. The tool creates Discovery DataScans instead; once a scan job has
    published its tables, bind the published BigQuery dataset to the bucket's
    `target_subdomain` (recorded in `proposed_discovery.yaml`) as a Day-2 step.

## 7. What to expect and troubleshooting

Measured on a test project (2026-10-13):

<!-- disableFinding(LINE_OVER_80) -->

<!-- mdformat off(GFM tables for GitHub export) -->

| Scenario | Scope | Wall-clock time |
| --- | --- | --- |
| Hybrid lake (`us-central1` + `US` assets, split into 2 domains) | 1 lake, 3 zones, 3 assets | 3 min 23 s for all five stages (17/17 verification checks) |
| Multi-lake topology | 4 lakes, 14 zones, 68 assets, 60 bindings, 5 DataScans, 137 tag bindings, 8 conditional IAM bindings | 12 min 27 s, lakes run sequentially (231/231 verification checks) |
| Re-run of an already migrated lake | any | about 25 s, 0 mutations |

<!-- mdformat on -->

<!-- enableFinding(LINE_OVER_80) -->

`run-taxonomy` dominates the runtime (about 80 s per subdomain, spent waiting
for the domain-identity grant to propagate); the other stages complete in
seconds.

<!-- disableFinding(LINE_OVER_80) -->

<!-- mdformat off(GFM tables for GitHub export) -->

| Symptom | Meaning | Action |
| --- | --- | --- |
| `403 ... Data domain is not authorized to bind the resource` in `run-taxonomy` | IAM propagation of the domain-identity grant in progress | None - retried automatically for up to 420 s (7 min) |
| `429 ... Quota exceeded` / `RESOURCE_EXHAUSTED` | Knowledge Catalog per-minute API quota | Wait a minute and re-run the same command (idempotent); lower `--max-workers` |
| `404` on the lake during `preview` | Wrong project or location in `--lake` | Check `gcloud dataplex lakes list --location=LOCATION` |
| `403` on `setIamPolicy` during `run-access-control` | Missing `roles/resourcemanager.projectIamAdmin` | Grant the role (Section 1) and re-run |
| `preview` fails with "assets span several projects" | Cross-project lake without `--org-id` | Re-run `preview` with `--org-id=<ORG_ID>` |
| `Application Default Credentials not found` | ADC not set up for this user / machine | `gcloud auth application-default login` (Section 1) |
| VPC Service Controls violation | A perimeter blocks an API | Not retried; the perimeter identifier is printed - add the caller to the perimeter |

<!-- mdformat on -->

<!-- enableFinding(LINE_OVER_80) -->

## 8. Development

```bash
python3 -m unittest discover -s . -p '*_test.py'
```

The tests run hermetically against an in-memory fake of the Google Cloud REST
APIs (`fake_gcp.py`); no credentials or network access are needed.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and the
Google Contributor License Agreement. To report a security vulnerability, please
use the [Google Open Source Vulnerability Rewards Program](https://g.co/vulnz)
rather than opening a public GitHub issue.

## License and terms

Licensed under the Apache 2.0 License - see [LICENSE](LICENSE). Use of Google
Cloud APIs through this tool is governed by the
[Google Cloud Terms of Service](https://cloud.google.com/terms).

## Disclaimer

This repository and its contents are not an official Google product.
