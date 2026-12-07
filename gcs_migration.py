# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Stage 3 - ``run-gcs-migration``: standalone Discovery DataScans for buckets.

Legacy zone/asset discovery specs of Cloud Storage assets are re-created as
standalone ``DATA_DISCOVERY`` DataScans that publish BigLake/external tables
to BigQuery. Scans whose source discovery was disabled are created only when
``--include-disabled`` is passed.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import functools
import logging
import os
from typing import Any

import config
import errors
import gcp_api
import naming
import plan_io
import stage_common
import state_manager

LOG = logging.getLogger(__name__)
JsonDict = dict[str, Any]


def _clean(obj: Mapping[str, Any]) -> JsonDict:
  return {
      key: value
      for key, value in obj.items()
      if value not in (None, "", [], {})
  }


def build_data_scan_body(scan: Mapping[str, Any]) -> JsonDict:
  """Builds the ``DataScan`` request body for a planned discovery scan.

  Args:
    scan: Planned discovery scan entry from ``proposed_discovery.yaml``.

  Returns:
    JSON payload formatted for Dataplex ``create_data_scan``.
  """
  publishing = scan.get("publishing") or {}
  table_type = (publishing.get("table_type") or "EXTERNAL").upper()
  publishing_config = _clean({
      "tableType": table_type,
      "connection": (
          publishing.get("connection") if table_type == "BIGLAKE" else None
      ),
      "location": publishing.get("location"),
  })
  csv_options = scan.get("csv_options") or {}
  json_options = scan.get("json_options") or {}
  storage_config = _clean({
      "includePatterns": list(scan.get("include_patterns") or []),
      "excludePatterns": list(scan.get("exclude_patterns") or []),
      "csvOptions": (
          _clean({
              "headerRows": csv_options.get("header_rows"),
              "delimiter": csv_options.get("delimiter"),
              "encoding": csv_options.get("encoding"),
              "typeInferenceDisabled": csv_options.get(
                  "type_inference_disabled"
              ),
          })
          or None
      ),
      "jsonOptions": (
          _clean({
              "encoding": json_options.get("encoding"),
              "typeInferenceDisabled": json_options.get(
                  "type_inference_disabled"
              ),
          })
          or None
      ),
  })
  trigger: JsonDict = (
      {"schedule": {"cron": scan["schedule"]}}
      if scan.get("schedule")
      else {"onDemand": {}}
  )
  return {
      "type": "DATA_DISCOVERY",
      "displayName": f"LZA discovery {scan.get('bucket', scan['id'])}"[:256],
      "description": (
          f"Migrated from Dataplex asset {scan.get('source_asset')}"
          f" by {config.TOOL_NAME}"
      )[:1024],
      "labels": dict(scan.get("labels") or {}),
      "data": {"resource": scan["resource"]},
      "dataDiscoverySpec": _clean({
          "bigqueryPublishingConfig": publishing_config or None,
          "storageConfig": storage_config or None,
      }),
      "executionSpec": {"trigger": trigger},
  }


def _verify_existing_scan(
    existing: Mapping[str, Any],
    scan: Mapping[str, Any],
    name: str,
    project_numbers: Mapping[str, str] | None = None,
) -> None:
  """Verifies that a pre-existing DataScan matches the planned scan."""
  actual_type = existing.get("type")
  if actual_type != "DATA_DISCOVERY":
    raise errors.AlreadyExistsError(
        f"data scan '{name}' already exists with type "
        f"'{actual_type or 'unknown'}' (expected DATA_DISCOVERY)",
        hint=(
            "rename the scan id in proposed_discovery.yaml or remove the "
            "conflicting scan"
        ),
    )
  actual_resource = (existing.get("data") or {}).get("resource")
  if not actual_resource or not naming.same_resource(
      actual_resource, scan["resource"], project_numbers=project_numbers
  ):
    raise errors.AlreadyExistsError(
        f"data scan '{name}' already exists for resource "
        f"'{actual_resource or '<missing>'}' instead of '{scan['resource']}'",
        hint="rename the scan id in proposed_discovery.yaml and re-run",
    )


def ensure_data_scan(
    dataplex: gcp_api.DataplexApi,
    state: state_manager.MigrationState,
    scan: Mapping[str, Any],
    report: stage_common.StageReport,
    dry_run: bool,
) -> JsonDict | None:
  """Creates (or adopts) the Discovery DataScan planned for one bucket.

  Args:
    dataplex: Dataplex API client used to inspect and create DataScans.
    state: Migration state file tracking created or adopted DataScans.
    scan: Planned discovery scan dictionary from ``proposed_discovery.yaml``.
    report: Stage report accumulating counters and human-readable notes.
    dry_run: When ``True``, records the planned action without mutating GCP or
      persisting state.

  Returns:
    The state record dictionary for the cached, adopted, or newly created
    DataScan, or ``None`` in ``dry_run`` mode when the scan does not already
    exist in ``state`` or in Dataplex.

  Raises:
    errors.ValidationError: If ``scan["resource"]`` uses an unqualified
      ``/projects/_/`` bucket path.
    errors.AlreadyExistsError: If an existing DataScan at ``scan["name"]``
      is not a ``DATA_DISCOVERY`` scan or targets a different resource.
  """
  name = scan["name"]
  if "/projects/_/" in scan["resource"]:
    raise errors.ValidationError(
        f"data scan '{name}' resource '{scan['resource']}' must specify a "
        "project instead of '/projects/_/'",
        hint=(
            "use '//storage.googleapis.com/projects/<project>/buckets/"
            "<bucket>' in proposed_discovery.yaml"
        ),
    )
  project_numbers = state.get_extra("project_numbers")
  cached = state.get("data_scans", name)
  if cached and naming.same_resource(
      cached.get("resource"), scan["resource"], project_numbers=project_numbers
  ):
    report.bump("skipped")
    return cached
  try:
    existing = dataplex.get_data_scan(name)
  except errors.NotFoundError:
    existing = None
  except errors.VpcServiceControlsError:
    raise
  except errors.PermissionDeniedError as exc:
    # Existence masking (see taxonomy.py).
    LOG.debug(
        "GET %s denied (%s); assuming it does not exist", name, exc.message
    )
    existing = None
  if existing:
    _verify_existing_scan(existing, scan, name, project_numbers=project_numbers)
    record = {
        "name": name,
        "location": scan["location"],
        "adopted": True,
        "resource": scan["resource"],
        "source_asset": scan.get("source_asset"),
        "target_subdomain": scan.get("target_subdomain"),
        "enabled": bool(scan.get("enabled")),
    }
    state.record("data_scans", name, record)
    report.bump("adopted")
    report.note(f"adopted existing data scan {name}")
    return record
  if dry_run:
    report.bump("planned")
    report.note(
        f"[dry-run] would create data scan {name} for {scan['resource']}"
    )
    return None
  parent = name.rsplit("/dataScans/", 1)[0]
  try:
    dataplex.create_data_scan(parent, scan["id"], build_data_scan_body(scan))
    adopted = False
  except errors.AlreadyExistsError:
    existing = dataplex.get_data_scan(name)
    _verify_existing_scan(existing, scan, name, project_numbers=project_numbers)
    adopted = True
  record = {
      "name": name,
      "location": scan["location"],
      "adopted": adopted,
      "resource": scan["resource"],
      "source_asset": scan.get("source_asset"),
      "target_subdomain": scan.get("target_subdomain"),
      "enabled": bool(scan.get("enabled")),
  }
  state.record("data_scans", name, record)
  report.bump("adopted" if adopted else "created")
  report.note(f"{'adopted' if adopted else 'created'} data scan {name}")
  return record


def _ensure_one_scan(
    scan: Mapping[str, Any],
    *,
    dataplex: gcp_api.DataplexApi,
    state: state_manager.MigrationState,
    report: stage_common.StageReport,
    dry_run: bool,
) -> None:
  """Creates or adopts one DataScan for ``stage_common.run_parallel``."""
  ensure_data_scan(dataplex, state, scan, report, dry_run)


def run_gcs_migration(
    args: argparse.Namespace, clients: gcp_api.GcpClients
) -> int:
  """Entry point of the run-gcs-migration stage.

  Args:
    args: Parsed command-line arguments for ``run-gcs-migration``.
    clients: GCP REST API clients.

  Returns:
    Process exit code (``0`` on success).

  Raises:
    errors.UsageError: If ``--max-workers`` is less than 1.
    errors.ValidationError: If the discovery plan fails validation or a scan
      resource uses ``/projects/_/``.
    errors.AlreadyExistsError: If an existing DataScan conflicts with the
      plan.
  """
  if args.max_workers is not None and args.max_workers < 1:
    raise errors.UsageError("--max-workers must be >= 1")
  dry_run = bool(args.dry_run)
  include_disabled = bool(args.include_disabled)
  workers = (
      int(args.max_workers)
      if args.max_workers is not None
      else config.DEFAULT_MAX_WORKERS
  )
  discovery = plan_io.load_plan(args.config, config.KIND_DISCOVERY)
  state = stage_common.load_state(
      discovery,
      state_file=args.state_file,
      output_dir=os.path.dirname(args.config) or None,
      dry_run=dry_run,
  )
  stage_common.warn_if_stage_missing(
      state, config.STAGE_TAXONOMY, config.STAGE_GCS
  )
  report = stage_common.StageReport(config.STAGE_GCS)
  for notice in discovery.get("notices", []) or []:
    LOG.info("notice: %s", notice)

  scans = discovery.get("data_scans", []) or []
  selected = []
  for scan in scans:
    if not scan.get("enabled") and not include_disabled:
      report.bump("skipped")
      report.note(
          f"skipping data scan {scan['id']}: discovery was disabled on "
          "the legacy asset (use --include-disabled to create it)"
      )
      continue
    selected.append(scan)

  stage_common.run_parallel(
      selected,
      functools.partial(
          _ensure_one_scan,
          dataplex=clients.dataplex,
          state=state,
          report=report,
          dry_run=dry_run,
      ),
      workers,
      item_label="data scans",
  )

  if not dry_run:
    state.mark_stage_complete(config.STAGE_GCS, report.as_dict())
  if not scans:
    report.note("no Cloud Storage assets to migrate; nothing to do")
  report.print_summary(dry_run)
  return 0
