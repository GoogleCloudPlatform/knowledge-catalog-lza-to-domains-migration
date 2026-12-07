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
"""Stage 1 - ``preview``: read-only assessment of a lake and plan generation.

Reads the legacy lake (zones, assets, discovery specs, IAM policies), resolves
the physical location of every BigQuery dataset / Cloud Storage bucket, runs
the pre-flight guardrails and writes the three human-reviewable plan files plus
an initial ``migration_state.json``. Nothing is mutated in Google Cloud.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, MutableMapping, Sequence
import json
import logging
import os
from typing import Any

import config
import errors
import gcp_api
import naming
import plan_io
import planner
import state_manager

LOG = logging.getLogger(__name__)
JsonDict = dict[str, Any]


# --------------------------------------------------------------------------- #
# Inventory collection                                                         #
# --------------------------------------------------------------------------- #
def _discovery_spec(spec: Mapping[str, Any] | None) -> JsonDict:
  """Normalises a Dataplex ``DiscoverySpec`` into plain plan fields.

  Args:
    spec: Raw Dataplex ``discoverySpec`` mapping, or ``None`` when absent.

  Returns:
    Normalized discovery configuration dictionary (empty when ``spec`` is
    ``None`` or empty).
  """
  if not spec:
    return {}
  out: JsonDict = {}
  if "enabled" in spec:
    out["enabled"] = bool(spec.get("enabled"))
  if schedule := spec.get("schedule"):
    out["schedule"] = schedule
  if include_patterns := spec.get("includePatterns"):
    out["include_patterns"] = list(include_patterns)
  if exclude_patterns := spec.get("excludePatterns"):
    out["exclude_patterns"] = list(exclude_patterns)
  csv_options = spec.get("csvOptions")
  if csv_options:
    out["csv_options"] = {
        "header_rows": csv_options.get("headerRows"),
        "delimiter": csv_options.get("delimiter"),
        "encoding": csv_options.get("encoding"),
        "type_inference_disabled": csv_options.get("disableTypeInference"),
    }
  json_options = spec.get("jsonOptions")
  if json_options:
    out["json_options"] = {
        "encoding": json_options.get("encoding"),
        "type_inference_disabled": json_options.get("disableTypeInference"),
    }
  return out


def _read_iam(
    clients: gcp_api.GcpClients, resource: str, warnings: list[str]
) -> list[planner.IamBinding]:
  """Reads the IAM policy of a legacy resource, warning instead of failing."""
  try:
    return planner.IamBinding.from_policy(
        clients.dataplex.get_iam_policy(resource)
    )
  except (errors.VpcServiceControlsError, errors.UnauthenticatedError):
    raise
  except errors.PermissionDeniedError as exc:
    warnings.append(
        f"could not read the IAM policy of {resource}: "
        f"{exc.message}; its bindings will not be migrated"
    )
    return []


def _lookup_project_id(
    clients: gcp_api.GcpClients,
    project_number: str,
    project_id_by_number: MutableMapping[str, str | None],
    warnings: list[str],
    warning_context: str,
    fallback_suffix: str = "",
) -> str | None:
  """Resolves a numeric project number via Resource Manager with caching.

  Failed lookups are cached in ``project_id_by_number`` as ``None`` so
  repeated references to an inaccessible project are not queried again.

  Args:
    clients: GCP REST API clients.
    project_number: Numeric GCP project number string to look up.
    project_id_by_number: Mutable cache mapping project numbers to resolved
      project IDs (or ``None`` when lookup failed).
    warnings: List receiving non-fatal lookup warning messages.
    warning_context: Prefix identifying the asset being resolved.
    fallback_suffix: Optional trailing clause appended to resolution warnings.

  Returns:
    Resolved Google Cloud project ID string, or ``None`` if unavailable.
  """
  if project_number not in project_id_by_number:
    resolved_project_id: str | None = None
    try:
      proj_meta = clients.resource_manager.get_project(project_number)
      candidate_project_id = str(proj_meta.get("projectId") or "").strip()
      if candidate_project_id and not candidate_project_id.isdigit():
        resolved_project_id = candidate_project_id
    except (errors.VpcServiceControlsError, errors.UnauthenticatedError):
      raise
    except errors.ApiError as exc:
      suffix = f"; {fallback_suffix}" if fallback_suffix else ""
      warnings.append(
          f"{warning_context} (projectNumber={project_number}): "
          f"{exc.message}{suffix}"
      )
    project_id_by_number[project_number] = resolved_project_id
  return project_id_by_number.get(project_number)


def _resolve_bucket_project(
    clients: gcp_api.GcpClients,
    asset: planner.AssetInfo,
    meta: Mapping[str, Any],
    warnings: list[str],
    project_id_by_number: MutableMapping[str, str | None],
) -> bool:
  """Resolves a bucket's owning project ID from its GCS ``projectNumber``.

  Falls back to looking up numeric ``asset.resource.project`` values via
  Resource Manager (failed lookups are cached in ``project_id_by_number`` as
  ``None`` so repeated references to an inaccessible project are not queried
  again). Sets ``asset.location_error`` and clears ``asset.location`` if the
  project remains numeric.

  Args:
    clients: GCP REST API clients.
    asset: Bucket asset metadata whose ``resource`` field may be updated.
    meta: Cloud Storage bucket resource JSON payload.
    warnings: List receiving non-fatal lookup warning messages.
    project_id_by_number: Mutable cache mapping project numbers to resolved
      project IDs (or ``None`` when lookup failed).

  Returns:
    ``True`` when the bucket already has or resolves to a non-numeric project
    ID, or ``False`` when it remains numeric and was marked with an error.
  """
  bucket_project_number = str(meta.get("projectNumber") or "").strip()
  if (
      not bucket_project_number or bucket_project_number == "0"
  ) and asset.resource.project.isdigit():
    bucket_project_number = asset.resource.project
  if bucket_project_number and bucket_project_number != "0":
    fallback_suffix = (
        ""
        if asset.resource.project.isdigit()
        else f"falling back to project '{asset.resource.project}'"
    )
    resolved_project = _lookup_project_id(
        clients,
        bucket_project_number,
        project_id_by_number,
        warnings,
        f"asset {asset.name}: could not resolve project ID for bucket "
        f"'{asset.resource.short_name}'",
        fallback_suffix=fallback_suffix,
    )
    if resolved_project and not resolved_project.isdigit():
      if resolved_project != asset.resource.project:
        asset.resource = naming.ResourceRef(
            asset.kind, resolved_project, asset.resource.short_name
        )
      return True
  if asset.resource.project.isdigit():
    asset.location = None
    asset.location_error = (
        f"could not resolve bucket project number '{asset.resource.project}' "
        "to a project ID"
    )
    return False
  return True


def _resolve_dataset_project(
    clients: gcp_api.GcpClients,
    asset: planner.AssetInfo,
    meta: Mapping[str, Any],
    warnings: list[str],
    project_id_by_number: MutableMapping[str, str | None],
) -> bool:
  """Resolves a BigQuery dataset's numeric project number to a project ID.

  Prefers ``meta["datasetReference"]["projectId"]`` and falls back to
  Resource Manager lookups cached in ``project_id_by_number`` (failed lookups
  are cached as ``None``). Sets ``asset.location_error`` and clears
  ``asset.location`` if the project remains numeric.

  Args:
    clients: GCP REST API clients.
    asset: BigQuery dataset asset metadata updated in place.
    meta: BigQuery dataset metadata JSON payload.
    warnings: List receiving non-fatal lookup warning messages.
    project_id_by_number: Mutable cache mapping project numbers to resolved
      project IDs (or ``None`` when lookup failed).

  Returns:
    ``True`` when the dataset already has or resolves to a non-numeric project
    ID, or ``False`` when it remains numeric and was marked with an error.
  """
  project_id = asset.resource.project
  if not project_id.isdigit():
    return True
  reference_project_id = str(
      (meta.get("datasetReference") or {}).get("projectId") or ""
  ).strip()
  if reference_project_id and not reference_project_id.isdigit():
    project_id_by_number[project_id] = reference_project_id
    resolved_project: str | None = reference_project_id
  else:
    resolved_project = _lookup_project_id(
        clients,
        project_id,
        project_id_by_number,
        warnings,
        f"asset {asset.name}: could not resolve dataset project ID",
    )
  if resolved_project and not resolved_project.isdigit():
    asset.resource = naming.ResourceRef(
        asset.kind, resolved_project, asset.resource.short_name
    )
    return True
  asset.location = None
  asset.location_error = (
      f"could not resolve dataset project number '{project_id}' to a project ID"
  )
  return False


def _resolve_location(
    clients: gcp_api.GcpClients,
    asset: planner.AssetInfo,
    warnings: list[str],
    project_id_by_number: MutableMapping[str, str | None] | None = None,
) -> None:
  """Resolves the physical location of an asset from its bucket/dataset.

  Args:
    clients: GCP REST API clients.
    asset: Asset record updated in place with resolved ``location`` and
      ``dual_regions`` (or ``location_error`` on failure).
    warnings: List receiving non-fatal asset resolution warnings.
    project_id_by_number: Optional cache mapping project numbers to project IDs,
      or ``None`` to use a per-call temporary dictionary.
  """
  try:
    resolved = True
    cache = project_id_by_number if project_id_by_number is not None else {}
    if asset.kind == config.KIND_STORAGE_BUCKET:
      meta = clients.storage.get_bucket(asset.resource.short_name)
      custom_locs = (meta.get("customPlacementConfig") or {}).get(
          "dataLocations"
      ) or []
      if custom_locs:
        normalized_locs: list[str] = []
        for loc in custom_locs:
          norm = naming.normalize_location(loc)
          if norm:
            normalized_locs.append(norm)
        asset.dual_regions = tuple(normalized_locs)
      resolved = _resolve_bucket_project(clients, asset, meta, warnings, cache)
    else:
      meta = clients.bigquery.get_dataset(
          asset.resource.project, asset.resource.short_name
      )
      resolved = _resolve_dataset_project(clients, asset, meta, warnings, cache)
    if resolved:
      asset.location = naming.normalize_location(meta.get("location"))
      if not asset.location:
        asset.location_error = "API returned no location"
  except errors.NotFoundError:
    asset.location_error = "resource no longer exists"
  except (errors.VpcServiceControlsError, errors.UnauthenticatedError):
    raise
  except errors.ApiError as exc:
    asset.location_error = exc.message
  if asset.location_error:
    warnings.append(
        f"asset {asset.name}: {asset.location_error}; the asset will be skipped"
    )


def collect_lake(
    clients: gcp_api.GcpClients, lake_name: str, warnings: list[str]
) -> planner.LakeInfo:
  """Reads the full legacy inventory of ``lake_name``.

  Args:
    clients: GCP REST API clients.
    lake_name: Full Dataplex lake resource name.
    warnings: List receiving non-fatal collection warnings.

  Returns:
    Populated ``LakeInfo`` inventory including zones, assets, and IAM.

  Raises:
    errors.MigrationError: If ``lake_name`` does not exist.
  """
  ref = naming.parse_lake_name(lake_name)
  try:
    raw_lake = clients.dataplex.get_lake(lake_name)
  except errors.NotFoundError as exc:
    raise errors.MigrationError(
        f"lake {lake_name} was not found",
        hint=(
            "check the project, location and lake id (gcloud dataplex lakes "
            "list --project=PROJECT --location=LOCATION)"
        ),
    ) from exc
  lake = planner.LakeInfo(
      name=lake_name,
      project=ref.project,
      location=ref.location,
      lake_id=ref.lake_id,
      display_name=raw_lake.get("displayName", "") or "",
      description=raw_lake.get("description", "") or "",
      metastore=((raw_lake.get("metastore") or {}).get("service")),
  )
  project_id_by_number: dict[str, str | None] = {}
  lake.iam_bindings = _read_iam(clients, lake_name, warnings)
  for raw_zone in clients.dataplex.list_zones(lake_name):
    zone_name = raw_zone["name"]
    zone = planner.ZoneInfo(
        name=zone_name,
        zone_id=naming.zone_id_from_name(zone_name),
        zone_type=str(raw_zone.get("type", "RAW") or "RAW"),
        display_name=raw_zone.get("displayName", "") or "",
        discovery=_discovery_spec(raw_zone.get("discoverySpec")),
    )
    zone.iam_bindings = _read_iam(clients, zone_name, warnings)
    for raw_asset in clients.dataplex.list_assets(zone_name):
      asset_name = raw_asset["name"]
      spec = raw_asset.get("resourceSpec") or {}
      kind = str(spec.get("type", "") or "")
      try:
        resource = naming.parse_asset_resource(
            kind, spec.get("name", ""), default_project=ref.project
        )
        if resource.project == "_":
          resource = naming.ResourceRef(
              resource.kind, ref.project, resource.short_name
          )
      except errors.MigrationError as exc:
        warnings.append(f"asset {asset_name} skipped: {exc.message}")
        resource = naming.ResourceRef(
            kind or "UNKNOWN", ref.project, spec.get("name", "") or asset_name
        )
        asset = planner.AssetInfo(
            name=asset_name,
            asset_id=naming.asset_id_from_name(asset_name),
            zone_id=zone.zone_id,
            kind=kind or "UNKNOWN",
            resource=resource,
            location_error=exc.message,
        )
        zone.assets.append(asset)
        continue
      asset = planner.AssetInfo(
          name=asset_name,
          asset_id=naming.asset_id_from_name(asset_name),
          zone_id=zone.zone_id,
          kind=kind,
          resource=resource,
          discovery=_discovery_spec(raw_asset.get("discoverySpec")),
          state=str((raw_asset.get("resourceStatus") or {}).get("state", "")),
      )
      _resolve_location(clients, asset, warnings, project_id_by_number)
      asset.iam_bindings = _read_iam(clients, asset_name, warnings)
      zone.assets.append(asset)
    lake.zones.append(zone)
  return lake


def _current_policy_sizes(
    clients: gcp_api.GcpClients,
    projects: Iterable[str],
    warnings: list[str],
) -> dict[str, int]:
  """Measures the current IAM policy size of each target project."""
  sizes: dict[str, int] = {}
  for project in projects:
    try:
      policy = clients.resource_manager.get_project_iam_policy(project)
      sizes[project] = len(json.dumps(policy))
    except (errors.VpcServiceControlsError, errors.UnauthenticatedError):
      raise
    except errors.ApiError as exc:
      warnings.append(
          f"could not read the IAM policy of projects/{project} "
          f"for size estimation: {exc.message}"
      )
  return sizes


# --------------------------------------------------------------------------- #
# Stage entry point                                                            #
# --------------------------------------------------------------------------- #
def run_preview(args: argparse.Namespace, clients: gcp_api.GcpClients) -> int:
  """Executes the preview stage; returns the process exit code.

  Args:
    args: Parsed command-line arguments for ``preview``.
    clients: GCP REST API clients.

  Returns:
    Process exit code (``0`` on success).
  """
  lake_name = _lake_name_from_args(args)
  ref = naming.parse_lake_name(lake_name)
  target_project = args.target_project or ref.project
  naming.validate_project_id(target_project, "target project")
  output_dir = args.output_dir or config.DEFAULT_OUTPUT_DIR
  state_path = plan_io.resolve_state_path(args.state_file, output_dir)
  if os.path.lexists(state_path):
    state_manager.MigrationState.load(state_path, persist=False).ensure_matches(
        target_project, lake_name
    )
  warnings: list[str] = []

  LOG.info("Inspecting lake %s", lake_name)
  lake = collect_lake(clients, lake_name, warnings)
  LOG.info(
      "Found %d zone(s) and %d asset(s)", len(lake.zones), len(lake.assets)
  )

  candidate_projects = sorted(
      {ref.project, target_project}
      | {asset.resource.project for asset in lake.assets if asset.location}
  )
  policy_sizes = _current_policy_sizes(clients, candidate_projects, warnings)

  opts = planner.PlanOptions(
      target_project=target_project,
      target_location=args.target_location,
      multi_region_handling=args.multi_region_handling,
      org_id=args.org_id,
      owner_email=args.owner_email,
      owner_name=args.owner_name,
      include_asset_tags=bool(args.include_asset_tags),
      biglake_connection=args.biglake_connection,
      max_bindings_per_domain=int(
          args.max_bindings_per_domain
          if args.max_bindings_per_domain is not None
          else config.MAX_BINDINGS_PER_DOMAIN
      ),
      iam_policy_sizes=policy_sizes,
      generated_at=state_manager.utc_now_iso(),
  )
  result = planner.build_plans(lake, opts)
  all_warnings = list(dict.fromkeys([*warnings, *result.warnings]))
  result.taxonomy["warnings"] = all_warnings

  os.makedirs(output_dir, exist_ok=True)
  taxonomy_path = args.out_taxonomy_config or os.path.join(
      output_dir, config.DEFAULT_TAXONOMY_FILE
  )
  discovery_path = args.out_discovery_config or os.path.join(
      output_dir, config.DEFAULT_DISCOVERY_FILE
  )
  access_path = args.out_access_config or os.path.join(
      output_dir, config.DEFAULT_ACCESS_FILE
  )
  plan_io.write_yaml(taxonomy_path, result.taxonomy)
  plan_io.write_yaml(discovery_path, result.discovery)
  plan_io.write_yaml(access_path, result.access)

  state = state_manager.MigrationState.load_or_create(
      state_path, target_project, lake_name, source=result.taxonomy["source"]
  )
  mutated = [
      stage for stage in state.completed_stages if stage != config.STAGE_PREVIEW
  ]
  if mutated:
    LOG.warning(
        "state file %s already records completed stages (%s): the "
        "regenerated plans replace the ones those stages were run with. "
        "Resources recorded in the state are kept and adopted on re-run, but "
        "anything whose planned name changed will be created anew and the "
        "old resource left in place; diff the new plans against the previous "
        "ones before continuing",
        state_path,
        ", ".join(mutated),
    )
  state.set_lakes_view(result.lakes_view)
  state.set_extra(
      "plan_files",
      {
          "taxonomy": os.path.abspath(taxonomy_path),
          "discovery": os.path.abspath(discovery_path),
          "access_control": os.path.abspath(access_path),
      },
  )
  state.mark_stage_complete(
      config.STAGE_PREVIEW,
      {"summary": result.summary, "warnings": len(all_warnings)},
  )

  _print_summary(
      lake,
      result,
      all_warnings,
      taxonomy_path,
      discovery_path,
      access_path,
      state_path,
  )
  return 0


def _lake_name_from_args(args: argparse.Namespace) -> str:
  """Resolves the canonical legacy lake resource name from CLI flags."""
  if args.lake:
    return args.lake
  if args.project_id and args.location and args.lake_id:
    return (
        f"projects/{args.project_id}/locations/{args.location}"
        f"/lakes/{args.lake_id}"
    )
  raise errors.UsageError(
      "preview requires --lake=projects/P/locations/L/lakes/LAKE (or the "
      "--project-id, --location and --lake-id trio)"
  )


def _print_summary(
    lake: planner.LakeInfo,
    result: planner.PlanResult,
    warnings: Sequence[str],
    taxonomy_path: str,
    discovery_path: str,
    access_path: str,
    state_path: str,
) -> None:
  """Prints the human-readable preview summary and warnings."""
  summary = result.summary
  print(f"Preview complete for {lake.name}")
  print(
      f"  zones: {summary['zones']}  assets: {summary['assets']}  "
      f"migrated: {summary['migrated_assets']}  "
      f"skipped: {summary['skipped_assets']}"
  )
  print(
      f"  data domains: {summary['data_domains']} "
      f"({', '.join(summary['locations'])})"
      f"{'  [hybrid lake -> split domains]' if summary['hybrid'] else ''}"
  )
  print(
      f"  subdomains: {summary['subdomains']}  domain bindings: "
      f"{summary['domain_bindings']}  pending bucket bindings (GAP-01): "
      f"{summary['pending_bucket_bindings']}"
  )
  print(
      f"  discovery data scans: {summary['data_scans']}  tag bindings: "
      f"{summary['tag_bindings']}  conditional IAM bindings: "
      f"{summary['iam_bindings']}  unmapped IAM bindings: "
      f"{summary['unmapped_iam_bindings']}"
  )
  print("  plan files:")
  print(f"    taxonomy:       {taxonomy_path}")
  print(f"    discovery:      {discovery_path}")
  print(f"    access control: {access_path}")
  print(f"    state:          {state_path}")
  if warnings:
    print(f"  warnings ({len(warnings)}):")
    for warning in warnings:
      print(f"    - {warning}")
  print(
      "Next step: review the plan files, then run "
      f"'migrate.py run-taxonomy --config={taxonomy_path} "
      f"--state-file={state_path}'"
  )
