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
"""Pure planning engine: turns an LZA inventory into the three proposed plans.

No I/O happens here. ``preview.py`` collects the lake inventory (zones, assets,
resource locations, legacy IAM policies) and hands it to ``build_plans`` which
returns plain dictionaries ready to be written as YAML:

* ``proposed_taxonomy.yaml``      - tag keys/values, data domains, subdomains,
                                    domain bindings;
* ``proposed_discovery.yaml``     - standalone Discovery DataScans for buckets;
* ``proposed_access_control.yaml``- tag bindings, conditional IAM bindings,
                                    SEC-01 allowed projects.

Multi-region handling (``--multi-region-handling``):

* ``split`` (default): when assets live in more than one location the lake is
  partitioned into ``<lake>-<location>`` domains, one per location, so that
  ``Location(DataDomain) == Location(Resource)`` always holds. A lake whose
  assets all share a single location keeps the plain ``<lake>`` id.
* ``fail``: any asset outside the primary location aborts the preview.
* ``skip``: assets outside the primary location are excluded with a warning.
"""

from __future__ import annotations

import collections
from collections.abc import Iterable, Mapping, Sequence
import dataclasses
import itertools
import json
import re
from typing import Any, TypeVar

import config
import errors
import naming

JsonDict = dict[str, Any]
_T = TypeVar("_T")
_LABEL_INVALID_CHARS_RE = re.compile(r"[^a-z0-9_-]+")
_BIGLAKE_CONNECTION_RE = re.compile(
    r"^projects/(?P<project>[^/\s]+)/locations/(?P<location>[^/\s]+)"
    r"/connections/(?P<connection>[a-zA-Z0-9_-]+)$"
)


# --------------------------------------------------------------------------- #
# Inventory model                                                              #
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class IamBinding:
  """One legacy IAM binding (role and members) on a lake, zone or asset.

  Attributes:
    role: Legacy Dataplex or IAM role name (for example
      ``roles/dataplex.dataReader``).
    members: Sorted principal identifiers (excluding ``deleted:`` entries).
    condition: Optional IAM condition dict attached to the legacy binding, or
      ``None`` when unconditional.
  """

  role: str
  members: list[str]
  condition: JsonDict | None = None

  @classmethod
  def from_policy(cls, policy: Mapping[str, Any] | None) -> list[IamBinding]:
    """Extracts the bindings of an IAM policy, dropping deleted principals.

    Args:
      policy: IAM policy mapping with a ``bindings`` list, or ``None`` when no
        policy was returned.

    Returns:
      Parsed ``IamBinding`` entries with ``deleted:`` members removed.
    """
    result = []
    for binding in (policy or {}).get("bindings", []) or []:
      members = [
          member
          for member in binding.get("members", []) or []
          if member and not member.startswith("deleted:")
      ]
      if binding.get("role") and members:
        result.append(
            cls(binding["role"], sorted(members), binding.get("condition"))
        )
    return result


@dataclasses.dataclass
class AssetInfo:
  """A legacy asset with its resolved resource, location and IAM.

  Attributes:
    name: Full Dataplex asset resource name.
    asset_id: Short asset identifier within its zone.
    zone_id: Short identifier of the parent zone.
    kind: Dataplex asset resource type (``BIGQUERY_DATASET`` or
      ``STORAGE_BUCKET``).
    resource: Parsed underlying Google Cloud resource reference.
    location: Normalized physical location of the underlying resource, or
      ``None`` if resolution failed.
    location_error: Human-readable reason why location resolution failed, or
      ``None`` when resolved.
    discovery: Normalized asset-level discovery overrides.
    iam_bindings: Legacy IAM bindings attached directly to this asset.
    state: Reported ``resourceStatus.state`` of the legacy asset.
    raw_location: Original physical location of a Cloud Storage bucket before
      dual-region mapping, or ``None`` when identical to ``location``.
    dual_regions: Allowed single-region locations for a dual-region Cloud
      Storage bucket, or ``()`` when not a dual-region bucket.
  """

  name: str
  asset_id: str
  zone_id: str
  kind: str
  resource: naming.ResourceRef
  location: str | None = None
  location_error: str | None = None
  discovery: JsonDict = dataclasses.field(default_factory=dict)
  iam_bindings: list[IamBinding] = dataclasses.field(default_factory=list)
  state: str = ""
  raw_location: str | None = None
  dual_regions: tuple[str, ...] = ()


@dataclasses.dataclass
class ZoneInfo:
  """A legacy zone with its discovery spec, assets and IAM.

  Attributes:
    name: Full Dataplex zone resource name.
    zone_id: Short zone identifier within the lake.
    zone_type: Legacy zone type (``RAW`` or ``CURATED``).
    display_name: Human-readable display name of the zone.
    discovery: Normalized zone-level discovery configuration.
    iam_bindings: Legacy IAM bindings attached to the zone.
    assets: Child assets belonging to this zone.
  """

  name: str
  zone_id: str
  zone_type: str = "RAW"
  display_name: str = ""
  discovery: JsonDict = dataclasses.field(default_factory=dict)
  iam_bindings: list[IamBinding] = dataclasses.field(default_factory=list)
  assets: list[AssetInfo] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class LakeInfo:
  """A legacy lake with its zones, assets and IAM, as read by preview.

  Attributes:
    name: Full Dataplex lake resource name.
    project: Source GCP project ID hosting the lake.
    location: Normalized lake location.
    lake_id: Short lake identifier.
    display_name: Human-readable display name of the lake.
    description: Free-form description recorded on the legacy lake.
    iam_bindings: Legacy IAM bindings attached at the lake level.
    zones: Child zones discovered in the lake.
    metastore: Optional Dataproc Metastore service name attached to the lake, or
      ``None`` if none is configured.
  """

  name: str
  project: str
  location: str
  lake_id: str
  display_name: str = ""
  description: str = ""
  iam_bindings: list[IamBinding] = dataclasses.field(default_factory=list)
  zones: list[ZoneInfo] = dataclasses.field(default_factory=list)
  metastore: str | None = None

  @property
  def assets(self) -> list[AssetInfo]:
    """All assets across every zone of the lake in zone order."""
    return list(
        itertools.chain.from_iterable(zone.assets for zone in self.zones)
    )


@dataclasses.dataclass
class PlanOptions:
  """Operator choices that influence the generated plans.

  Attributes:
    target_project: GCP project ID that will host the Data Domains.
    target_location: Optional primary location override, or ``None`` to default
      to the source lake's location.
    multi_region_handling: Strategy for assets outside the primary location
      (``split``, ``fail``, or ``skip``).
    org_id: Optional organization ID for org-scoped tag keys, or ``None`` for
      project-scoped tag keys.
    owner_email: Optional owner contact email recorded on created domains.
    owner_name: Optional owner display name recorded on created domains.
    include_asset_tags: When ``True``, emit asset-level tags for all assets.
    biglake_connection: Optional BigLake connection resource name for publishing
      ``BIGLAKE`` tables from Discovery DataScans.
    max_bindings_per_domain: Maximum resource bindings per subdomain shard.
    max_subdomains_per_domain: Maximum subdomains per parent Data Domain.
    iam_policy_sizes: Current serialized IAM policy byte sizes keyed by project.
    generated_at: ISO-8601 UTC timestamp recorded in the generated plan headers.
  """

  target_project: str
  target_location: str | None = None
  multi_region_handling: str = config.MultiRegionHandling.SPLIT.value
  org_id: str | None = None
  owner_email: str | None = None
  owner_name: str | None = None
  include_asset_tags: bool = False
  biglake_connection: str | None = None
  max_bindings_per_domain: int = config.MAX_BINDINGS_PER_DOMAIN
  max_subdomains_per_domain: int = config.MAX_SUBDOMAINS_PER_DOMAIN
  iam_policy_sizes: Mapping[str, int] = dataclasses.field(default_factory=dict)
  generated_at: str = ""


@dataclasses.dataclass
class PlanResult:
  """The three generated plans plus warnings and the lakes view.

  Attributes:
    taxonomy: Document dictionary for ``proposed_taxonomy.yaml``.
    discovery: Document dictionary for ``proposed_discovery.yaml``.
    access: Document dictionary for ``proposed_access_control.yaml``.
    warnings: Ordered warning messages generated during planning.
    summary: Aggregate counts printed at the end of ``preview``.
    lakes_view: Per-lake domain/asset summary persisted in state.
  """

  taxonomy: JsonDict
  discovery: JsonDict
  access: JsonDict
  warnings: list[str]
  summary: JsonDict
  lakes_view: JsonDict


# --------------------------------------------------------------------------- #
# Helpers                                                                      #
# --------------------------------------------------------------------------- #
def _label_value(text: str) -> str:
  text = _LABEL_INVALID_CHARS_RE.sub("-", str(text).lower()).strip("-_")
  return text[:63] or "unknown"


def tag_namespace(org_id: str | None, target_project: str) -> str:
  """Best-effort tag namespace used in ``resource.matchTag`` expressions.

  The authoritative ``namespacedName`` is read back from the created TagKey at
  run time; this value is only used for the human-reviewable preview.

  Args:
    org_id: Organization id when tag keys are organization-scoped, or ``None``
      when tag keys are project-scoped.
    target_project: Project hosting project-scoped tag keys.

  Returns:
    The namespace prefix (organization id or project id).
  """
  return str(org_id) if org_id else target_project


def tag_parent(org_id: str | None, target_project: str) -> str:
  """Returns the Resource Manager parent resource name for tag keys.

  Args:
    org_id: Numeric organization ID for organization-scoped tags, or ``None`` to
      scope tags to ``target_project``.
    target_project: Target GCP project ID used when ``org_id`` is ``None``.

  Returns:
    ``organizations/{org_id}`` when ``org_id`` is set, otherwise
    ``projects/{target_project}``.
  """
  return f"organizations/{org_id}" if org_id else f"projects/{target_project}"


def match_tag_expression(namespace: str, key: str, value: str) -> str:
  """Builds a CEL ``resource.matchTag`` IAM condition expression.

  Args:
    namespace: Tag namespace prefix (organization ID or project ID).
    key: Short name of the tag key.
    value: Short name of the tag value.

  Returns:
    A CEL expression matching resources carrying ``namespace/key=value``.
  """
  return f"resource.matchTag('{namespace}/{key}', '{value}')"


def _domain_contacts(opts: PlanOptions) -> JsonDict | None:
  """Returns the owner contact block for created domains, if configured.

  Args:
    opts: Planner options containing optional owner contact fields.

  Returns:
    A dict with ``email`` and ``name`` keys, or ``None`` when
    ``opts.owner_email`` is empty or ``None``.
  """
  email = (opts.owner_email or "").strip()
  if not email:
    return None
  name = (opts.owner_name or "").strip()
  return {
      "email": email,
      "name": name or email.split("@")[0],
  }


def _format_display_name(
    raw_display: str | None, fallback_id: str, suffix: str = ""
) -> str:
  """Formats a bounded, whitespace-trimmed display name."""
  display = (raw_display or "").strip() or fallback_id
  if suffix:
    display = f"{display} {suffix}"
  return display[:200].rstrip()


def _scope_key(kind: str, key: str, value: str, name: str) -> JsonDict:
  """Builds the tag descriptor used when translating IAM for one scope."""
  return {"kind": kind, "key": key, "value": value, "name": name}


def _source_block(lake: LakeInfo) -> JsonDict:
  return {
      "lake": lake.name,
      "project_id": lake.project,
      "location": lake.location,
      "lake_id": lake.lake_id,
      "display_name": lake.display_name or lake.lake_id,
  }


def _chunks(items: Sequence[_T], size: int) -> list[list[_T]]:
  if size <= 0 or not items:
    return [list(items)]
  return [list(items[i : i + size]) for i in range(0, len(items), size)]


def _validate_biglake_connection(connection: str | None) -> str | None:
  """Validates ``biglake_connection`` and returns its normalized location.

  Args:
    connection: BigLake connection resource name, or ``None`` or empty when no
      BigLake connection is configured.

  Returns:
    Normalized location of ``connection``, or ``None`` when ``connection`` is
    ``None`` or empty.
  """
  if not connection:
    return None
  match = _BIGLAKE_CONNECTION_RE.fullmatch(connection)
  if not match:
    raise errors.ValidationError(
        f"biglake connection '{connection}' is invalid; expected "
        "projects/<project>/locations/<location>/connections/<id>",
        hint=(
            "pass --biglake-connection="
            "projects/PROJECT/locations/LOCATION/connections/CONNECTION"
        ),
    )
  naming.validate_project_id(match["project"], "biglake connection project")
  conn_loc = naming.normalize_location(match["location"]) or ""
  naming.validate_location(conn_loc, "biglake connection location")
  return conn_loc


def _valid_eu_scan_region(loc: str | None) -> bool:
  """Returns True when ``loc`` is a valid European DataScan single region.

  Args:
    loc: Normalized Google Cloud location string, or ``None``.

  Returns:
    True when ``loc`` is a supported European single region for DataScans,
    False otherwise (including when ``loc`` is ``None``).
  """
  if not loc:
    return False
  return (
      naming.is_region(loc)
      and loc.startswith("europe-")
      and loc not in config.INVALID_EU_MULTI_REGION_SCAN_LOCATIONS
  )


def _select_eu_scan_region(primary_loc: str, lake_loc: str) -> str:
  """Selects a valid EU single region for ``eu`` multi-region buckets."""
  if _valid_eu_scan_region(primary_loc):
    return primary_loc
  if _valid_eu_scan_region(lake_loc):
    return lake_loc
  return "europe-west1"


def _select_preferred_scan_region(
    allowed_regions: Sequence[str], primary_loc: str, lake_loc: str
) -> str:
  """Selects an allowed scan single region matching target or lake location."""
  if primary_loc and primary_loc in allowed_regions:
    return primary_loc
  if lake_loc and lake_loc in allowed_regions:
    return lake_loc
  return allowed_regions[0]


def _resolve_bucket_discovery_locations(
    asset: AssetInfo, primary_loc: str, lake_loc: str = ""
) -> AssetInfo:
  """Returns a copy of ``asset`` with dual-region/EU bucket locations resolved."""
  if asset.kind != config.KIND_STORAGE_BUCKET:
    return asset
  raw_loc = naming.normalize_location(asset.raw_location or asset.location)
  if not raw_loc:
    return asset
  dual_target = config.DUAL_REGION_DISCOVERY_LOCATIONS.get(raw_loc)
  if dual_target is not None:
    default_domain_loc, allowed_scan_regions = dual_target
    domain_loc = default_domain_loc
    for candidate in (primary_loc, lake_loc):
      if candidate and (
          candidate in allowed_scan_regions or candidate == default_domain_loc
      ):
        domain_loc = candidate
        break
    return dataclasses.replace(
        asset,
        raw_location=raw_loc,
        dual_regions=tuple(allowed_scan_regions),
        location=domain_loc,
    )
  if asset.dual_regions:
    normalized_regions: list[str] = []
    for region in asset.dual_regions:
      norm = naming.normalize_location(region)
      if norm:
        normalized_regions.append(norm)
    allowed_scan_regions = tuple(normalized_regions)
    if allowed_scan_regions:
      is_us_dual = all(
          region.startswith("us-") for region in allowed_scan_regions
      )
      domain_loc = allowed_scan_regions[0]
      for candidate in (primary_loc, lake_loc):
        if not candidate:
          continue
        if candidate in allowed_scan_regions:
          domain_loc = candidate
          break
        if is_us_dual and candidate == "us":
          domain_loc = "us"
          break
      return dataclasses.replace(
          asset,
          raw_location=raw_loc,
          dual_regions=allowed_scan_regions,
          location=domain_loc,
      )
  if raw_loc == "eu":
    domain_loc = _select_eu_scan_region(primary_loc, lake_loc)
    return dataclasses.replace(
        asset,
        raw_location=raw_loc,
        location=domain_loc,
    )
  return asset


@dataclasses.dataclass(frozen=True)
class _TagPlan:
  """Planned Resource Manager tag hierarchy and binding lookup tables.

  Attributes:
    parent: Parent resource name owning the Resource Manager tag key.
    namespace: Resource Manager tag namespace prefix for the lake.
    lake_value: Planned tag value resource identifier for the migrated lake.
    zone_values: Mapping from zone identifier to planned tag value name.
    asset_values: Mapping from asset identifier to planned tag value name.
    keys: Ordered list of Resource Manager tag key definitions to reconcile.
  """

  parent: str
  namespace: str
  lake_value: str
  zone_values: Mapping[str, str]
  asset_values: Mapping[str, str]
  keys: list[JsonDict]


def _validate_plan_inputs(
    lake: LakeInfo, opts: PlanOptions
) -> tuple[config.MultiRegionHandling, str, str | None]:
  """Validates top-level planner options and returns normalized config.

  Args:
    lake: Inspected source Dataplex Lake metadata.
    opts: Caller-supplied migration planning options.

  Returns:
    Tuple of ``(multi_region_handling, primary_location, conn_loc)``, where
    ``conn_loc`` is the normalized location of ``opts.biglake_connection`` or
    ``None`` when no BigLake connection is configured.
  """
  handling = config.MultiRegionHandling(opts.multi_region_handling)
  naming.validate_resource_id(lake.lake_id, "lake id")
  naming.validate_project_id(opts.target_project, "target project")
  primary = naming.normalize_location(opts.target_location) or lake.location
  naming.validate_location(primary, "target location")
  if opts.org_id:
    naming.validate_org_id(opts.org_id)
  if not 1 <= opts.max_bindings_per_domain <= config.MAX_BINDINGS_PER_DOMAIN:
    raise errors.ValidationError(
        f"max_bindings_per_domain ({opts.max_bindings_per_domain}) must be "
        f"between 1 and {config.MAX_BINDINGS_PER_DOMAIN}",
        hint=(
            "pass --max-bindings-per-domain between 1 and "
            f"{config.MAX_BINDINGS_PER_DOMAIN}"
        ),
    )
  conn_loc = _validate_biglake_connection(opts.biglake_connection)
  return handling, primary, conn_loc


def _triage_assets(
    lake: LakeInfo, primary: str, warnings: list[str]
) -> tuple[list[AssetInfo], list[JsonDict]]:
  """Partitions lake assets into migratable copies and skipped records."""
  unsupported_bucket_locs = config.UNSUPPORTED_DISCOVERY_BUCKET_LOCATIONS
  skipped: list[JsonDict] = []
  usable: list[AssetInfo] = []
  for asset in lake.assets:
    if asset.kind not in config.SUPPORTED_ASSET_KINDS:
      skipped.append(_skip(asset, f"unsupported asset type '{asset.kind}'"))
      continue
    if not asset.location:
      detail = f": {asset.location_error}" if asset.location_error else ""
      skipped.append(
          _skip(asset, f"resource location could not be resolved{detail}")
      )
      continue
    if asset.kind == config.KIND_STORAGE_BUCKET:
      raw_loc = (
          naming.normalize_location(asset.raw_location or asset.location)
          or asset.location
      )
      if raw_loc in unsupported_bucket_locs and not asset.dual_regions:
        skipped.append(
            _skip(
                dataclasses.replace(asset, location=raw_loc),
                "Cloud Storage Discovery (DATA_DISCOVERY) does not support "
                f"'{raw_loc}' multi-region buckets (only 'us' and 'eu' "
                "multi-regions are supported)",
            )
        )
        warnings.append(
            f"asset {asset.name}: Cloud Storage bucket "
            f"'{asset.resource.short_name}' is in multi-region '{raw_loc}', "
            "which is not supported by Dataplex Discovery DataScans (only "
            "'us' and 'eu' multi-regions are supported); skipping asset."
        )
        continue
      usable.append(
          _resolve_bucket_discovery_locations(asset, primary, lake.location)
      )
      continue
    usable.append(asset)
  return usable, skipped


def _apply_multi_region_handling(
    lake: LakeInfo,
    usable: Sequence[AssetInfo],
    skipped: list[JsonDict],
    primary: str,
    handling: config.MultiRegionHandling,
    warnings: list[str],
) -> tuple[list[AssetInfo], list[str], str, bool]:
  """Enforces multi-region strategy and computes domain locations."""
  mismatched = [asset for asset in usable if asset.location != primary]
  if mismatched and handling == config.MultiRegionHandling.FAIL:
    listing = ", ".join(
        f"{asset.resource.spec_name} ({asset.location})"
        for asset in mismatched[:10]
    )
    raise errors.ValidationError(
        f"{len(mismatched)} asset(s) are located outside the primary location "
        f"'{primary}': {listing}",
        hint=(
            "re-run preview with --multi-region-handling=split to partition "
            "the lake into <lake>-<location> domains, or =skip to exclude "
            "the mismatched assets"
        ),
    )
  filtered = list(usable)
  if mismatched and handling == config.MultiRegionHandling.SKIP:
    for asset in mismatched:
      skipped.append(
          _skip(
              asset,
              f"location '{asset.location}' differs from primary location "
              f"'{primary}' (multi-region-handling=skip)",
          )
      )
    warnings.append(
        f"{len(mismatched)} asset(s) outside '{primary}' were skipped "
        "(--multi-region-handling=skip); they stay governed by the legacy lake"
    )
    filtered = [asset for asset in filtered if asset.location == primary]

  locations = sorted({asset.location for asset in filtered if asset.location})
  hybrid = len(locations) > 1
  if not locations:
    locations = [primary]
    if not lake.assets:
      warnings.append(
          f"lake {lake.name} has no assets; an empty data domain "
          "taxonomy will be created"
      )
    else:
      warnings.append(
          "none of the lake assets could be migrated; an empty "
          "data domain taxonomy will be created"
      )
  home = primary if primary in locations else locations[0]
  if not hybrid and locations[0] != primary:
    warnings.append(
        f"all assets live in '{locations[0]}' while the lake/primary location "
        f"is '{primary}'; the data domain is created in '{locations[0]}' so "
        "that bindings satisfy the location constraint"
    )
  if hybrid:
    warnings.append(
        f"hybrid lake detected ({', '.join(locations)}): partitioning into "
        + ", ".join(naming.make_id(lake.lake_id, loc) for loc in locations)
        + " (duplicated subdomain hierarchy per location is by design)"
    )
  return filtered, locations, home, hybrid


def _validate_project_boundary(
    lake: LakeInfo, usable: Iterable[AssetInfo], opts: PlanOptions
) -> list[str]:
  """Checks project-scoped tag boundaries and returns allowed project IDs."""
  # Without --org-id the tag keys are created under the target project, and
  # project-scoped tag keys can only be attached to resources of that very
  # project (the lake's own project does not help if it differs).
  asset_projects = sorted({asset.resource.project for asset in usable})
  foreign = [
      project for project in asset_projects if project != opts.target_project
  ]
  if foreign and not opts.org_id:
    raise errors.ValidationError(
        f"the tag keys would be scoped to project '{opts.target_project}' "
        f"but the lake governs assets in other projects ({', '.join(foreign)});"
        " project-scoped tag keys cannot be bound to resources of other "
        "projects",
        hint=(
            "re-run preview with --org-id=<ORGANIZATION_ID> to create "
            "organization-scoped tag keys (or, when all assets live in one "
            "project, with --target-project=<that project>)"
        ),
    )
  return sorted(set(asset_projects) | {lake.project, opts.target_project})


def _build_tag_plan(
    lake: LakeInfo, usable: Iterable[AssetInfo], opts: PlanOptions
) -> _TagPlan:
  """Computes Resource Manager tag keys, values, and scope descriptors."""
  parent = tag_parent(opts.org_id, opts.target_project)
  namespace = tag_namespace(opts.org_id, opts.target_project)
  lake_parts = (lake.project, lake.lake_id) if opts.org_id else (lake.lake_id,)
  lake_value = naming.make_tag_short_name(*lake_parts)
  zone_values = {
      zone.zone_id: naming.make_tag_short_name(*lake_parts, zone.zone_id)
      for zone in lake.zones
  }
  asset_values: dict[str, str] = {}
  usable_list = list(usable)
  for asset in usable_list:
    if opts.include_asset_tags or asset.iam_bindings:
      asset_values[asset.name] = naming.make_tag_short_name(
          *lake_parts, asset.zone_id, asset.asset_id
      )
  tag_keys: list[JsonDict] = [
      {
          "short_name": config.TAG_KEY_LAKE,
          "description": config.TAG_KEY_DESCRIPTIONS[config.TAG_KEY_LAKE],
          "values": [{
              "short_name": lake_value,
              "description": f"Dataplex lake {lake.name}"[:256],
          }],
      },
      {
          "short_name": config.TAG_KEY_ZONE,
          "description": config.TAG_KEY_DESCRIPTIONS[config.TAG_KEY_ZONE],
          "values": [
              {
                  "short_name": zone_values[zone.zone_id],
                  "description": f"Dataplex zone {zone.name}"[:256],
              }
              for zone in lake.zones
          ],
      },
  ]
  if asset_values:
    tag_keys.append({
        "short_name": config.TAG_KEY_ASSET,
        "description": config.TAG_KEY_DESCRIPTIONS[config.TAG_KEY_ASSET],
        "values": [
            {
                "short_name": asset_values[asset.name],
                "description": f"Dataplex asset {asset.name}"[:256],
            }
            for asset in usable_list
            if asset.name in asset_values
        ],
    })
  return _TagPlan(
      parent=parent,
      namespace=namespace,
      lake_value=lake_value,
      zone_values=zone_values,
      asset_values=asset_values,
      keys=tag_keys,
  )


def _build_domains(
    lake: LakeInfo,
    locations: Sequence[str],
    hybrid: bool,
    base_labels: Mapping[str, str],
    contacts: Mapping[str, Any] | None,
    opts: PlanOptions,
) -> dict[str, JsonDict]:
  """Builds top-level Data Domain entries keyed by normalized location.

  Args:
    lake: Inspected source Dataplex Lake metadata.
    locations: Normalized target locations for the Data Domains.
    hybrid: Whether a multi-location lake is split into per-region domains.
    base_labels: Base resource labels copied onto each domain entry.
    contacts: Ownership metadata mapping for ``owner``, or ``None`` to leave
      each domain's ``owner`` field unset (``None``).
    opts: Caller-supplied migration planning options.

  Returns:
    Dictionary mapping normalized location strings to Data Domain plan entries.
  """
  domains: dict[str, JsonDict] = {}
  owner = dict(contacts) if contacts is not None else None
  for loc in locations:
    domain_id = (
        naming.make_id(lake.lake_id, loc)
        if hybrid
        else naming.make_id(lake.lake_id)
    )
    domains[loc] = {
        "id": domain_id,
        "name": naming.data_domain_name(opts.target_project, loc, domain_id),
        "location": loc,
        "display_name": _format_display_name(
            lake.display_name, lake.lake_id, f"({loc})" if hybrid else ""
        ),
        "description": _domain_description(lake, loc if hybrid else None),
        "labels": dict(base_labels),
        "owner": owner,
        "subdomains": [],
    }
  return domains


def _build_subdomain_shard(
    lake: LakeInfo,
    zone: ZoneInfo,
    domain: Mapping[str, Any],
    loc: str,
    index: int,
    shard: Sequence[AssetInfo],
    pending: Sequence[AssetInfo],
    base_labels: Mapping[str, str],
    contacts: Mapping[str, Any] | None,
    opts: PlanOptions,
    seen_domains: dict[str, str],
    asset_targets: dict[str, JsonDict],
) -> tuple[JsonDict, int, int]:
  """Builds one subdomain shard and records its domain/pending bindings.

  Args:
    lake: Inspected source Dataplex Lake metadata.
    zone: Source zone represented by this subdomain shard.
    domain: Parent Data Domain plan dictionary in ``loc``.
    loc: Normalized target location for the subdomain shard.
    index: One-based shard index within ``zone`` for location ``loc``.
    shard: Immediately bindable assets assigned to this subdomain shard.
    pending: Assets awaiting readiness or manual handling before binding.
    base_labels: Base resource labels copied onto the subdomain entry.
    contacts: Ownership metadata mapping for ``owner``, or ``None`` to leave the
      subdomain's ``owner`` field unset (``None``).
    opts: Caller-supplied migration planning options.
    seen_domains: Tracks derived Data Domain resource names to detect
      collisions.
    asset_targets: Populated in place with target subdomain metadata per asset.

  Returns:
    Tuple of ``(subdomain_dict, bindable_count, pending_count)``.
  """
  base_sub_id = naming.make_id(lake.lake_id, zone.zone_id)
  sub_id = (
      base_sub_id
      if index == 1
      else naming.make_id(base_sub_id, f"shard-{index}")
  )
  sub_name = naming.data_domain_name(opts.target_project, loc, sub_id)
  if sub_name in seen_domains:
    raise errors.ValidationError(
        f"derived data domain name '{sub_name}' collides between "
        f"{seen_domains[sub_name]} and zone {zone.name}",
        hint="rename one of the conflicting zones before migrating",
    )
  seen_domains[sub_name] = f"zone {zone.name} (shard {index})"
  subdomain: JsonDict = {
      "id": sub_id,
      "name": sub_name,
      "location": loc,
      "parent": domain["name"],
      "display_name": _format_display_name(
          zone.display_name,
          zone.zone_id,
          f"(shard {index})" if index > 1 else "",
      ),
      "description": (
          f"Migrated from Dataplex zone {zone.name} ({zone.zone_type})"
      ),
      "labels": {
          **base_labels,
          config.LABEL_SOURCE_ZONE: _label_value(zone.zone_id),
          config.LABEL_ZONE_TYPE: _label_value(zone.zone_type or "raw"),
      },
      "owner": dict(contacts) if contacts is not None else None,
      "source_zone": zone.name,
      "zone_type": zone.zone_type,
      "shard": index,
      "bindings": [],
      "pending_bindings": [],
  }
  seen_bindings: dict[str, str] = {}
  for asset in shard:
    binding_id = naming.make_id(asset.asset_id)
    if binding_id in seen_bindings:
      raise errors.ValidationError(
          f"derived binding id '{binding_id}' in {sub_name} collides "
          f"between {seen_bindings[binding_id]} and {asset.name}",
          hint="rename one of the conflicting assets before migrating",
      )
    seen_bindings[binding_id] = asset.name
    subdomain["bindings"].append({
        "id": binding_id,
        "resource": asset.resource.full_name,
        "resource_type": asset.kind,
        "location": asset.location,
        "source_asset": asset.name,
    })
    asset_targets[asset.name] = {
        "domain": domain["name"],
        "subdomain": sub_name,
    }
  for asset in pending:
    subdomain["pending_bindings"].append({
        "resource": asset.resource.full_name,
        "resource_type": asset.kind,
        "location": asset.location,
        "source_asset": asset.name,
        "reason": config.GAP_01_NOTICE,
    })
    asset_targets[asset.name] = {
        "domain": domain["name"],
        "subdomain": sub_name,
    }
  return subdomain, len(shard), len(pending)


def _populate_subdomains(
    lake: LakeInfo,
    usable: Sequence[AssetInfo],
    domains: Mapping[str, JsonDict],
    home: str,
    base_labels: Mapping[str, str],
    contacts: Mapping[str, Any] | None,
    opts: PlanOptions,
    warnings: list[str],
) -> tuple[dict[str, JsonDict], int, int]:
  """Populates sharded subdomains and enforces per-domain subdomain limits.

  Args:
    lake: Inspected source Dataplex Lake metadata.
    usable: Non-skipped source assets eligible for migration.
    domains: Planned top-level Data Domains keyed by normalized location.
    home: Normalized primary migration location used for empty zones.
    base_labels: Base resource labels copied onto created subdomain entries.
    contacts: Ownership metadata mapping for ``owner``, or ``None`` to leave
      subdomain ``owner`` fields unset (``None``).
    opts: Caller-supplied migration planning options.
    warnings: Mutable list receiving non-fatal planning warnings.

  Returns:
    Tuple of ``(asset_targets, binding_total, pending_total)``.
  """
  asset_targets: dict[str, JsonDict] = {}
  seen_domains: dict[str, str] = {
      domain["name"]: f"lake {lake.name}" for domain in domains.values()
  }
  binding_total = 0
  pending_total = 0
  for zone in lake.zones:
    naming.validate_resource_id(zone.zone_id, f"zone id of {zone.name}")
    by_loc: dict[str, list[AssetInfo]] = collections.defaultdict(list)
    for asset in usable:
      if asset.zone_id == zone.zone_id and asset.location:
        by_loc[asset.location].append(asset)
    for loc in sorted(by_loc) or [home]:
      domain = domains[loc]
      zone_assets = sorted(by_loc.get(loc, []), key=lambda item: item.asset_id)
      bindable = [
          asset
          for asset in zone_assets
          if asset.kind in config.BINDABLE_ASSET_KINDS
      ]
      pending = [
          asset
          for asset in zone_assets
          if asset.kind not in config.BINDABLE_ASSET_KINDS
      ]
      shards = _chunks(bindable, opts.max_bindings_per_domain)
      if len(shards) > 1:
        warnings.append(
            f"zone {zone.zone_id} has {len(bindable)} bindable assets in "
            f"'{loc}', above the {opts.max_bindings_per_domain}-binding limit; "
            f"sharding into {len(shards)} subdomains"
        )
      for index, shard in enumerate(shards, start=1):
        subdomain, added_bindings, added_pending = _build_subdomain_shard(
            lake,
            zone,
            domain,
            loc,
            index,
            shard,
            pending if index == 1 else (),
            base_labels,
            contacts,
            opts,
            seen_domains,
            asset_targets,
        )
        domain["subdomains"].append(subdomain)
        binding_total += added_bindings
        pending_total += added_pending

  for domain_loc, domain in domains.items():
    subdomains = domain["subdomains"]
    if len(subdomains) > opts.max_subdomains_per_domain:
      source_zone_count = len({sub["source_zone"] for sub in subdomains})
      raise errors.ValidationError(
          f"Data Domain '{domain['id']}' in location '{domain_loc}' requires "
          f"{len(subdomains)} subdomains (from {source_zone_count} "
          f"source zone(s) after {opts.max_bindings_per_domain}-asset "
          "sharding), exceeding the Data Domains limit of "
          f"{opts.max_subdomains_per_domain} subdomains per parent domain.",
          hint=(
              "Consolidate zones or reduce the number of "
              f">{opts.max_bindings_per_domain}-asset shards in location "
              f"'{domain_loc}' before migrating."
          ),
      )
  if pending_total:
    warnings.append(
        f"{pending_total} Cloud Storage bucket asset(s) will be migrated via "
        "Discovery DataScans (GAP-01: buckets cannot be bound to domains)"
    )
  return asset_targets, binding_total, pending_total


def _build_tag_bindings(
    usable: Iterable[AssetInfo], tag_plan: _TagPlan
) -> list[JsonDict]:
  """Builds Resource Manager tag binding entries for all usable assets."""
  tag_bindings: list[JsonDict] = []
  for asset in sorted(usable, key=lambda item: item.name):
    tags = [
        {"key": config.TAG_KEY_LAKE, "value": tag_plan.lake_value},
        {
            "key": config.TAG_KEY_ZONE,
            "value": tag_plan.zone_values[asset.zone_id],
        },
    ]
    asset_tag_value = tag_plan.asset_values.get(asset.name)
    if asset_tag_value is not None:
      tags.append({
          "key": config.TAG_KEY_ASSET,
          "value": asset_tag_value,
      })
    tag_bindings.append({
        "resource": asset.resource.full_name,
        "resource_type": asset.kind,
        "project_id": asset.resource.project,
        "location": asset.raw_location or asset.location,
        "source_asset": asset.name,
        "tags": tags,
    })
  return tag_bindings


def _translate_iam_and_estimate_sizes(
    lake: LakeInfo,
    usable: Sequence[AssetInfo],
    tag_plan: _TagPlan,
    opts: PlanOptions,
    warnings: list[str],
) -> tuple[list[JsonDict], list[JsonDict], dict[str, JsonDict]]:
  """Translates legacy IAM and estimates resulting policy byte sizes."""
  iam_bindings: list[JsonDict] = []
  unmapped: list[JsonDict] = []
  _translate_scope(
      lake.iam_bindings,
      usable,
      "lake",
      lake.name,
      _scope_key(
          "lake", config.TAG_KEY_LAKE, tag_plan.lake_value, lake.lake_id
      ),
      tag_plan.namespace,
      iam_bindings,
      unmapped,
  )
  for zone in lake.zones:
    _translate_scope(
        zone.iam_bindings,
        [asset for asset in usable if asset.zone_id == zone.zone_id],
        "zone",
        zone.name,
        _scope_key(
            "zone",
            config.TAG_KEY_ZONE,
            tag_plan.zone_values[zone.zone_id],
            f"{lake.lake_id}/{zone.zone_id}",
        ),
        tag_plan.namespace,
        iam_bindings,
        unmapped,
    )
  for asset in usable:
    if asset.iam_bindings:
      _translate_scope(
          asset.iam_bindings,
          [asset],
          "asset",
          asset.name,
          _scope_key(
              "asset",
              config.TAG_KEY_ASSET,
              tag_plan.asset_values[asset.name],
              f"{lake.lake_id}/{asset.zone_id}/{asset.asset_id}",
          ),
          tag_plan.namespace,
          iam_bindings,
          unmapped,
      )
  iam_bindings = _merge_bindings(iam_bindings)
  for item in unmapped:
    warnings.append(
        f"IAM binding {item['role']} on {item['resource']} was not "
        f"translated: {item['reason']}"
    )
  policy_estimate = _estimate_policy_size(iam_bindings, opts.iam_policy_sizes)
  for project, est in policy_estimate.items():
    if est["projected_bytes"] > config.MAX_IAM_POLICY_BYTES:
      warnings.append(
          f"projected IAM policy of projects/{project} is"
          f" {est['projected_bytes']} bytes, above the hard"
          f" {config.MAX_IAM_POLICY_BYTES}-byte limit; consolidate access at"
          " the zone level or use groups before running run-access-control"
      )
    elif est["projected_bytes"] > config.IAM_POLICY_WARN_BYTES:
      warnings.append(
          f"projected IAM policy of projects/{project} is "
          f"{est['projected_bytes']} bytes (warning threshold "
          f"{config.IAM_POLICY_WARN_BYTES}); consider consolidating bindings"
      )
  return iam_bindings, unmapped, policy_estimate


def _assemble_plan_result(
    *,
    lake: LakeInfo,
    opts: PlanOptions,
    handling: config.MultiRegionHandling,
    primary: str,
    locations: Sequence[str],
    hybrid: bool,
    usable: Sequence[AssetInfo],
    skipped: Sequence[JsonDict],
    domains: Mapping[str, JsonDict],
    asset_targets: Mapping[str, Mapping[str, Any]],
    binding_total: int,
    pending_total: int,
    allowed_projects: Sequence[str],
    tag_plan: _TagPlan,
    tag_bindings: Sequence[JsonDict],
    iam_bindings: Sequence[JsonDict],
    unmapped: Sequence[JsonDict],
    policy_estimate: Mapping[str, JsonDict],
    data_scans: Sequence[JsonDict],
    notices: Sequence[str],
    warnings: Sequence[str],
) -> PlanResult:
  """Assembles the final three plan documents, summary, and lakes view."""
  source = _source_block(lake)
  owner_email = (opts.owner_email or "").strip() or None
  owner_name = (opts.owner_name or "").strip() or None
  target = {
      "project_id": opts.target_project,
      "primary_location": primary,
      "multi_region_handling": handling.value,
      "hybrid": hybrid,
      "owner_email": owner_email,
      "owner_name": owner_name,
  }
  data_domains = [domains[loc] for loc in locations]
  taxonomy = {
      "version": config.CONFIG_VERSION,
      "kind": config.KIND_TAXONOMY,
      "generated_at": opts.generated_at,
      "source": source,
      "target": target,
      "tags": {
          "parent": tag_plan.parent,
          "namespace": tag_plan.namespace,
          "keys": tag_plan.keys,
      },
      "data_domains": data_domains,
      "skipped_assets": list(skipped),
      "unmigrated_settings": _unmigrated(lake),
      "warnings": list(warnings),
  }
  discovery = {
      "version": config.CONFIG_VERSION,
      "kind": config.KIND_DISCOVERY,
      "generated_at": opts.generated_at,
      "source": source,
      "target": {"project_id": opts.target_project},
      "data_scans": list(data_scans),
      "notices": list(notices),
  }
  access = {
      "version": config.CONFIG_VERSION,
      "kind": config.KIND_ACCESS,
      "generated_at": opts.generated_at,
      "source": source,
      "target": {"project_id": opts.target_project},
      "allowed_projects": list(allowed_projects),
      "tags": {"parent": tag_plan.parent, "namespace": tag_plan.namespace},
      "tag_bindings": list(tag_bindings),
      "iam_policy_updates": {"bindings": list(iam_bindings)},
      "unmapped_bindings": list(unmapped),
      "policy_size_estimate": dict(policy_estimate),
  }
  lakes_view = {
      lake.lake_id: {
          "region": lake.location,
          "domains": {
              domain["id"]: {
                  "region": domain["location"],
                  "assets": sorted(
                      asset.resource.spec_name
                      for asset in usable
                      if asset_targets.get(asset.name, {}).get("domain")
                      == domain["name"]
                  ),
              }
              for domain in data_domains
          },
      }
  }
  summary = {
      "zones": len(lake.zones),
      "assets": len(lake.assets),
      "migrated_assets": len(usable),
      "skipped_assets": len(skipped),
      "data_domains": len(data_domains),
      "subdomains": sum(len(domain["subdomains"]) for domain in data_domains),
      "domain_bindings": binding_total,
      "pending_bucket_bindings": pending_total,
      "data_scans": len(data_scans),
      "tag_bindings": len(tag_bindings),
      "iam_bindings": len(iam_bindings),
      "unmapped_iam_bindings": len(unmapped),
      "hybrid": hybrid,
      "locations": list(locations),
  }
  return PlanResult(
      taxonomy, discovery, access, list(warnings), summary, lakes_view
  )


# --------------------------------------------------------------------------- #
# Main entry point                                                             #
# --------------------------------------------------------------------------- #
def build_plans(lake: LakeInfo, opts: PlanOptions) -> PlanResult:
  """Builds the taxonomy, discovery and access-control plans for ``lake``.

  Args:
    lake: Collected legacy lake inventory including zones, assets, and IAM.
    opts: Operator options controlling target project, location, and tagging.

  Returns:
    A ``PlanResult`` containing the three plan documents, warnings, summary
    counts, and the ``lakes_view`` state snapshot.

  Raises:
    errors.ValidationError: If identifiers, project boundaries, subdomain
      limits, or location constraints fail pre-flight validation.
  """
  warnings: list[str] = []
  handling, primary, conn_loc = _validate_plan_inputs(lake, opts)
  usable, skipped = _triage_assets(lake, primary, warnings)
  usable, locations, home, hybrid = _apply_multi_region_handling(
      lake, usable, skipped, primary, handling, warnings
  )
  allowed_projects = _validate_project_boundary(lake, usable, opts)
  tag_plan = _build_tag_plan(lake, usable, opts)
  contacts = _domain_contacts(opts)
  base_labels = {
      config.LABEL_SOURCE_LAKE: _label_value(lake.lake_id),
      config.LABEL_SOURCE_LOCATION: _label_value(lake.location),
      config.LABEL_MANAGED_BY: config.LABEL_MANAGED_BY_VALUE,
  }
  domains = _build_domains(lake, locations, hybrid, base_labels, contacts, opts)
  asset_targets, binding_total, pending_total = _populate_subdomains(
      lake, usable, domains, home, base_labels, contacts, opts, warnings
  )
  tag_bindings = _build_tag_bindings(usable, tag_plan)
  iam_bindings, unmapped, policy_estimate = _translate_iam_and_estimate_sizes(
      lake, usable, tag_plan, opts, warnings
  )
  zone_by_id = {zone.zone_id: zone for zone in lake.zones}
  data_scans, notices = _plan_discovery(
      lake,
      usable,
      zone_by_id,
      asset_targets,
      primary,
      opts,
      warnings=warnings,
      conn_loc=conn_loc,
  )
  return _assemble_plan_result(
      lake=lake,
      opts=opts,
      handling=handling,
      primary=primary,
      locations=locations,
      hybrid=hybrid,
      usable=usable,
      skipped=skipped,
      domains=domains,
      asset_targets=asset_targets,
      binding_total=binding_total,
      pending_total=pending_total,
      allowed_projects=allowed_projects,
      tag_plan=tag_plan,
      tag_bindings=tag_bindings,
      iam_bindings=iam_bindings,
      unmapped=unmapped,
      policy_estimate=policy_estimate,
      data_scans=data_scans,
      notices=notices,
      warnings=warnings,
  )


# --------------------------------------------------------------------------- #
# Internals                                                                    #
# --------------------------------------------------------------------------- #
def _skip(asset: AssetInfo, reason: str) -> JsonDict:
  location = (
      naming.normalize_location(asset.raw_location or asset.location)
      or asset.location
  )
  return {
      "source_asset": asset.name,
      "resource": asset.resource.spec_name,
      "resource_type": asset.kind,
      "location": location,
      "reason": reason,
  }


def _domain_description(lake: LakeInfo, loc: str | None) -> str:
  """Formats the DataDomain description, optionally noting split location.

  Args:
    lake: Legacy lake metadata.
    loc: Split location suffix, or ``None`` when the domain is not split.

  Returns:
    Truncated description string (at most 1024 characters).
  """
  text = f"Migrated from Dataplex lake {lake.name}"
  if loc:
    text += f" (assets located in {loc})"
  if lake.description:
    text += f". {lake.description}"
  return text[:1024]


def _unmigrated(lake: LakeInfo) -> list[JsonDict]:
  items = []
  if lake.metastore:
    items.append({
        "setting": "lake.metastore.service",
        "value": lake.metastore,
        "note": (
            "Dataproc Metastore attachment has no Data Domain equivalent; "
            "attach the metastore to the Catalog separately if needed."
        ),
    })
  return items


def _translate_scope(
    legacy: Iterable[IamBinding],
    scope_assets: Iterable[AssetInfo],
    scope_kind: str,
    scope_name: str,
    tag: Mapping[str, Any],
    namespace: str,
    out: list[JsonDict],
    unmapped: list[JsonDict],
) -> None:
  """Translates legacy bindings of one lake/zone/asset into tagged bindings."""
  kinds_by_project: dict[str, set[str]] = collections.defaultdict(set)
  for asset in scope_assets:
    kinds_by_project[asset.resource.project].add(asset.kind)
  for binding in legacy:
    base = {
        "resource": scope_name,
        "role": binding.role,
        "members": list(binding.members),
    }
    if binding.condition:
      unmapped.append({
          **base,
          "reason": (
              "legacy binding carries an IAM "
              "condition; merge it manually with the tag condition"
          ),
      })
      continue
    roles = config.ROLE_TRANSLATION.get(binding.role)
    if roles is None:
      unmapped.append({
          **base,
          "reason": (
              "no data-plane equivalent for this "
              "role; grant the required BigQuery/Storage role "
              "manually if still needed"
          ),
      })
      continue
    if not kinds_by_project:
      unmapped.append({
          **base,
          "reason": (
              f"the {scope_kind} has no migratable "
              "assets, so no resource would be covered"
          ),
      })
      continue
    expression = match_tag_expression(namespace, tag["key"], tag["value"])
    emitted = False
    for project, kinds in sorted(kinds_by_project.items()):
      for role in roles:
        if (
            role.startswith(config.BIGQUERY_ROLE_PREFIX)
            and config.KIND_BIGQUERY_DATASET not in kinds
        ):
          continue
        if (
            role.startswith(config.STORAGE_ROLE_PREFIX)
            and config.KIND_STORAGE_BUCKET not in kinds
        ):
          continue
        out.append({
            "resource": f"projects/{project}",
            "role": role,
            "members": list(binding.members),
            "condition": {
                "title": f"LZA {scope_kind} {tag['name']}"[:100],
                "description": (
                    f"Migrated from {binding.role} on {scope_name} "
                    f"by {config.TOOL_NAME}"
                )[:256],
                "expression": expression,
            },
            "tag": {"key": tag["key"], "value": tag["value"]},
            "source": {
                "resource": scope_name,
                "role": binding.role,
                "scope": scope_kind,
            },
        })
        emitted = True
    if not emitted:
      unmapped.append({
          **base,
          "reason": (
              f"translated role(s) ({', '.join(roles)}) do not apply to the "
              f"asset types in this {scope_kind}"
          ),
      })


def _merge_bindings(bindings: Iterable[Mapping[str, Any]]) -> list[JsonDict]:
  """Merges members of bindings that share resource, role and condition."""
  merged: dict[tuple[str, str, str], JsonDict] = {}
  for binding in bindings:
    key = (
        binding["resource"],
        binding["role"],
        binding["condition"]["expression"],
    )
    existing = merged.get(key)
    if existing is None:
      merged[key] = dict(binding)
      continue
    existing["members"] = sorted(
        set(existing["members"]) | set(binding["members"])
    )
    first_source = existing.pop("source", None)
    sources = existing.setdefault(
        "sources", [first_source] if first_source is not None else []
    )
    if binding["source"] not in sources:
      sources.append(binding["source"])
  return list(merged.values())


def _estimate_policy_size(
    bindings: Iterable[Mapping[str, Any]], current_sizes: Mapping[str, int]
) -> dict[str, JsonDict]:
  """Estimates the project IAM policy size after adding ``bindings``."""
  per_project: dict[str, int] = collections.defaultdict(int)
  for binding in bindings:
    project = binding["resource"].split("/", 1)[1]
    per_project[project] += len(
        json.dumps({
            "role": binding["role"],
            "members": binding["members"],
            "condition": binding["condition"],
        })
    )
  result = {}
  for project, added in sorted(per_project.items()):
    current = int(current_sizes.get(project, 0) or 0)
    result[project] = {
        "current_bytes": current,
        "added_bytes": added,
        "projected_bytes": current + added,
        "warn_threshold_bytes": config.IAM_POLICY_WARN_BYTES,
        "hard_limit_bytes": config.MAX_IAM_POLICY_BYTES,
    }
  return result


def _effective(
    asset: AssetInfo, zone: ZoneInfo | None, key: str, default: Any
) -> Any:
  """Returns the effective discovery setting with asset-over-zone fallback.

  Empty values ``(None, "", [])`` fall through to the parent zone or
  ``default``, while explicit ``False`` (or ``0``) is preserved.

  Args:
    asset: Cloud Storage asset whose discovery setting is being resolved.
    zone: Parent zone providing fallback discovery settings, or ``None``.
    key: Discovery setting key name to look up.
    default: Value returned when neither asset nor zone sets ``key``.

  Returns:
    The first non-empty discovery value found, or ``default``.
  """
  asset_val = asset.discovery.get(key)
  if asset_val not in (None, "", []):
    return asset_val
  if zone is not None:
    zone_val = zone.discovery.get(key)
    if zone_val not in (None, "", []):
      return zone_val
  return default


def _select_scan_location(
    lake: LakeInfo,
    asset: AssetInfo,
    home: str,
    notices: list[str],
    warnings: list[str] | None = None,
) -> str:
  """Selects a valid Discovery DataScan region for a Cloud Storage bucket.

  Args:
    lake: Inspected source Dataplex Lake metadata.
    asset: Source Cloud Storage bucket asset metadata.
    home: Normalized primary migration location.
    notices: Mutable list receiving informational relocation notices.
    warnings: Optional mutable list that also receives relocation warnings;
      passing ``None`` records notices only in ``notices``.

  Returns:
    Normalized Google Cloud region where the Discovery DataScan should run.
  """
  invalid_eu = config.INVALID_EU_MULTI_REGION_SCAN_LOCATIONS
  asset_loc = asset.location
  raw_loc = naming.normalize_location(asset.raw_location or asset_loc)
  if asset.dual_regions:
    return _select_preferred_scan_region(
        asset.dual_regions, home, lake.location
    )
  if raw_loc == "eu":
    if _valid_eu_scan_region(home) or _valid_eu_scan_region(lake.location):
      return _select_eu_scan_region(home, lake.location)
    scan_location = "europe-west1"
    rejected = next(
        (loc for loc in (home, lake.location) if loc in invalid_eu), None
    )
    if rejected:
      msg = (
          f"asset {asset.name}: Discovery DataScans for 'eu' "
          f"multi-region buckets cannot run in '{rejected}' "
          f"({', '.join(sorted(invalid_eu))} are not supported); "
          f"placing DataScan in '{scan_location}' instead."
      )
      if warnings is not None:
        warnings.append(msg)
      notices.append(msg)
    return scan_location
  if asset_loc and not naming.is_region(asset_loc):
    if asset_loc == "us":
      if home and naming.is_region(home) and home.startswith("us-"):
        return home
      if (
          lake.location
          and naming.is_region(lake.location)
          and lake.location.startswith("us-")
      ):
        return lake.location
      return "us-central1"
    if home and naming.is_region(home):
      return home
    if naming.is_region(lake.location):
      return lake.location
    return "us-central1"
  if asset_loc and naming.is_region(asset_loc):
    return asset_loc
  if naming.is_region(home):
    return home
  return lake.location


def _bucket_publishing_config(
    asset: AssetInfo,
    opts: PlanOptions,
    conn_loc: str | None,
    notices: list[str],
    warnings: list[str] | None = None,
) -> JsonDict:
  """Builds the BigQuery publishing config for one bucket DataScan.

  Args:
    asset: Source Cloud Storage bucket asset metadata.
    opts: Caller-supplied migration planning options.
    conn_loc: Normalized location of ``opts.biglake_connection``, or ``None``
      when no BigLake connection is configured (selecting ``EXTERNAL`` table
      publishing).
    notices: Mutable list receiving fallback notices when ``conn_loc`` differs.
    warnings: Optional mutable list that also receives fallback warnings;
      passing ``None`` records mismatch notices only in ``notices``.

  Returns:
    BigQuery publishing configuration dictionary for the Discovery DataScan.
  """
  if opts.biglake_connection and asset.location == conn_loc:
    return {
        "table_type": "BIGLAKE",
        "connection": opts.biglake_connection,
        "location": asset.location,
    }
  if opts.biglake_connection:
    msg = (
        f"asset {asset.name}: BigLake connection "
        f"'{opts.biglake_connection}' is in '{conn_loc}', which differs from "
        f"publishing location '{asset.location}'; falling back to EXTERNAL "
        "table publishing."
    )
    if warnings is not None:
      warnings.append(msg)
    notices.append(msg)
  return {
      "table_type": "EXTERNAL",
      "connection": None,
      "location": asset.location,
  }


def _plan_discovery(
    lake: LakeInfo,
    usable: Iterable[AssetInfo],
    zone_by_id: Mapping[str, ZoneInfo],
    asset_targets: Mapping[str, Mapping[str, Any]],
    home: str,
    opts: PlanOptions,
    warnings: list[str] | None = None,
    conn_loc: str | None = None,
) -> tuple[list[JsonDict], list[str]]:
  """Plans one Discovery DataScan per Cloud Storage asset.

  Args:
    lake: Legacy lake metadata.
    usable: Migratable assets selected for planning.
    zone_by_id: Mapping from zone ID to ``ZoneInfo``.
    asset_targets: Mapping from asset name to target domain/subdomain names.
    home: Primary migration location.
    opts: Operator planning options.
    warnings: Optional list receiving discovery warnings, or ``None`` to skip
      collecting warnings.
    conn_loc: Normalized location of ``opts.biglake_connection``, or ``None``
      when omitted or derived on demand.

  Returns:
    Tuple of ``(data_scans, notices)`` for ``proposed_discovery.yaml``.
  """
  if opts.biglake_connection and conn_loc is None:
    conn_loc = _validate_biglake_connection(opts.biglake_connection)
  scans: list[JsonDict] = []
  notices: list[str] = []
  usable_list = list(usable)
  buckets = [
      asset for asset in usable_list if asset.kind == config.KIND_STORAGE_BUCKET
  ]
  if buckets:
    notices.append(config.GAP_01_NOTICE)
    if not opts.biglake_connection:
      notices.append(
          "No --biglake-connection was given: DataScans publish EXTERNAL "
          "tables. Provide a BigLake connection to publish BIGLAKE tables "
          "with fine-grained access control."
      )
  if any(asset.kind == config.KIND_BIGQUERY_DATASET for asset in usable_list):
    notices.append(
        "BigQuery dataset assets need no Discovery DataScan: their tables are "
        "catalogued automatically by Dataplex Universal Catalog."
    )
  seen_scans: dict[str, str] = {}
  for asset in sorted(buckets, key=lambda item: item.name):
    zone = zone_by_id.get(asset.zone_id)
    enabled = bool(_effective(asset, zone, "enabled", False))
    schedule = _effective(asset, zone, "schedule", None)
    if enabled and not schedule:
      # Legacy discovery without a cron ran every 60 minutes; an on-demand
      # DataScan would never run unless triggered by hand.
      schedule = config.DEFAULT_DISCOVERY_CRON
      notices.append(
          f"{asset.name}: legacy discovery had no explicit schedule; the "
          f"DataScan is scheduled hourly ({schedule}) to match the legacy "
          "default"
      )
    scan_location = _select_scan_location(
        lake, asset, home, notices, warnings=warnings
    )
    scan_id = naming.make_id(f"disc-{asset.resource.short_name}")
    scan_name = naming.data_scan_name(
        opts.target_project, scan_location, scan_id
    )
    if scan_name in seen_scans:
      raise errors.ValidationError(
          f"derived data scan '{scan_name}' collides between "
          f"{seen_scans[scan_name]} and {asset.name}",
          hint=(
              "duplicate bucket assets or colliding scan IDs must be resolved "
              "before migrating"
          ),
      )
    seen_scans[scan_name] = asset.name
    scans.append({
        "id": scan_id,
        "name": scan_name,
        "location": scan_location,
        "source_asset": asset.name,
        "source_zone": zone.name if zone else None,
        "bucket": asset.resource.short_name,
        "resource": asset.resource.scan_resource_name,
        "tag_binding_resource": asset.resource.full_name,
        "bucket_location": asset.raw_location or asset.location,
        "enabled": enabled,
        "schedule": schedule or None,
        "include_patterns": list(
            _effective(asset, zone, "include_patterns", []) or []
        ),
        "exclude_patterns": list(
            _effective(asset, zone, "exclude_patterns", []) or []
        ),
        "csv_options": _effective(asset, zone, "csv_options", None),
        "json_options": _effective(asset, zone, "json_options", None),
        "publishing": _bucket_publishing_config(
            asset, opts, conn_loc, notices, warnings=warnings
        ),
        "target_domain": asset_targets.get(asset.name, {}).get("domain"),
        "target_subdomain": asset_targets.get(asset.name, {}).get("subdomain"),
        "labels": {
            config.LABEL_SOURCE_LAKE: _label_value(lake.lake_id),
            config.LABEL_SOURCE_ZONE: _label_value(asset.zone_id),
            config.LABEL_MANAGED_BY: config.LABEL_MANAGED_BY_VALUE,
        },
    })
  return scans, notices
