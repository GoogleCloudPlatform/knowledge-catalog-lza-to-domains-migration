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
"""Identifier validation, deterministic ID derivation and resource name parsing.

Dataplex resource IDs (lakes, zones, assets, data domains, data scans) must
match ``^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$``. Derived IDs (``<lake>-<region>``,
``<lake>-<zone>-shard-2`` ...) can exceed 63 characters, in which case the base
is truncated and a short SHA-256 digest is inserted so that two different long
sources never collapse onto the same identifier while the meaningful suffix
(region, shard) is always preserved verbatim.
"""

from __future__ import annotations

from collections.abc import Mapping
import dataclasses
import hashlib
import re

import config
import errors

_RESOURCE_ID_RE = re.compile(r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")
# Google Cloud project IDs must be 6-30 lowercase letters, digits or hyphens,
# start with a lowercase letter, and end with a letter or digit. Numeric
# project numbers are rejected at the CLI/plan boundary because downstream
# resource names (e.g. BigQuery datasets) accept only project IDs.
_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_ORG_ID_RE = re.compile(r"^[1-9][0-9]{0,29}$")
_LOCATION_RE = re.compile(r"^[a-z][a-z0-9-]{0,38}[a-z0-9]$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_REGION_RE = re.compile(r"[a-z]+-[a-z]+[0-9]+")
_HASH_LENGTH = 6

_PROJECT_SEGMENT = r"(?:[a-z][a-z0-9-]{4,28}[a-z0-9]|[1-9][0-9]{0,29})"
_BUCKET_PROJECT_SEGMENT = rf"(?:_|{_PROJECT_SEGMENT})"
_BUCKET_NAME_SEGMENT = r"[a-z0-9][a-z0-9._-]{1,221}[a-z0-9]"
_DATASET_ID_SEGMENT = r"[a-zA-Z0-9_]{1,1024}"

_LAKE_NAME_RE = re.compile(
    r"^projects/(?P<project>[^/\s]+)/locations/(?P<location>[^/\s]+)"
    r"/lakes/(?P<lake>[^/\s]+)$"
)
_ZONE_NAME_RE = re.compile(
    r"^projects/(?P<project>[^/\s]+)/locations/(?P<location>[^/\s]+)"
    r"/lakes/(?P<lake>[^/\s]+)/zones/(?P<zone>[^/\s]+)$"
)
_ASSET_NAME_RE = re.compile(
    r"^projects/(?P<project>[^/\s]+)/locations/(?P<location>[^/\s]+)"
    r"/lakes/(?P<lake>[^/\s]+)/zones/(?P<zone>[^/\s]+)/assets/"
    r"(?P<asset>[^/\s]+)$"
)
_BUCKET_SPEC_RE = re.compile(
    rf"^projects/(?P<project>{_BUCKET_PROJECT_SEGMENT})"
    rf"/buckets/(?P<name>{_BUCKET_NAME_SEGMENT})$"
)
# The Dataplex API returns ``resourceSpec.name`` of STORAGE_BUCKET assets as
# the bare bucket name (even when created with projects/P/buckets/B).
_BARE_BUCKET_RE = re.compile(rf"^(?P<name>{_BUCKET_NAME_SEGMENT})$")
_DATASET_SPEC_RE = re.compile(
    rf"^projects/(?P<project>{_PROJECT_SEGMENT})"
    rf"/datasets/(?P<name>{_DATASET_ID_SEGMENT})$"
)
_FULL_BUCKET_RE = re.compile(
    r"^//storage\.googleapis\.com/projects/"
    rf"(?P<project>{_BUCKET_PROJECT_SEGMENT})"
    rf"/buckets/(?P<name>{_BUCKET_NAME_SEGMENT})$"
)
_FULL_DATASET_RE = re.compile(
    r"^//bigquery\.googleapis\.com/projects/"
    rf"(?P<project>{_PROJECT_SEGMENT})"
    rf"/datasets/(?P<name>{_DATASET_ID_SEGMENT})$"
)


@dataclasses.dataclass(frozen=True)
class LakeRef:
  """Project, location and id of a legacy Dataplex lake.

  Attributes:
    project: Google Cloud project ID hosting the legacy lake.
    location: Dataplex location (region or multi-region) of the lake.
    lake_id: Lowercase Dataplex lake identifier.
  """

  project: str
  location: str
  lake_id: str

  @property
  def name(self) -> str:
    """Full Dataplex resource name (``projects/P/locations/L/lakes/ID``)."""
    return (
        f"projects/{self.project}/locations/{self.location}"
        f"/lakes/{self.lake_id}"
    )


@dataclasses.dataclass(frozen=True)
class ResourceRef:
  """A BigQuery dataset or Cloud Storage bucket referenced by an LZA asset.

  Attributes:
    kind: Asset resource kind (``BIGQUERY_DATASET`` or ``STORAGE_BUCKET``).
    project: Google Cloud project ID, project number, or ``_`` owning the
      resource.
    short_name: Bucket name or BigQuery dataset ID.
  """

  kind: str
  project: str
  short_name: str

  @property
  def full_name(self) -> str:
    """Full resource name as used by Data Domain bindings and tag bindings."""
    if self.kind == config.KIND_STORAGE_BUCKET:
      return f"//storage.googleapis.com/projects/_/buckets/{self.short_name}"
    return (
        f"//bigquery.googleapis.com/projects/{self.project}"
        f"/datasets/{self.short_name}"
    )

  @property
  def scan_resource_name(self) -> str:
    """Resource name accepted by DataScans (project-qualified for buckets).

    Unlike tag bindings, the DataScan API rejects the ``projects/_`` form of a
    bucket name (HTTP 500 observed on 2026-10-13); it needs the owning project.
    """
    if self.kind == config.KIND_STORAGE_BUCKET:
      return (
          f"//storage.googleapis.com/projects/{self.project}"
          f"/buckets/{self.short_name}"
      )
    return self.full_name

  @property
  def spec_name(self) -> str:
    """Project-qualified DataScan spec name (``projects/P/buckets/B``)."""
    collection = (
        "buckets" if self.kind == config.KIND_STORAGE_BUCKET else "datasets"
    )
    return f"projects/{self.project}/{collection}/{self.short_name}"


def validate_resource_id(value: str, field_name: str = "resource id") -> str:
  """Validates a Dataplex-style identifier, raising ValidationError.

  Args:
    value: Candidate identifier string to validate.
    field_name: Human-readable field label included in validation errors.

  Returns:
    ``value`` unchanged when it satisfies Dataplex identifier rules.

  Raises:
    errors.ValidationError: If ``value`` is empty, non-ASCII, longer than 63
      characters, or does not match the Dataplex identifier pattern.
  """
  if not isinstance(value, str) or not value:
    raise errors.ValidationError(f"{field_name} must be a non-empty string")
  if len(value) > config.MAX_RESOURCE_ID_LENGTH:
    raise errors.ValidationError(
        f"{field_name} '{value[:20]}...' is {len(value)} characters long; the"
        f" maximum is {config.MAX_RESOURCE_ID_LENGTH}"
    )
  if not value.isascii():
    raise errors.ValidationError(
        f"{field_name} '{value}' contains non-ASCII characters; only lowercase "
        "letters, digits and hyphens are allowed"
    )
  if not _RESOURCE_ID_RE.fullmatch(value):
    raise errors.ValidationError(
        f"{field_name} '{value}' is invalid: it must start with a lowercase"
        " letter, end with a letter or digit and contain only lowercase"
        " letters, digits and hyphens"
    )
  return value


def validate_project_id(value: str, field_name: str = "project id") -> str:
  """Returns ``value`` if it is a well-formed Google Cloud project ID.

  Args:
    value: Candidate Google Cloud project ID (6-30 lowercase letters, digits, or
      hyphens starting with a letter; numeric project numbers are rejected).
    field_name: Human-readable field label included in validation errors.

  Returns:
    ``value`` unchanged when valid.

  Raises:
    errors.ValidationError: If ``value`` is not a valid project ID (including if
      it is a numeric project number).
  """
  if not isinstance(value, str) or not _PROJECT_ID_RE.fullmatch(value):
    raise errors.ValidationError(
        f"{field_name} '{value}' is not a valid Google Cloud project id"
        " (numeric project numbers are not accepted; use the 6-30 character"
        " project ID starting with a lowercase letter)",
        hint=(
            "Pass the Google Cloud project ID (6-30 lowercase letters, digits,"
            " or hyphens starting with a letter), not a numeric project number."
        ),
    )
  return value


def validate_org_id(value: str, field_name: str = "organization id") -> str:
  """Returns ``value`` (as a string) if it is a numeric organization ID.

  Args:
    value: Candidate numeric Google Cloud organization ID.
    field_name: Human-readable field label included in validation errors.

  Returns:
    ``value`` (as a string) when valid.

  Raises:
    errors.ValidationError: If ``value`` is not a numeric organization ID.
  """
  if not _ORG_ID_RE.fullmatch(str(value)):
    raise errors.ValidationError(
        f"{field_name} '{value}' must be a positive 1-30 digit numeric ID"
    )
  return str(value)


def validate_location(value: str, field_name: str = "location") -> str:
  """Returns ``value`` if it is a well-formed Google Cloud location ID.

  Args:
    value: Candidate region or multi-region location string.
    field_name: Human-readable field label included in validation errors.

  Returns:
    ``value`` unchanged when valid.

  Raises:
    errors.ValidationError: If ``value`` is not a valid location identifier.
  """
  if not isinstance(value, str) or not _LOCATION_RE.fullmatch(value):
    raise errors.ValidationError(
        f"{field_name} '{value}' is not a valid location id"
    )
  return value


def sanitize_id(text: str) -> str:
  """Lowercases and squashes anything that is not [a-z0-9] into hyphens.

  Args:
    text: Raw input text or identifier fragment.

  Returns:
    A sanitized lowercase ``[a-z0-9-]`` identifier starting with a letter.
  """
  cleaned = _NON_ALNUM_RE.sub("-", str(text).lower()).strip("-")
  if not cleaned:
    cleaned = "x"
  if not cleaned[0].isalpha():
    cleaned = f"m-{cleaned}"
  return cleaned


def _short_digest(text: str) -> str:
  return hashlib.sha256(text.encode("utf-8")).hexdigest()[:_HASH_LENGTH]


def _with_digest(
    clean_base: str, clean_suffix: str, raw_key: str, max_len: int
) -> str:
  """Appends a 6-char SHA-256 digest while preserving ``clean_suffix``."""
  digest = _short_digest(raw_key)
  reserved = len(digest) + 1 + (len(clean_suffix) + 1 if clean_suffix else 0)
  room = max_len - reserved
  if room < 1:
    raise errors.ValidationError(
        f"cannot derive an identifier from '{clean_base}' with suffix "
        f"'{clean_suffix}': suffix too long for the {max_len}-character limit"
    )
  truncated = clean_base[:room].rstrip("-_")
  parts = [truncated, digest] + ([clean_suffix] if clean_suffix else [])
  return "-".join(parts)


def make_id(
    base: str, suffix: str = "", max_len: int = config.MAX_RESOURCE_ID_LENGTH
) -> str:
  """Builds ``<base>[-<suffix>]`` as a valid id of at most ``max_len`` chars.

  Inputs that are already canonical ``[a-z0-9-]`` identifiers and fit within
  ``max_len`` are joined verbatim. Whenever sanitization alters ``base`` or
  ``suffix`` (for example, collapsing uppercase letters, underscores, dots, or
  repeated hyphens) or the combined length exceeds ``max_len``, a deterministic
  6-char SHA-256 digest of the *raw* pre-sanitized inputs is inserted before
  ``suffix`` so distinct inputs never collide onto the same identifier.

  Args:
    base: Source identifier or free-form text to derive the id from.
    suffix: Optional suffix (region, shard marker) that must survive intact.
    max_len: Maximum length of the resulting id.

  Returns:
    A lower-case ``[a-z0-9-]`` identifier.

  Raises:
    errors.ValidationError: If the suffix and digest do not fit in ``max_len``.
  """
  raw_base = str(base)
  raw_suffix = str(suffix) if suffix else ""
  clean_base = sanitize_id(raw_base)
  clean_suffix = sanitize_id(raw_suffix) if raw_suffix else ""
  lossy = clean_base != raw_base or (
      bool(raw_suffix) and clean_suffix != raw_suffix
  )
  full = f"{clean_base}-{clean_suffix}" if clean_suffix else clean_base
  if not lossy and len(full) <= max_len:
    return full
  raw_key = f"{raw_base}\0{raw_suffix}" if raw_suffix else raw_base
  return _with_digest(clean_base, clean_suffix, raw_key, max_len)


def make_tag_short_name(
    *parts: str, max_len: int = config.MAX_TAG_SHORT_NAME_LENGTH
) -> str:
  """Derives a deterministic tag key / value short name from ``parts``.

  Canonical ``[a-z0-9-]`` segments are joined with ``__`` so segments containing
  hyphens cannot collide across tuple boundaries. Whenever sanitization alters
  any segment or the joined string exceeds ``max_len``, a 6-char SHA-256 digest
  of the raw segments is appended.

  Args:
    *parts: Source identifier segments; empty segments are omitted. When all
      segments are empty, falls back to ``make_id("")`` (``"x-<digest>"``).
    max_len: Maximum length of the resulting tag short name.

  Returns:
    A deterministic ``[a-z0-9-_]`` tag short name of at most ``max_len`` chars.

  Raises:
    errors.ValidationError: If the fallback digest cannot fit within
      ``max_len``.
  """
  non_empty = [str(part) for part in parts if part]
  if not non_empty:
    return make_id("", max_len=max_len)
  clean_parts = [sanitize_id(part) for part in non_empty]
  lossy = any(clean != raw for clean, raw in zip(clean_parts, non_empty))
  joined = "__".join(clean_parts)
  if not lossy and len(joined) <= max_len:
    return joined
  return _with_digest(joined, "", "\0".join(non_empty), max_len)


def parse_lake_name(name: str) -> LakeRef:
  """Parses ``projects/P/locations/L/lakes/ID`` into a LakeRef.

  Args:
    name: Full Dataplex lake resource name.

  Returns:
    The parsed and validated ``LakeRef``.

  Raises:
    errors.ValidationError: If ``name`` does not match the lake resource name
      format or any extracted project, location, or lake ID segment is invalid.
  """
  match = _LAKE_NAME_RE.fullmatch(name or "")
  if not match:
    raise errors.ValidationError(
        f"'{name}' is not a lake resource name; expected "
        "projects/PROJECT/locations/LOCATION/lakes/LAKE"
    )
  ref = LakeRef(match["project"], match["location"], match["lake"])
  validate_project_id(ref.project, "lake project")
  validate_location(ref.location, "lake location")
  validate_resource_id(ref.lake_id, "lake id")
  return ref


def zone_id_from_name(name: str) -> str:
  """Extracts the zone id from a full zone resource name.

  Args:
    name: Full Dataplex zone resource name
      (``projects/P/locations/L/lakes/LAKE/zones/ZONE``).

  Returns:
    The validated Dataplex zone identifier.

  Raises:
    errors.ValidationError: If ``name`` does not match the zone resource name
      format or the extracted zone ID is invalid.
  """
  match = _ZONE_NAME_RE.fullmatch(name or "")
  if not match:
    raise errors.ValidationError(f"'{name}' is not a zone resource name")
  return validate_resource_id(match["zone"], "zone id")


def asset_id_from_name(name: str) -> str:
  """Extracts the asset id from a full asset resource name.

  Args:
    name: Full Dataplex asset resource name
      (``projects/P/locations/L/lakes/LAKE/zones/ZONE/assets/ASSET``).

  Returns:
    The validated Dataplex asset identifier.

  Raises:
    errors.ValidationError: If ``name`` does not match the asset resource name
      format or the extracted asset ID is invalid.
  """
  match = _ASSET_NAME_RE.fullmatch(name or "")
  if not match:
    raise errors.ValidationError(f"'{name}' is not an asset resource name")
  return validate_resource_id(match["asset"], "asset id")


def parse_asset_resource(
    kind: str, spec_name: str, default_project: str | None = None
) -> ResourceRef:
  """Parses ``Asset.resourceSpec.name`` into a ResourceRef.

  Bucket assets come back from the API as a bare bucket name; the owning
  project is then assumed to be ``default_project`` (the lake project) and is
  re-verified against the bucket's project number by run-access-control.

  Args:
    kind: ``STORAGE_BUCKET`` or ``BIGQUERY_DATASET``.
    spec_name: The ``resourceSpec.name`` value returned by the API.
    default_project: Project assumed for bare bucket names, or None to reject
      bare bucket names that omit a ``projects/<project>/buckets/`` prefix.

  Returns:
    The parsed resource reference.

  Raises:
    errors.ValidationError: If the name does not match the expected format or
      ``kind`` is unsupported.
  """
  if kind == config.KIND_STORAGE_BUCKET:
    match = _BUCKET_SPEC_RE.fullmatch(spec_name or "")
    if not match and default_project:
      bare = _BARE_BUCKET_RE.fullmatch(spec_name or "")
      if bare:
        return ResourceRef(kind, default_project, bare["name"])
  elif kind == config.KIND_BIGQUERY_DATASET:
    match = _DATASET_SPEC_RE.fullmatch(spec_name or "")
  else:
    raise errors.ValidationError(f"unsupported asset resource type '{kind}'")
  if not match:
    raise errors.ValidationError(
        f"asset resource '{spec_name}' does not match the expected format for "
        f"{kind}"
    )
  return ResourceRef(kind, match["project"], match["name"])


def parse_full_resource_name(full_name: str) -> ResourceRef | None:
  """Parses a ``//service.googleapis.com/...`` resource name.

  Args:
    full_name: Full service-prefixed resource name (for example
      ``//bigquery.googleapis.com/projects/P/datasets/D``).

  Returns:
    The parsed ``ResourceRef`` for supported Cloud Storage bucket or BigQuery
    dataset URIs, or None if ``full_name`` is empty or has an unsupported form.
  """
  match = _FULL_BUCKET_RE.fullmatch(full_name or "")
  if match:
    return ResourceRef(
        config.KIND_STORAGE_BUCKET, match["project"], match["name"]
    )
  match = _FULL_DATASET_RE.fullmatch(full_name or "")
  if match:
    return ResourceRef(
        config.KIND_BIGQUERY_DATASET, match["project"], match["name"]
    )
  return None


def normalize_location(location: str | None) -> str | None:
  """Lowercases and trims a Google Cloud location string.

  Args:
    location: Raw location string (for example ``US-CENTRAL1``), or None.

  Returns:
    Lowercased location string (for example ``us-central1``), or None when
    ``location`` is None or empty.
  """
  if not location:
    return None
  return str(location).strip().lower()


def is_region(location: str) -> bool:
  """True for regions (``us-central1``); False for multi/dual regions."""
  return bool(_REGION_RE.fullmatch(location or ""))


def _compatible_projects(
    proj_a: str,
    proj_b: str,
    project_numbers: Mapping[str, str] | None = None,
) -> bool:
  """Returns True if two project identifiers can refer to the same project."""
  if not proj_a or "/" in proj_a or not proj_b or "/" in proj_b:
    return False
  if proj_a.isdigit() == proj_b.isdigit():
    return proj_a == proj_b
  pid, pnum = (proj_b, proj_a) if proj_a.isdigit() else (proj_a, proj_b)
  if not (_PROJECT_ID_RE.fullmatch(pid) and _ORG_ID_RE.fullmatch(pnum)):
    return False
  if project_numbers:
    mapped_for_pid = project_numbers.get(pid)
    if mapped_for_pid is not None:
      return str(mapped_for_pid) == pnum
    for mapped_id, mapped_num in project_numbers.items():
      if str(mapped_num) == pnum and mapped_id != pid:
        return False
  return True


def same_resource(
    a: str | None,
    b: str | None,
    *,
    project_numbers: Mapping[str, str] | None = None,
) -> bool:
  """Compares resource names ignoring the project id vs project number form.

  The Dataplex API canonicalises references such as ``parentDataDomain`` and
  ``data.resource`` to ``projects/<PROJECT_NUMBER>/...`` while plans use
  ``projects/<PROJECT_ID>``. When both project segments are project IDs (or
  both are numeric project numbers), they must match verbatim; a project ID and
  a numeric project number are checked against ``project_numbers`` when
  available and treated as compatible when unmapped and the remainder of the
  resource path matches. For ``//storage.googleapis.com/projects/_/buckets/B``,
  the ``_`` placeholder matches any owning project for the same global bucket.

  Args:
    a: First resource name, or None when absent.
    b: Second resource name, or None when absent.
    project_numbers: Optional mapping of ``project_id -> project_number`` used
      to disambiguate project-ID vs project-number comparisons, or None to fall
      back to structural compatibility.

  Returns:
    True if both names are None/empty or refer to the same Google Cloud
    resource; False otherwise.
  """
  if not a or not b:
    return not a and not b
  if a == b:
    return True
  ref_a = parse_full_resource_name(a)
  ref_b = parse_full_resource_name(b)
  if ref_a is not None and ref_b is not None:
    if ref_a.kind != ref_b.kind or ref_a.short_name != ref_b.short_name:
      return False
    if ref_a.kind == config.KIND_STORAGE_BUCKET and (
        ref_a.project == "_" or ref_b.project == "_"
    ):
      return True
    return _compatible_projects(
        ref_a.project, ref_b.project, project_numbers=project_numbers
    )
  head_a, sep_a, tail_a = a.partition("/locations/")
  head_b, sep_b, tail_b = b.partition("/locations/")
  if not sep_a or not sep_b or tail_a != tail_b:
    return False
  if not head_a.startswith("projects/") or not head_b.startswith("projects/"):
    return False
  proj_a = head_a[len("projects/") :]
  proj_b = head_b[len("projects/") :]
  return _compatible_projects(proj_a, proj_b, project_numbers=project_numbers)


def data_domain_name(project: str, location: str, domain_id: str) -> str:
  """Formats the full Dataplex DataDomain resource name.

  Args:
    project: Hosting Google Cloud project ID or number.
    location: Dataplex location of the domain.
    domain_id: DataDomain resource ID.

  Returns:
    Resource name ``projects/<project>/locations/<location>/dataDomains/<id>``.
  """
  return f"projects/{project}/locations/{location}/dataDomains/{domain_id}"


def data_scan_name(project: str, location: str, scan_id: str) -> str:
  """Formats the full Dataplex DataScan resource name.

  Args:
    project: Hosting Google Cloud project ID or number.
    location: Dataplex location of the scan.
    scan_id: DataScan resource ID.

  Returns:
    Resource name ``projects/<project>/locations/<location>/dataScans/<id>``.
  """
  return f"projects/{project}/locations/{location}/dataScans/{scan_id}"
