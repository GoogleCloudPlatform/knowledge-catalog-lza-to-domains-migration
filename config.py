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
"""Constants, limits, API endpoints and enumerations for the migration tool.

Everything that encodes an assumption about a public Google Cloud API surface
(query parameter names, request body shapes, limits) is centralised here so it
can be reviewed and adjusted in a single place.
"""

from __future__ import annotations

from collections.abc import Mapping
import enum
import re
import types

import errors

TOOL_NAME = "dataplex-lza-migration"
TOOL_VERSION = "1.0.0"
CONFIG_VERSION = "1.0"
STATE_VERSION = "1.0"

# --------------------------------------------------------------------------- #
# Public API endpoints (REST / JSON).                                          #
# --------------------------------------------------------------------------- #
DATAPLEX_API = "https://dataplex.googleapis.com/v1"
CRM_V3_API = "https://cloudresourcemanager.googleapis.com/v3"
_CRM_V3_REGIONAL_API_TEMPLATE = (
    "https://{location}-cloudresourcemanager.googleapis.com/v3"
)
CRM_V1_API = "https://cloudresourcemanager.googleapis.com/v1"
STORAGE_API = "https://storage.googleapis.com/storage/v1"
BIGQUERY_API = "https://bigquery.googleapis.com/bigquery/v2"
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"

_LOCATION_HOST_RE = re.compile(r"^[a-z][a-z0-9-]{0,38}[a-z0-9]$")


def regional_crm_api(location: str | None = None) -> str:
  """Returns the location-specific Resource Manager endpoint for tag bindings.

  Tag bindings on regional/multi-regional resources (Cloud Storage buckets,
  BigQuery datasets) must be created through the endpoint of the resource's
  location, e.g. ``https://us-central1-cloudresourcemanager.googleapis.com``.

  Args:
    location: Location of the resource (e.g. ``us-central1`` or ``us``), or
      ``None``, ``""``, or ``"global"`` to return the global ``CRM_V3_API``
      endpoint.

  Returns:
    The base URL of the regional Resource Manager API, or ``CRM_V3_API`` when
    ``location`` is ``None``, ``""``, or ``"global"``.

  Raises:
    errors.ValidationError: If ``location`` is not a valid Google Cloud
      location identifier.
  """
  if not location:
    return CRM_V3_API
  loc = str(location).strip().lower()
  if not loc or loc == "global":
    return CRM_V3_API
  if not _LOCATION_HOST_RE.fullmatch(loc):
    raise errors.ValidationError(
        f"location '{location}' is not a valid Google Cloud location id",
        hint=(
            "Location must contain only lowercase ASCII letters, digits, and"
            " hyphens (e.g. 'us-central1' or 'us')."
        ),
    )
  return _CRM_V3_REGIONAL_API_TEMPLATE.format(location=loc)


# Query parameter names used when creating Dataplex resources through REST.
DATA_DOMAIN_ID_PARAM = "dataDomainId"
DOMAIN_BINDING_ID_PARAM = "dataDomainBindingId"
DATA_SCAN_ID_PARAM = "dataScanId"

# Role recorded on the owner contact of every created data domain / subdomain
# (``DataDomain.contacts.identities[].contactRole``).
DOMAIN_OWNER_CONTACT_ROLE = "owner"

# Before a resource can be bound to a data domain the domain's own service
# identity must be able to access it. The identity has the form
#   principal://dataplex.googleapis.com/projects/{PROJECT_NUMBER}/name/
#       locations/{LOCATION}/dataDomains/{DOMAIN_ID}
# and is granted the roles below on the bucket / dataset by run-taxonomy.
DOMAIN_IDENTITY_PRINCIPAL = (
    "principal://dataplex.googleapis.com/projects/{project_number}/name/"
    "locations/{location}/dataDomains/{domain_id}"
)
DOMAIN_IDENTITY_BUCKET_ROLE = "roles/storage.admin"
# BigQuery dataset ACLs only accept dataset-level roles (dataOwner /
# dataEditor / dataViewer), so the strongest dataset-level role is used.
DOMAIN_IDENTITY_DATASET_ROLE = "roles/bigquery.dataOwner"
# BigQuery returns dataset ACL roles in their legacy spelling.
BIGQUERY_LEGACY_ROLE_ALIASES: Mapping[str, str] = types.MappingProxyType({
    "roles/bigquery.dataOwner": "OWNER",
    "roles/bigquery.dataEditor": "WRITER",
    "roles/bigquery.dataViewer": "READER",
})
# IAM policy and dataset ACL changes typically propagate within 60 seconds,
# with a documented maximum propagation window of up to 7 minutes (420 s); see
# https://cloud.google.com/iam/docs/access-change-propagation. Binding creation
# retries the transient 403 "Data domain is not authorized to bind the resource"
# (never VPC-SC violations) within this 7-minute budget right after a fresh
# identity grant.
IAM_PROPAGATION_ATTEMPTS = 42
IAM_PROPAGATION_DELAY_SECONDS = 10.0

# --------------------------------------------------------------------------- #
# Hard platform limits and pre-flight thresholds.                              #
# --------------------------------------------------------------------------- #
MAX_RESOURCE_ID_LENGTH = 63
MAX_TAG_SHORT_NAME_LENGTH = 63
MAX_SUBDOMAINS_PER_DOMAIN = 50
MAX_BINDINGS_PER_DOMAIN = 500
MAX_TAG_BINDINGS_PER_RESOURCE = 50
TAG_BINDINGS_WARN_THRESHOLD = 47  # leave room for the up-to-3 tags we attach
MAX_IAM_POLICY_BYTES = 65536
IAM_POLICY_WARN_BYTES = 40960
IAM_POLICY_VERSION = 3

DEFAULT_MAX_WORKERS = 5
# Legacy discovery without an explicit cron ran every 60 minutes
# (google/cloud/dataplex/v1/resources.proto); mirror that for DataScans.
DEFAULT_DISCOVERY_CRON = "0 * * * *"
# Dataplex enforces a per-minute "API requests without their own specific
# quota config" limit; parallel batches hit 429s for tens of seconds, so the
# retry budget covers ~90 s of exponential backoff (observed 2026-10-13).
DEFAULT_RETRY_ATTEMPTS = 8
DEFAULT_RETRY_BASE_DELAY_SECONDS = 1.0
DEFAULT_RETRY_MAX_DELAY_SECONDS = 30.0
LRO_TIMEOUT_SECONDS = 600
LRO_POLL_INTERVAL_SECONDS = 2.0
HTTP_TIMEOUT_SECONDS = 60

# --------------------------------------------------------------------------- #
# Pipeline stages (forward-only).                                              #
# --------------------------------------------------------------------------- #
STAGE_PREVIEW = "preview"
STAGE_TAXONOMY = "run-taxonomy"
STAGE_GCS = "run-gcs-migration"
STAGE_ACCESS = "run-access-control"
STAGE_VERIFY = "verify-migration"
STAGES: tuple[str, ...] = (
    STAGE_PREVIEW,
    STAGE_TAXONOMY,
    STAGE_GCS,
    STAGE_ACCESS,
    STAGE_VERIFY,
)


class MultiRegionHandling(str, enum.Enum):
  """How assets whose location differs from the lake location are handled."""

  SPLIT = "split"  # partition into <domain>-<region> domains (default)
  FAIL = "fail"  # abort preview with a location mismatch error
  SKIP = "skip"  # exclude mismatched assets with a warning


# --------------------------------------------------------------------------- #
# Location classification for Data Domains and Discovery DataScans.            #
# --------------------------------------------------------------------------- #
# Cloud Storage multi-regions rejected by Dataplex Discovery DataScans
# (ValidateDiscoveryGraph only supports US and EU multi-regions).
UNSUPPORTED_DISCOVERY_BUCKET_LOCATIONS: frozenset[str] = frozenset({"asia"})

# European single regions that cannot host a DataScan for an 'eu' multi-region
# bucket (LocationHelper.INVALID_EU_MULTI_REGION_LOCATIONS).
INVALID_EU_MULTI_REGION_SCAN_LOCATIONS: frozenset[str] = frozenset({
    "europe-west2",
    "europe-west6",
})

# Predefined Cloud Storage dual-regions mapped to:
#   (default_domain_and_bq_location, allowed_datascan_single_regions)
# per LocationHelper.PREDEFINED_GCS_DUAL_REGIONS_TO_BIGQUERY_LOCATION_MAPPING.
DUAL_REGION_DISCOVERY_LOCATIONS: Mapping[str, tuple[str, tuple[str, ...]]] = (
    types.MappingProxyType({
        "nam4": ("us", ("us-central1", "us-east1")),
        "eur4": ("europe-north1", ("europe-north1", "europe-west4")),
        "eur5": ("europe-west1", ("europe-west1",)),
        "eur7": ("europe-west3", ("europe-west3",)),
        "eur8": ("europe-west3", ("europe-west3",)),
        "asia1": ("asia-northeast1", ("asia-northeast1",)),
    })
)


# --------------------------------------------------------------------------- #
# Config / state document kinds.                                               #
# --------------------------------------------------------------------------- #
KIND_TAXONOMY = "lza-migration-taxonomy"
KIND_DISCOVERY = "lza-migration-discovery"
KIND_ACCESS = "lza-migration-access-control"

DEFAULT_TAXONOMY_FILE = "proposed_taxonomy.yaml"
DEFAULT_DISCOVERY_FILE = "proposed_discovery.yaml"
DEFAULT_ACCESS_FILE = "proposed_access_control.yaml"
DEFAULT_STATE_FILE = "migration_state.json"
DEFAULT_OUTPUT_DIR = "migration_workspace"

# --------------------------------------------------------------------------- #
# Legacy LZA asset kinds and the modern resources they map to.                 #
# --------------------------------------------------------------------------- #
KIND_BIGQUERY_DATASET = "BIGQUERY_DATASET"
KIND_STORAGE_BUCKET = "STORAGE_BUCKET"
SUPPORTED_ASSET_KINDS: frozenset[str] = frozenset(
    {KIND_BIGQUERY_DATASET, KIND_STORAGE_BUCKET}
)

# Resource kinds that can be bound directly to a Data Domain today. Cloud
# Storage buckets are *not* bindable (GAP-01): they are migrated through
# standalone Discovery DataScans that publish BigLake tables instead.
BINDABLE_ASSET_KINDS: frozenset[str] = frozenset({KIND_BIGQUERY_DATASET})

GAP_01_NOTICE = (
    "GAP-01: Cloud Storage buckets cannot be bound to Data Domains directly. "
    "The bucket is migrated through a standalone Discovery DataScan "
    "(run-gcs-migration); the BigLake tables it publishes can be bound to the "
    "target subdomain as a Day-2 operation."
)

# --------------------------------------------------------------------------- #
# Resource Manager tag taxonomy.                                               #
# --------------------------------------------------------------------------- #
TAG_KEY_LAKE = "dataplex-lake"
TAG_KEY_ZONE = "dataplex-zone"
TAG_KEY_ASSET = "dataplex-asset"
TAG_KEY_DESCRIPTIONS: Mapping[str, str] = types.MappingProxyType({
    TAG_KEY_LAKE: (
        "Legacy Dataplex lake the resource belonged to "
        "(created by the LZA migration tool)."
    ),
    TAG_KEY_ZONE: (
        "Legacy Dataplex zone the resource belonged to "
        "(created by the LZA migration tool)."
    ),
    TAG_KEY_ASSET: (
        "Legacy Dataplex asset carrying an asset-level IAM "
        "override (created by the LZA migration tool)."
    ),
})

LABEL_SOURCE_LAKE = "dataplex-lza-source-lake"
LABEL_SOURCE_LOCATION = "dataplex-lza-source-location"
LABEL_SOURCE_ZONE = "dataplex-lza-source-zone"
LABEL_ZONE_TYPE = "dataplex-lza-zone-type"
LABEL_MANAGED_BY = "dataplex-lza-managed-by"
LABEL_MANAGED_BY_VALUE = "lza-migration-tool"

# --------------------------------------------------------------------------- #
# Legacy Dataplex IAM role translation.                                        #
# --------------------------------------------------------------------------- #
# Legacy data-plane roles granted on lakes/zones/assets are translated into
# conditional project-level bindings on the underlying BigQuery / Cloud
# Storage resources, scoped with ``resource.matchTag(...)`` conditions.
ROLE_TRANSLATION: Mapping[str, tuple[str, ...]] = types.MappingProxyType({
    "roles/dataplex.dataReader": (
        "roles/bigquery.dataViewer",
        "roles/storage.objectViewer",
    ),
    "roles/dataplex.dataWriter": (
        "roles/bigquery.dataEditor",
        "roles/storage.objectUser",
    ),
    "roles/dataplex.dataOwner": (
        "roles/bigquery.dataOwner",
        "roles/storage.objectAdmin",
    ),
    "roles/dataplex.viewer": ("roles/bigquery.metadataViewer",),
    "roles/dataplex.metadataReader": ("roles/bigquery.metadataViewer",),
})
BIGQUERY_ROLE_PREFIX = "roles/bigquery."
STORAGE_ROLE_PREFIX = "roles/storage."

# Suggested roles for the most common permission-denied failures.
PERMISSION_ROLE_HINTS: tuple[tuple[str, str], ...] = (
    (
        "resourcemanager.projects.setIamPolicy",
        "roles/resourcemanager.projectIamAdmin",
    ),
    ("resourcemanager.tagKeys", "roles/resourcemanager.tagAdmin"),
    ("resourcemanager.tagValues", "roles/resourcemanager.tagAdmin"),
    ("resourcemanager.tagValueBindings", "roles/resourcemanager.tagUser"),
    ("resourcemanager.tagBindings", "roles/resourcemanager.tagUser"),
    ("resourcemanager.projects.get", "roles/viewer"),
    ("dataplex.", "roles/dataplex.admin"),
    ("storage.", "roles/storage.admin"),
    ("bigquery.", "roles/bigquery.admin"),
    (
        "iam.serviceAccounts.getAccessToken",
        "roles/iam.serviceAccountTokenCreator",
    ),
)
