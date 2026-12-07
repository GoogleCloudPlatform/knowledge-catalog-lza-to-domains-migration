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
"""Stage 2 - ``run-taxonomy``: tags, data domains, subdomains and bindings.

Every resource is created idempotently: the state file is consulted first,
then the API (adopting pre-existing resources, including HTTP 409 races), and
only then is a create issued. Re-running the stage is therefore always safe.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import datetime
import functools
import logging
import os
import threading
import time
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
# Etag-protected dataset ACL and bucket IAM updates are retried on conflict.
_DATASET_ACL_ATTEMPTS = 3


def tag_value_key(key_short_name: str, value_short_name: str) -> str:
  """Returns the composite state-ledger key for a tag value.

  Args:
    key_short_name: Short name of the parent tag key (for example,
      ``dataplex-zone``).
    value_short_name: Short name of the tag value (for example, ``sales-raw``).

  Returns:
    Composite ``"<key_short_name>/<value_short_name>"`` identifier used to index
    ``resources.tag_values`` in ``migration_state.json``.
  """
  return f"{key_short_name}/{value_short_name}"


# --------------------------------------------------------------------------- #
# Tag keys and values                                                          #
# --------------------------------------------------------------------------- #
def ensure_tag_key(
    crm: gcp_api.ResourceManagerApi,
    state: state_manager.MigrationState,
    parent: str,
    key: Mapping[str, Any],
    report: stage_common.StageReport,
    dry_run: bool,
) -> JsonDict | None:
  """Creates (or adopts) one tag key and records it in the state.

  Args:
    crm: Cloud Resource Manager API client.
    state: Migration state tracking created or adopted tag keys.
    parent: Tag parent resource name (``projects/...`` or
      ``organizations/...``).
    key: Planned tag key entry from ``proposed_taxonomy.yaml``.
    report: Stage report accumulating counters and notes.
    dry_run: When ``True``, records the planned action without mutating GCP.

  Returns:
    The state record dictionary for the cached, adopted, or newly created tag
    key, or ``None`` in ``dry_run`` mode when the tag key does not already exist
    in ``state`` or under ``parent``.

  Raises:
    errors.AlreadyExistsError: If the tag key already exists under ``parent``
      but cannot be listed after an HTTP 409 conflict.
  """
  short = key["short_name"]
  cached = state.get("tag_keys", short)
  if cached and cached.get("name") and cached.get("parent") == parent:
    report.bump("skipped")
    return cached
  existing = next(
      (
          key_item
          for key_item in crm.list_tag_keys(parent)
          if key_item.get("shortName") == short
      ),
      None,
  )
  if existing:
    record = _tag_key_record(existing, parent, adopted=True)
    state.record("tag_keys", short, record)
    report.bump("adopted")
    report.note(
        f"adopted existing tag key {parent}/{short} ({existing['name']})"
    )
    return record
  if dry_run:
    report.bump("planned")
    report.note(f"[dry-run] would create tag key {short} under {parent}")
    return None
  try:
    created = crm.create_tag_key(parent, short, key.get("description", ""))
    adopted = False
  except errors.AlreadyExistsError as exc:
    created = next(
        (
            key_item
            for key_item in crm.list_tag_keys(parent)
            if key_item.get("shortName") == short
        ),
        None,
    )
    if created is None:
      raise errors.AlreadyExistsError(
          f"tag key {short} reported as existing under {parent} but could "
          "not be listed",
          hint="check tag key permissions (resourcemanager.tagKeys.list)",
      ) from exc
    adopted = True
  record = _tag_key_record(created, parent, adopted=adopted)
  state.record("tag_keys", short, record)
  report.bump("adopted" if adopted else "created")
  report.note(
      f"{'adopted' if adopted else 'created'} tag key {short} "
      f"({record['name']}, namespace {record['namespaced_name']})"
  )
  return record


def _tag_key_record(
    raw: Mapping[str, Any], parent: str, adopted: bool
) -> JsonDict:
  short = raw.get("shortName")
  namespaced = raw.get("namespacedName")
  if not namespaced:
    parent_id = parent.split("/", 1)[1]
    namespaced = f"{parent_id}/{short}"
  return {
      "name": raw.get("name"),
      "short_name": short,
      "parent": parent,
      "namespaced_name": namespaced,
      "adopted": adopted,
  }


def ensure_tag_value(
    crm: gcp_api.ResourceManagerApi,
    state: state_manager.MigrationState,
    key_record: Mapping[str, Any],
    value: Mapping[str, Any],
    report: stage_common.StageReport,
    dry_run: bool,
    existing_values: Sequence[Mapping[str, Any]] | None = None,
) -> JsonDict | None:
  """Creates (or adopts) one tag value and records it in the state.

  Args:
    crm: Cloud Resource Manager API client.
    state: Migration state tracking created or adopted tag values.
    key_record: State record of the parent tag key.
    value: Planned tag value entry from ``proposed_taxonomy.yaml``.
    report: Stage report accumulating counters and notes.
    dry_run: When ``True``, records the planned action without mutating GCP.
    existing_values: Pre-fetched tag values under ``key_record["name"]``, or
      ``None`` to list them on demand via ``crm.list_tag_values``.

  Returns:
    The state record dictionary for the cached, adopted, or newly created tag
    value, or ``None`` in ``dry_run`` mode when the tag value does not already
    exist in ``state`` or under ``key_record["name"]``.

  Raises:
    errors.AlreadyExistsError: If the tag value already exists under
      ``key_record["name"]`` but cannot be listed after an HTTP 409 conflict.
  """
  short = value["short_name"]
  state_key = tag_value_key(key_record["short_name"], short)
  cached = state.get("tag_values", state_key)
  if (
      cached
      and cached.get("name")
      and cached.get("tag_key") == key_record["name"]
  ):
    report.bump("skipped")
    return cached
  if existing_values is None:
    existing_values = crm.list_tag_values(key_record["name"])
  existing = next(
      (
          val_item
          for val_item in existing_values
          if val_item.get("shortName") == short
      ),
      None,
  )
  if existing:
    record = _tag_value_record(existing, key_record, adopted=True)
    state.record("tag_values", state_key, record)
    report.bump("adopted")
    return record
  if dry_run:
    report.bump("planned")
    report.note(f"[dry-run] would create tag value {state_key}")
    return None
  try:
    created = crm.create_tag_value(
        key_record["name"], short, value.get("description", "")
    )
    adopted = False
  except errors.AlreadyExistsError as exc:
    created = next(
        (
            val_item
            for val_item in crm.list_tag_values(key_record["name"])
            if val_item.get("shortName") == short
        ),
        None,
    )
    if created is None:
      raise errors.AlreadyExistsError(
          f"tag value {short} reported as existing under "
          f"{key_record['name']} but could not be listed",
          hint="check tag value permissions (resourcemanager.tagValues.list)",
      ) from exc
    adopted = True
  record = _tag_value_record(created, key_record, adopted=adopted)
  state.record("tag_values", state_key, record)
  report.bump("adopted" if adopted else "created")
  return record


def _tag_value_record(
    raw: Mapping[str, Any], key_record: Mapping[str, Any], adopted: bool
) -> JsonDict:
  short = raw.get("shortName")
  namespaced = raw.get("namespacedName") or (
      f"{key_record['namespaced_name']}/{short}"
  )
  return {
      "name": raw.get("name"),
      "short_name": short,
      "tag_key": key_record["name"],
      "key_short_name": key_record["short_name"],
      "namespaced_name": namespaced,
      "adopted": adopted,
  }


def _ensure_one_tag_value(
    value: Mapping[str, Any],
    *,
    crm: gcp_api.ResourceManagerApi,
    state: state_manager.MigrationState,
    key_record: Mapping[str, Any],
    report: stage_common.StageReport,
    dry_run: bool,
    existing_values: Sequence[Mapping[str, Any]],
) -> None:
  """Ensures one tag value exists (worker helper for ``run_parallel``)."""
  ensure_tag_value(
      crm,
      state,
      key_record,
      value,
      report,
      dry_run,
      existing_values=existing_values,
  )


def ensure_tags(
    clients: gcp_api.GcpClients,
    state: state_manager.MigrationState,
    tags: Mapping[str, Any],
    report: stage_common.StageReport,
    dry_run: bool,
    max_workers: int,
) -> None:
  """Creates or adopts all planned tag keys and tag values.

  Args:
    clients: GCP REST API clients.
    state: Migration state tracking created or adopted tag resources.
    tags: ``tags`` section from ``proposed_taxonomy.yaml``.
    report: Stage report accumulating counters and notes.
    dry_run: When ``True``, records planned mutations without modifying GCP.
    max_workers: Maximum number of concurrent tag value calls.
  """
  parent = tags["parent"]
  crm = clients.resource_manager
  for key in tags.get("keys", []) or []:
    key_record = ensure_tag_key(crm, state, parent, key, report, dry_run)
    values = key.get("values", []) or []
    if not key_record:
      report.bump("planned", len(values))
      continue
    existing = crm.list_tag_values(key_record["name"]) if values else []
    stage_common.run_parallel(
        values,
        functools.partial(
            _ensure_one_tag_value,
            crm=crm,
            state=state,
            key_record=key_record,
            report=report,
            dry_run=dry_run,
            existing_values=existing,
        ),
        max_workers,
        item_label=f"tag values of {key['short_name']}",
    )


# --------------------------------------------------------------------------- #
# Data domains, subdomains and bindings                                        #
# --------------------------------------------------------------------------- #
def _domain_body(
    entry: Mapping[str, Any], parent_domain: str | None = None
) -> JsonDict:
  """Builds the DataDomain create request body for a plan entry."""
  body: JsonDict = {
      "displayName": entry.get("display_name") or entry["id"],
      "description": entry.get("description") or "",
      "labels": dict(entry.get("labels") or {}),
  }
  owner = entry.get("owner") or {}
  if owner.get("email"):
    body["contacts"] = {
        "identities": [{
            "contactName": owner.get("name") or owner["email"].split("@")[0],
            "contactRole": config.DOMAIN_OWNER_CONTACT_ROLE,
            "contactId": owner["email"],
        }]
    }
  if parent_domain:
    body["parentDataDomain"] = parent_domain
  return body


def domain_identity_principal(project_number: str, domain_name: str) -> str:
  """Service identity of a data domain / subdomain (``principal://...``).

  Args:
    project_number: Numeric Google Cloud project number hosting the domain.
    domain_name: Full Dataplex DataDomain resource name.

  Returns:
    IAM principal string for the Data Domain service identity.
  """
  location = domain_name.split("/locations/")[1].split("/")[0]
  domain_id = domain_name.rsplit("/", 1)[1]
  return config.DOMAIN_IDENTITY_PRINCIPAL.format(
      project_number=project_number, location=location, domain_id=domain_id
  )


_resource_locks: dict[str, threading.Lock] = {}
_resource_locks_guard = threading.Lock()


def _lock_for(resource: str) -> threading.Lock:
  with _resource_locks_guard:
    return _resource_locks.setdefault(resource, threading.Lock())


def _grant_dataset_access(
    clients: gcp_api.GcpClients,
    ref: naming.ResourceRef,
    role: str,
    member: str,
    domain_name: str,
    resource: str,
    report: stage_common.StageReport,
    dry_run: bool,
) -> bool | None:
  """Adds ``member`` to the dataset ACL with an etag-protected update.

  The read-modify-write is conditional on the dataset etag so that a change
  made by somebody else between the read and the write is never overwritten;
  on a conflict the ACL is re-read and the update retried.

  Args:
    clients: API clients.
    ref: Parsed reference of the BigQuery dataset.
    role: Dataset role to grant (``roles/bigquery.dataOwner``).
    member: Principal of the (sub)domain identity.
    domain_name: Full name of the (sub)domain (for log messages).
    resource: Full resource name of the dataset (for log messages).
    report: Stage report receiving dry-run notes and counters.
    dry_run: When True nothing is mutated.

  Returns:
    True if the grant was applied, False if it already existed, None in
    dry-run mode (nothing was changed and the caller must not record it).
  """
  wanted_roles = {role, config.BIGQUERY_LEGACY_ROLE_ALIASES.get(role, role)}
  for attempt in range(1, _DATASET_ACL_ATTEMPTS + 1):
    dataset = clients.bigquery.get_dataset(ref.project, ref.short_name)
    access = list(dataset.get("access", []) or [])
    if any(
        entry.get("role") in wanted_roles and entry.get("iamMember") == member
        for entry in access
    ):
      return False
    if dry_run:
      report.bump("planned")
      report.note(
          f"[dry-run] would grant {role} to the identity of "
          f"{domain_name} on {resource}"
      )
      return None
    access.append({"role": role, "iamMember": member})
    try:
      clients.bigquery.patch_dataset_access(
          ref.project, ref.short_name, access, etag=dataset.get("etag")
      )
      return True
    except errors.ConflictError:
      if attempt >= _DATASET_ACL_ATTEMPTS:
        raise
      LOG.warning(
          "dataset %s changed concurrently; re-reading its ACL (attempt %d/%d)",
          resource,
          attempt,
          _DATASET_ACL_ATTEMPTS,
      )
  return False


def _grant_bucket_access(
    clients: gcp_api.GcpClients,
    ref: naming.ResourceRef,
    role: str,
    member: str,
    domain_name: str,
    resource: str,
    report: stage_common.StageReport,
    dry_run: bool,
) -> bool | None:
  """Adds ``member`` to the bucket IAM policy with etag conflict retries.

  Args:
    clients: GCP REST API clients.
    ref: Cloud Storage bucket resource reference.
    role: IAM role to grant on the bucket policy.
    member: IAM member principal for the target domain or subdomain.
    domain_name: Full Data Domain or Subdomain resource name being authorized.
    resource: Canonical resource string recorded in migration state.
    report: Stage report accumulating counters and messages.
    dry_run: When ``True``, skips the IAM mutation and returns ``None``.

  Returns:
    ``True`` if an IAM binding was added, ``False`` if ``member`` was already
    present, or ``None`` when ``dry_run`` is ``True``.
  """
  for attempt in range(1, _DATASET_ACL_ATTEMPTS + 1):
    policy = clients.storage.get_bucket_iam_policy(ref.short_name)
    bindings = policy.setdefault("bindings", [])
    target = next(
        (
            binding
            for binding in bindings
            if binding.get("role") == role and not binding.get("condition")
        ),
        None,
    )
    if target and member in target.get("members", []):
      return False
    if dry_run:
      report.bump("planned")
      report.note(
          f"[dry-run] would grant {role} to the identity of "
          f"{domain_name} on {resource}"
      )
      return None
    if target is None:
      members: list[str] = []
      target = {"role": role, "members": members}
      bindings.append(target)
    else:
      members = list(target.get("members") or [])
      target["members"] = members
    members.append(member)
    policy["version"] = config.IAM_POLICY_VERSION
    try:
      clients.storage.set_bucket_iam_policy(ref.short_name, policy)
      return True
    except errors.ConflictError:
      if attempt >= _DATASET_ACL_ATTEMPTS:
        raise
      LOG.warning(
          "bucket %s IAM policy changed concurrently; re-reading policy "
          "(attempt %d/%d)",
          resource,
          attempt,
          _DATASET_ACL_ATTEMPTS,
      )
  return False


def authorize_domain_identity(
    clients: gcp_api.GcpClients,
    state: state_manager.MigrationState,
    domain_name: str,
    resource: str,
    project_number: str,
    report: stage_common.StageReport,
    dry_run: bool,
) -> bool:
  """Grants the (sub)domain's service identity access to ``resource``.

  Args:
    clients: API clients.
    state: Migration state (records the grant for idempotency).
    domain_name: Full name of the (sub)domain whose identity is authorised.
    resource: Full resource name of the dataset or bucket.
    project_number: Project number used to build the identity principal.
    report: Stage report receiving notes and counters.
    dry_run: When True nothing is mutated.

  Returns:
    True when a grant was freshly applied (callers then tolerate IAM
    propagation delays), False when it already existed or in dry-run mode.

  Raises:
    errors.InvalidArgumentError: If ``resource`` is not a supported BigQuery
      dataset or Cloud Storage bucket URI.
    errors.ConflictError: If ETag-protected dataset ACL or bucket IAM updates
      still conflict after retries.
  """
  principal = domain_identity_principal(project_number, domain_name)
  state_key = f"{resource}|{principal}"
  if state.has("identity_grants", state_key):
    return False
  ref = naming.parse_full_resource_name(resource)
  if ref is None:
    raise errors.InvalidArgumentError(
        f"unsupported binding resource '{resource}'"
    )
  member = principal
  with _lock_for(ref.full_name):
    if ref.kind == config.KIND_STORAGE_BUCKET:
      role = config.DOMAIN_IDENTITY_BUCKET_ROLE
      granted = _grant_bucket_access(
          clients, ref, role, member, domain_name, resource, report, dry_run
      )
    else:
      role = config.DOMAIN_IDENTITY_DATASET_ROLE
      granted = _grant_dataset_access(
          clients, ref, role, member, domain_name, resource, report, dry_run
      )
    if granted is None or dry_run:
      return False
  record: JsonDict = {
      "resource": resource,
      "principal": principal,
      "role": role,
      "domain": domain_name,
      "adopted": not granted,
  }
  if granted:
    record["granted_at"] = time.time()
  state.record("identity_grants", state_key, record)
  if granted:
    report.note(
        f"granted {role} to the identity of {domain_name} on {resource}"
    )
  return granted


def _is_propagation_error(exc: errors.ApiError) -> bool:
  """Returns True for errors caused by incomplete IAM propagation."""
  if isinstance(exc, errors.VpcServiceControlsError):
    return False
  if isinstance(exc, errors.PermissionDeniedError):
    return True
  return (
      exc.reason in ("FAILED_PRECONDITION", "9")
      and "permission" in (exc.message or "").lower()
  )


def _within_propagation_window(
    state: state_manager.MigrationState,
    domain_name: str,
    resource: str,
    project_number: str,
) -> bool:
  """Returns True if a cached non-adopted grant is still propagating."""
  principal = domain_identity_principal(project_number, domain_name)
  cached = state.get("identity_grants", f"{resource}|{principal}")
  if not cached or cached.get("adopted"):
    return False
  window = (
      config.IAM_PROPAGATION_ATTEMPTS * config.IAM_PROPAGATION_DELAY_SECONDS
  )
  granted_at = cached.get("granted_at")
  if isinstance(granted_at, (int, float)) and not isinstance(granted_at, bool):
    age = time.time() - float(granted_at)
    return 0 <= age <= window
  recorded_at = cached.get("recorded_at")
  if isinstance(recorded_at, str) and recorded_at:
    try:
      parsed = datetime.datetime.fromisoformat(recorded_at)
    except ValueError:
      return False
    if parsed.tzinfo is None:
      parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    age = (
        datetime.datetime.now(datetime.timezone.utc) - parsed
    ).total_seconds()
    return 0 <= age <= window
  return False


def _create_binding_with_propagation_retry(
    clients: gcp_api.GcpClients,
    domain_name: str,
    binding: Mapping[str, Any],
    freshly_granted: bool,
) -> JsonDict:
  """Creates a binding, tolerating IAM propagation delays after a new grant."""
  attempts = config.IAM_PROPAGATION_ATTEMPTS if freshly_granted else 1
  for attempt in range(1, attempts + 1):
    try:
      return clients.dataplex.create_domain_binding(
          domain_name, binding["id"], binding["resource"]
      )
    except errors.ApiError as exc:
      if not _is_propagation_error(exc):
        raise
      if attempt >= attempts:
        note = (
            "the domain identity grant may still be propagating; re-run "
            "run-taxonomy in a few minutes"
        )
        exc.hint = f"{exc.hint} ({note})" if exc.hint else note
        raise
      LOG.warning(
          "Binding %s denied (%s); waiting %.0fs for IAM propagation "
          "(attempt %d/%d)",
          binding["id"],
          exc.message,
          config.IAM_PROPAGATION_DELAY_SECONDS,
          attempt,
          attempts,
      )
      clients.client.sleep(config.IAM_PROPAGATION_DELAY_SECONDS)
  raise AssertionError("unreachable")


def ensure_data_domain(
    dataplex: gcp_api.DataplexApi,
    state: state_manager.MigrationState,
    entry: Mapping[str, Any],
    kind: str,
    report: stage_common.StageReport,
    dry_run: bool,
    parent_domain: str | None = None,
) -> bool:
  """Ensures one data domain / subdomain exists.

  Args:
    dataplex: Dataplex v1 API client.
    state: Migration state tracking created or adopted domains.
    entry: Planned domain or subdomain entry from ``proposed_taxonomy.yaml``.
    kind: State resource kind (``"data_domains"`` or ``"subdomains"``).
    report: Stage report accumulating counters and notes.
    dry_run: When ``True``, records planned mutations without modifying GCP.
    parent_domain: Full resource name of the parent DataDomain for subdomains,
      or ``None`` for top-level DataDomains.

  Returns:
    ``True`` when the domain exists (already recorded, adopted, or created);
    ``False`` in ``dry_run`` mode when the domain does not exist yet.

  Raises:
    errors.InvalidArgumentError: If an existing Data Domain at
      ``entry["name"]`` sits under a different parent than ``parent_domain``.
  """
  name = entry["name"]
  project_numbers = state.get_extra("project_numbers")
  cached = state.get(kind, name)
  if cached and naming.same_resource(
      cached.get("parent"), parent_domain, project_numbers=project_numbers
  ):
    report.bump("skipped")
    return True
  try:
    existing = dataplex.get_data_domain(name)
  except errors.NotFoundError:
    existing = None
  except errors.VpcServiceControlsError:
    raise
  except errors.PermissionDeniedError as exc:
    # Dataplex masks the existence of data domains: GET on a missing domain
    # returns 403 dataplex.dataDomains.get. Fall through to the create, which
    # surfaces a genuine permission problem with a proper hint.
    LOG.debug(
        "GET %s denied (%s); assuming it does not exist", name, exc.message
    )
    existing = None
  if existing:
    _check_parent(
        existing, parent_domain, name, project_numbers=project_numbers
    )
    state.record(
        kind,
        name,
        {
            "name": name,
            "location": entry["location"],
            "adopted": True,
            "parent": parent_domain,
            "source": entry.get("source_zone"),
        },
    )
    report.bump("adopted")
    report.note(f"adopted existing {kind.rstrip('s').replace('_', ' ')} {name}")
    return True
  if dry_run:
    report.bump("planned")
    report.note(
        f"[dry-run] would create {name}"
        + (f" under {parent_domain}" if parent_domain else "")
    )
    return False
  location_parent = name.rsplit("/dataDomains/", 1)[0]
  try:
    dataplex.create_data_domain(
        location_parent, entry["id"], _domain_body(entry, parent_domain)
    )
    adopted = False
  except errors.AlreadyExistsError:
    existing = dataplex.get_data_domain(name)
    _check_parent(
        existing, parent_domain, name, project_numbers=project_numbers
    )
    adopted = True
  state.record(
      kind,
      name,
      {
          "name": name,
          "location": entry["location"],
          "adopted": adopted,
          "parent": parent_domain,
          "source": entry.get("source_zone"),
      },
  )
  report.bump("adopted" if adopted else "created")
  report.note(f"{'adopted' if adopted else 'created'} {name}")
  return True


def _check_parent(
    existing: Mapping[str, Any],
    parent_domain: str | None,
    name: str,
    project_numbers: Mapping[str, str] | None = None,
) -> None:
  """Verifies an existing Data Domain sits at its planned hierarchy parent."""
  actual = existing.get("parentDataDomain")
  # A pre-existing resource is only adopted when it sits at the planned place
  # in the hierarchy: a top-level domain must not be adopted as a subdomain
  # (and vice versa), and a subdomain must have the planned parent.
  mismatch = bool(parent_domain) != bool(actual) or (
      bool(parent_domain)
      and not naming.same_resource(
          actual, parent_domain, project_numbers=project_numbers
      )
  )
  if mismatch:
    raise errors.InvalidArgumentError(
        f"{name} already exists with parent "
        f"{actual or 'none (top-level domain)'}; expected "
        f"{parent_domain or 'none (top-level domain)'}",
        hint=(
            "rename the domain/subdomain in proposed_taxonomy.yaml or move "
            "the existing one"
        ),
    )


def _authorize_one_resource(
    resource: str,
    *,
    clients: gcp_api.GcpClients,
    state: state_manager.MigrationState,
    domain_name: str,
    project_number: str,
    report: stage_common.StageReport,
    dry_run: bool,
) -> bool:
  """Authorises the domain identity on one resource for ``run_parallel``."""
  return authorize_domain_identity(
      clients,
      state,
      domain_name,
      resource,
      project_number,
      report,
      dry_run,
  )


def _ensure_one_binding(
    binding: Mapping[str, Any],
    *,
    clients: gcp_api.GcpClients,
    state: state_manager.MigrationState,
    sub: Mapping[str, Any],
    existing_by_resource: Mapping[str, str],
    fresh_grants: Mapping[str, bool],
    project_numbers: Mapping[str, str] | None,
    report: stage_common.StageReport,
    dry_run: bool,
) -> None:
  """Adopts or creates one Data Domain binding and records it in state."""
  resource = binding["resource"]
  key = f"{sub['name']}|{resource}"
  existing_name = existing_by_resource.get(resource)
  if existing_name is not None:
    state.record(
        "domain_bindings",
        key,
        {
            "name": existing_name,
            "domain": sub["name"],
            "resource": resource,
            "adopted": True,
            "source_asset": binding.get("source_asset"),
        },
    )
    report.bump("adopted")
    return
  if dry_run:
    report.bump("planned")
    report.note(f"[dry-run] would bind {resource} to {sub['name']}")
    return
  fresh_grant = fresh_grants.get(resource, True)
  try:
    created = _create_binding_with_propagation_retry(
        clients, sub["name"], binding, fresh_grant
    )
    adopted = False
  except errors.AlreadyExistsError as exc:
    created = next(
        (
            existing_binding
            for existing_binding in clients.dataplex.list_domain_bindings(
                sub["name"]
            )
            if naming.same_resource(
                existing_binding.get("resource"),
                resource,
                project_numbers=project_numbers,
            )
        ),
        None,
    )
    if created is None:
      # The binding id is taken by a binding to a *different* resource:
      # the planned resource is not bound, so do not record a success.
      raise errors.AlreadyExistsError(
          f"binding id '{binding['id']}' already exists in {sub['name']} "
          f"but is bound to a different resource than {resource}",
          hint="rename the binding id in proposed_taxonomy.yaml and re-run",
      ) from exc
    adopted = True
  except errors.InvalidArgumentError as exc:
    exc.hint = exc.hint or (
        "check that Location(domain) == Location(resource) -- re-run preview "
        "with --multi-region-handling=split for hybrid lakes -- and that the "
        "resource is not already bound to another Data Domain in this "
        "location across the organization"
    )
    raise
  state.record(
      "domain_bindings",
      key,
      {
          "name": created.get(
              "name", f"{sub['name']}/bindings/{binding['id']}"
          ),
          "domain": sub["name"],
          "resource": resource,
          "adopted": adopted,
          "source_asset": binding.get("source_asset"),
      },
  )
  report.bump("adopted" if adopted else "created")


def ensure_bindings(
    clients: gcp_api.GcpClients,
    state: state_manager.MigrationState,
    sub: Mapping[str, Any],
    project_number: str,
    report: stage_common.StageReport,
    dry_run: bool,
    max_workers: int,
    sub_present: bool = True,
) -> None:
  """Authorises the domain identity and binds the planned resources.

  Args:
    clients: GCP REST API clients.
    state: Migration state tracking created or adopted domain bindings.
    sub: Planned subdomain entry containing ``bindings``.
    project_number: Numeric target project number for the identity principal.
    report: Stage report accumulating counters and notes.
    dry_run: When ``True``, records planned mutations without modifying GCP.
    max_workers: Maximum number of concurrent API calls.
    sub_present: Whether the subdomain already exists in Dataplex (in
      ``--dry-run`` mode, missing subdomains skip listing ``/bindings``).

  Raises:
    errors.AlreadyExistsError: If a planned binding ID is already bound to a
      different resource.
    errors.InvalidArgumentError: If a binding resource is unsupported or
      rejected by Dataplex (for example, location mismatch).
  """
  dataplex = clients.dataplex
  bindings = sub.get("bindings", []) or []
  if not bindings:
    return
  todo = [
      binding
      for binding in bindings
      if not state.has(
          "domain_bindings", f"{sub['name']}|{binding['resource']}"
      )
  ]
  report.bump("skipped", len(bindings) - len(todo))
  if not todo:
    return
  project_numbers = state.get_extra("project_numbers")
  # Listing is read-only, so it is also used in dry-run mode when the
  # subdomain already exists to report which bindings would be adopted vs
  # created (the live /bindings endpoint returns 403 existence masking when
  # the subdomain does not exist yet).
  existing_by_resource: dict[str, str] = {}
  if sub_present:
    try:
      for existing_binding in dataplex.list_domain_bindings(sub["name"]):
        existing_res = existing_binding.get("resource")
        if not existing_res:
          continue
        existing_name = existing_binding.get("name", "")
        existing_by_resource[existing_res] = existing_name
        for binding in todo:
          if naming.same_resource(
              existing_res,
              binding["resource"],
              project_numbers=project_numbers,
          ):
            existing_by_resource[binding["resource"]] = existing_name
    except (errors.NotFoundError, errors.PermissionDeniedError) as exc:
      if not dry_run or isinstance(exc, errors.VpcServiceControlsError):
        raise

  # Pass 1: authorise the subdomain identity on every resource first, so the
  # IAM propagation delay (~80 s observed) overlaps across all bindings
  # instead of being paid once per parallel batch.
  creatable = [
      binding
      for binding in todo
      if binding["resource"] not in existing_by_resource
  ]
  fresh_grants: dict[str, bool] = {}
  if creatable:
    unique_resources = list(
        dict.fromkeys(binding["resource"] for binding in creatable)
    )
    results = stage_common.run_parallel(
        unique_resources,
        functools.partial(
            _authorize_one_resource,
            clients=clients,
            state=state,
            domain_name=sub["name"],
            project_number=project_number,
            report=report,
            dry_run=dry_run,
        ),
        max_workers,
        item_label=f"identity grants of {sub['id']}",
    )
    fresh_grants = dict(zip(unique_resources, results, strict=True))
    if not dry_run:
      for res, granted in fresh_grants.items():
        if not granted and _within_propagation_window(
            state, sub["name"], res, project_number
        ):
          fresh_grants[res] = True

  stage_common.run_parallel(
      todo,
      functools.partial(
          _ensure_one_binding,
          clients=clients,
          state=state,
          sub=sub,
          existing_by_resource=existing_by_resource,
          fresh_grants=fresh_grants,
          project_numbers=project_numbers,
          report=report,
          dry_run=dry_run,
      ),
      max_workers,
      item_label=f"bindings of {sub['id']}",
  )


def _bound_dataset_projects(taxonomy: Mapping[str, Any]) -> set[str]:
  """Collects distinct project identifiers from planned dataset bindings."""
  projects: set[str] = set()
  for domain in taxonomy["data_domains"]:
    for sub in domain.get("subdomains", []) or []:
      for binding in sub.get("bindings", []) or []:
        ref = naming.parse_full_resource_name(binding.get("resource", ""))
        if ref is not None and ref.kind == config.KIND_BIGQUERY_DATASET:
          projects.add(ref.project)
  return projects


def _project_number(
    clients: gcp_api.GcpClients,
    state: state_manager.MigrationState,
    project_id: str,
) -> str:
  """Resolves (and caches in the state file) the target project number."""
  cached = (state.get_extra("project_numbers") or {}).get(project_id)
  if cached:
    return str(cached)
  raw = clients.resource_manager.get_project(project_id)
  name = str(raw.get("name", ""))
  if not name.startswith("projects/"):
    raise errors.InvalidArgumentError(
        f"could not resolve the project number of '{project_id}'"
    )
  number = name.split("/", 1)[1]
  numbers = dict(state.get_extra("project_numbers") or {})
  resolved_id = str(raw.get("projectId") or "").strip()
  if resolved_id and not resolved_id.isdigit():
    numbers[resolved_id] = number
  if not project_id.isdigit():
    numbers[project_id] = number
  state.set_extra("project_numbers", numbers)
  return number


# --------------------------------------------------------------------------- #
# Stage entry point                                                            #
# --------------------------------------------------------------------------- #
def run_taxonomy(args: argparse.Namespace, clients: gcp_api.GcpClients) -> int:
  """Entry point of the run-taxonomy stage.

  Args:
    args: Parsed command-line arguments for ``run-taxonomy``.
    clients: GCP REST API clients.

  Returns:
    Process exit code (``0`` on success).

  Raises:
    errors.UsageError: If ``--max-workers`` is less than 1.
    errors.ValidationError: If the taxonomy plan fails validation or is missing
      ``target.project_id``.
    errors.InvalidArgumentError: If a subdomain's parent or location conflicts
      with its parent domain, or if a domain/binding request is invalid.
    errors.AlreadyExistsError: If a pre-existing resource conflicts with the
      plan.
  """
  if args.max_workers is not None and args.max_workers < 1:
    raise errors.UsageError("--max-workers must be >= 1")
  dry_run = bool(args.dry_run)
  workers = (
      int(args.max_workers)
      if args.max_workers is not None
      else config.DEFAULT_MAX_WORKERS
  )
  taxonomy = plan_io.load_plan(args.config, config.KIND_TAXONOMY)
  state = stage_common.load_state(
      taxonomy,
      state_file=args.state_file,
      output_dir=os.path.dirname(args.config) or None,
      dry_run=dry_run,
  )
  stage_common.warn_if_stage_missing(
      state, config.STAGE_PREVIEW, config.STAGE_TAXONOMY
  )
  report = stage_common.StageReport(config.STAGE_TAXONOMY)
  for warning in plan_io.list_warnings(taxonomy):
    LOG.warning("plan warning: %s", warning)

  LOG.info(
      "Provisioning tag keys and values under %s", taxonomy["tags"]["parent"]
  )
  ensure_tags(clients, state, taxonomy["tags"], report, dry_run, workers)

  target_project = plan_io.plan_target_project(taxonomy)
  if not target_project:
    raise errors.ValidationError("taxonomy plan is missing target.project_id")
  project_number = _project_number(clients, state, target_project)
  for bound_project in sorted(_bound_dataset_projects(taxonomy)):
    if bound_project != target_project:
      _project_number(clients, state, bound_project)

  for domain in taxonomy["data_domains"]:
    naming.validate_resource_id(domain["id"], "data domain id")
    ensure_data_domain(
        clients.dataplex, state, domain, "data_domains", report, dry_run
    )
    for sub in domain.get("subdomains", []) or []:
      if sub.get("parent") != domain["name"]:
        raise errors.InvalidArgumentError(
            f"subdomain {sub['name']} declares parent {sub.get('parent')} but "
            f"is listed under {domain['name']}"
        )
      if sub.get("location") != domain["location"]:
        raise errors.InvalidArgumentError(
            f"subdomain {sub['name']} location {sub.get('location')} differs "
            f"from its parent domain location {domain['location']}"
        )
      sub_present = ensure_data_domain(
          clients.dataplex,
          state,
          sub,
          "subdomains",
          report,
          dry_run,
          parent_domain=domain["name"],
      )
      ensure_bindings(
          clients,
          state,
          sub,
          project_number,
          report,
          dry_run,
          workers,
          sub_present=sub_present,
      )

  if not dry_run:
    state.mark_stage_complete(config.STAGE_TAXONOMY, report.as_dict())
  report.print_summary(dry_run)
  return 0
