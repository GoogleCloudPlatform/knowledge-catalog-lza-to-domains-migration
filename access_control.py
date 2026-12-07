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
"""Stage 4 - ``run-access-control``: tag bindings and conditional IAM.

Security guardrails:

* **SEC-01 project boundary** - every tag binding target and every IAM policy
  target is validated against ``allowed_projects`` (derived by preview from
  the lake itself) *before* any API call. Bucket ownership is additionally
  verified at run time through the bucket's project number so a tampered plan
  cannot tag or re-grant resources of a foreign project.
* **SEC-02 VPC-SC fast-fail** - perimeter violations surface immediately from
  ``gcp_api`` (no retry budget is spent) and abort the stage.
* Unconditional IAM grants are refused: every binding must carry a
  ``resource.matchTag`` condition, and project policies are merged with etag
  based optimistic concurrency in a single ``setIamPolicy`` per project.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, Sequence, Set
import copy
import functools
import itertools
import json
import logging
import os
import re
from typing import Any

import config
import errors
import gcp_api
import naming
import plan_io
import planner
import stage_common
import state_manager
import taxonomy as taxonomy_stage

LOG = logging.getLogger(__name__)
JsonDict = dict[str, Any]

# The only IAM condition shape the tool ever writes: a single matchTag() on a
# tag key/value the tool created. Anything else (e.g. "... || true") is
# refused, so an edited plan cannot smuggle in an effectively unconditional
# grant.
MATCH_TAG_EXPRESSION_RE = re.compile(
    r"resource\.matchTag\('[A-Za-z0-9._-]+/[A-Za-z0-9._-]+', "
    r"'[A-Za-z0-9._-]+'\)"
)
# Roles the planner can emit (the values of the legacy role translation);
# anything else in a plan is a manual edit the tool refuses to apply.
_ALLOWED_IAM_ROLES = frozenset(
    itertools.chain.from_iterable(config.ROLE_TRANSLATION.values())
)
_PUBLIC_PRINCIPALS = frozenset({"allUsers", "allAuthenticatedUsers"})
_IAM_SET_ATTEMPTS = 4


# --------------------------------------------------------------------------- #
# SEC-01: project boundary validation (pure, runs before any mutation)         #
# --------------------------------------------------------------------------- #
def _extract_state_allowed_projects(
    state: state_manager.MigrationState,
) -> tuple[set[str], bool]:
  """Extracts authoritative projects recorded in ``state``."""
  projects: set[str] = set()
  if state.project_id:
    projects.add(state.project_id)
  source = state.get_extra("source")
  if isinstance(source, Mapping) and source.get("project_id"):
    projects.add(str(source["project_id"]))
  lakes = state.data.get("lakes")
  has_lakes = isinstance(lakes, Mapping) and bool(lakes)
  if has_lakes:
    for lake_entry in lakes.values():
      if not isinstance(lake_entry, Mapping):
        continue
      domains = lake_entry.get("domains")
      if not isinstance(domains, Mapping):
        continue
      for domain_entry in domains.values():
        if not isinstance(domain_entry, Mapping):
          continue
        for asset_spec in domain_entry.get("assets") or []:
          if isinstance(asset_spec, str) and asset_spec.startswith("projects/"):
            parts = asset_spec.split("/", 2)
            if len(parts) >= 2 and parts[1]:
              projects.add(parts[1])
  return projects, has_lakes


def _validate_allowed_projects(
    access: Mapping[str, Any], state: state_manager.MigrationState | None
) -> set[str]:
  """Validates ``allowed_projects``, tag-parent scope, and state boundary."""
  raw_allowed = access.get("allowed_projects") or []
  if isinstance(raw_allowed, (str, bytes)) or not isinstance(
      raw_allowed, Iterable
  ):
    raise errors.SecurityViolationError(
        "SEC-01: allowed_projects must be a list of project ids"
    )
  allowed: set[str] = set()
  for project in raw_allowed:
    if not isinstance(project, str) or "*" in project or not project.strip():
      raise errors.SecurityViolationError(
          f"SEC-01: invalid allowed_projects entry '{project}' (wildcards and "
          "empty values are not permitted)"
      )
    try:
      naming.validate_project_id(project, "allowed project")
    except errors.ValidationError as exc:
      raise errors.SecurityViolationError(
          f"SEC-01: {exc.message}", hint=exc.hint
      ) from exc
    allowed.add(project)
  if not allowed:
    raise errors.SecurityViolationError("SEC-01: allowed_projects is empty")
  target = plan_io.plan_target_project(access)
  if target not in allowed:
    raise errors.SecurityViolationError(
        f"SEC-01: target project '{target}' is not in allowed_projects"
    )
  tags_cfg = access.get("tags") or {}
  if not isinstance(tags_cfg, Mapping):
    raise errors.SecurityViolationError("SEC-01: tags block must be a mapping")
  tags_parent = tags_cfg.get("parent") or ""
  if isinstance(tags_parent, str) and tags_parent.startswith("projects/"):
    if tags_parent.count("/") != 1 or not tags_parent.split("/", 1)[1]:
      raise errors.SecurityViolationError(
          f"SEC-01: invalid project-scoped tags.parent '{tags_parent}'"
      )
    tag_project = tags_parent.split("/", 1)[1]
    if not (allowed <= {tag_project}):
      raise errors.SecurityViolationError(
          f"SEC-01: project-scoped tags.parent '{tags_parent}' restricts "
          f"allowed_projects to '{tag_project}', got "
          f"{', '.join(sorted(allowed))}"
      )
  if state is not None:
    if state.project_id and target != state.project_id:
      raise errors.SecurityViolationError(
          f"SEC-01: target project '{target}' does not match state project "
          f"'{state.project_id}'"
      )
    state_projects, has_lakes = _extract_state_allowed_projects(state)
    if has_lakes:
      extra = allowed - state_projects
      if extra:
        raise errors.SecurityViolationError(
            "SEC-01: allowed_projects contains project(s) not recorded in "
            f"migration state: {', '.join(sorted(extra))}"
        )
  return allowed


def _validate_tag_binding_boundaries(
    access: Mapping[str, Any], allowed: Set[str]
) -> None:
  """Validates every tag binding target against ``allowed``."""
  for tag_binding in access.get("tag_bindings", []) or []:
    project = tag_binding.get("project_id")
    if project not in allowed:
      raise errors.SecurityViolationError(
          f"SEC-01: tag binding target {tag_binding.get('resource')} belongs "
          f"to project '{project}' which is outside the allowed boundary "
          f"({', '.join(sorted(allowed))})"
      )
    ref = naming.parse_full_resource_name(tag_binding.get("resource") or "")
    if ref is None:
      raise errors.SecurityViolationError(
          "SEC-01: unsupported tag binding resource "
          f"'{tag_binding.get('resource')}'"
      )
    if ref.kind == config.KIND_BIGQUERY_DATASET and ref.project not in allowed:
      raise errors.SecurityViolationError(
          f"SEC-01: dataset {tag_binding.get('resource')} lives in project "
          f"'{ref.project}' which is outside the allowed boundary"
      )
    if ref.kind == config.KIND_STORAGE_BUCKET and ref.project != "_":
      raise errors.SecurityViolationError(
          f"SEC-01: bucket resource '{tag_binding.get('resource')}' must use "
          "the projects/_/buckets/NAME form"
      )


def _validate_iam_binding_boundaries(
    access: Mapping[str, Any], allowed: Set[str]
) -> None:
  """Validates every conditional IAM update against ``allowed`` and SEC-01."""
  for binding in (access.get("iam_policy_updates") or {}).get("bindings") or []:
    resource = str(binding.get("resource", ""))
    if not resource.startswith("projects/") or resource.count("/") != 1:
      raise errors.SecurityViolationError(
          f"SEC-01: IAM binding resource '{resource}' must be a project "
          "(projects/PROJECT_ID)"
      )
    project = resource.split("/", 1)[1]
    if "*" in project or project not in allowed:
      raise errors.SecurityViolationError(
          f"SEC-01: IAM policy update targets '{resource}' which is outside "
          f"the allowed boundary ({', '.join(sorted(allowed))})"
      )
    role = str(binding.get("role", ""))
    tag = binding.get("tag") or {}
    condition = binding.get("condition") or {}
    expression = str(condition.get("expression") or "")
    if not (tag.get("key") and tag.get("value")):
      raise errors.SecurityViolationError(
          f"SEC-01: IAM binding for {role} on {resource} does not reference "
          "a tag key/value created by run-taxonomy; unconditional grants are "
          "refused"
      )
    if not MATCH_TAG_EXPRESSION_RE.fullmatch(expression):
      raise errors.SecurityViolationError(
          f"SEC-01: IAM binding for {role} on {resource} must carry exactly "
          "one resource.matchTag('<namespace>/<key>', '<value>') condition; "
          f"got {expression!r}"
      )
    if role not in _ALLOWED_IAM_ROLES:
      raise errors.SecurityViolationError(
          f"SEC-01: role {role} is not one of the data-plane roles the "
          f"planner emits ({', '.join(sorted(_ALLOWED_IAM_ROLES))}); refusing "
          "to grant it"
      )
    public = _PUBLIC_PRINCIPALS & set(binding.get("members") or [])
    if public:
      raise errors.SecurityViolationError(
          f"SEC-01: refusing to grant {role} to public principal(s) "
          f"{', '.join(sorted(public))}; remove them from the plan"
      )


def validate_project_boundary(
    access: Mapping[str, Any],
    state: state_manager.MigrationState | None = None,
) -> set[str]:
  """Validates every target in the access plan against ``allowed_projects``.

  Args:
    access: The loaded ``proposed_access_control.yaml`` plan.
    state: Optional migration state recorded by ``preview``, or ``None`` to skip
      cross-checking ``allowed_projects`` against recorded state projects.

  Returns:
    The set of allowed project ids when the plan is clean.

  Raises:
    errors.SecurityViolationError: On the first SEC-01 violation.
  """
  allowed = _validate_allowed_projects(access, state)
  _validate_tag_binding_boundaries(access, allowed)
  _validate_iam_binding_boundaries(access, allowed)
  return allowed


def verify_bucket_ownership(
    clients: gcp_api.GcpClients,
    access: Mapping[str, Any],
    allowed: Set[str],
) -> None:
  """Verifies at run time that every bucket belongs to an allowed project.

  Args:
    clients: GCP REST API clients.
    access: Loaded ``proposed_access_control.yaml`` plan dictionary.
    allowed: Set of allowed Google Cloud project IDs from SEC-01 validation.

  Raises:
    errors.SecurityViolationError: If a project number cannot be resolved, a
      bucket is not found, or a bucket belongs to a project outside ``allowed``.
    errors.VpcServiceControlsError: If a VPC-SC perimeter blocks a project or
      bucket lookup.
    errors.ApiError: If reading bucket metadata fails with another API error.
  """
  buckets = [
      tag_binding
      for tag_binding in access.get("tag_bindings", []) or []
      if tag_binding.get("resource_type") == config.KIND_STORAGE_BUCKET
      or "//storage.googleapis.com/" in (tag_binding.get("resource") or "")
  ]
  if not buckets:
    return
  allowed_numbers: set[str] = set()
  for project in sorted(allowed):
    try:
      raw = clients.resource_manager.get_project(project)
    except (errors.VpcServiceControlsError, errors.UnauthenticatedError):
      raise
    except errors.ApiError as exc:
      raise errors.SecurityViolationError(
          f"SEC-01: cannot resolve project number of '{project}' to verify "
          f"bucket ownership: {exc.message}",
          hint=exc.hint,
      ) from exc
    name = str(raw.get("name") or "")
    if name.startswith("projects/"):
      allowed_numbers.add(name.split("/", 1)[1])
    if raw.get("projectId"):
      allowed_numbers.add(str(raw["projectId"]))
  for tag_binding in buckets:
    ref = naming.parse_full_resource_name(tag_binding.get("resource") or "")
    if ref is None:
      raise errors.SecurityViolationError(
          f"SEC-01: unsupported bucket resource '{tag_binding.get('resource')}'"
      )
    try:
      meta = clients.storage.get_bucket(ref.short_name)
    except errors.NotFoundError as exc:
      raise errors.SecurityViolationError(
          f"SEC-01: bucket {ref.short_name} does not exist or is not visible"
      ) from exc
    number = str(meta.get("projectNumber") or "").strip()
    if not number or number not in allowed_numbers:
      raise errors.SecurityViolationError(
          f"SEC-01: bucket {ref.short_name} belongs to project number "
          f"{number or '<unknown>'} which is outside the allowed boundary; "
          "refusing to tag it"
      )


# --------------------------------------------------------------------------- #
# Tag bindings                                                                 #
# --------------------------------------------------------------------------- #
def resolve_available_tag_values(
    state: state_manager.MigrationState, access: Mapping[str, Any]
) -> tuple[dict[tuple[str, str], JsonDict], list[str]]:
  """Resolves available tag values from ``state`` and lists missing ones.

  Args:
    state: Migration state containing tag key and tag value records from
      ``run-taxonomy``.
    access: Loaded ``proposed_access_control.yaml`` plan dictionary.

  Returns:
    Tuple ``(resolved, missing)`` where ``resolved`` maps
    ``(key_short_name, value_short_name)`` to its state record enriched with
    ``key_namespaced_name``, and ``missing`` lists ``"key/value"`` strings not
    yet recorded in ``state``.
  """
  needed: set[tuple[str, str]] = set()
  for tag_binding in access.get("tag_bindings", []) or []:
    for tag in tag_binding.get("tags", []) or []:
      needed.add((tag["key"], tag["value"]))
  for binding in (access.get("iam_policy_updates") or {}).get("bindings") or []:
    tag = binding.get("tag") or {}
    if tag.get("key") and tag.get("value"):
      needed.add((tag["key"], tag["value"]))
  resolved: dict[tuple[str, str], JsonDict] = {}
  missing: list[str] = []
  for key, value in sorted(needed):
    record = state.get("tag_values", taxonomy_stage.tag_value_key(key, value))
    if not record or not record.get("name"):
      missing.append(f"{key}/{value}")
    else:
      key_record = state.get("tag_keys", key) or {}
      entry = dict(record)
      entry.setdefault("key_namespaced_name", key_record.get("namespaced_name"))
      resolved[(key, value)] = entry
  return resolved, missing


def resolve_tag_values(
    state: state_manager.MigrationState, access: Mapping[str, Any]
) -> dict[tuple[str, str], JsonDict]:
  """Maps (key, value) short names to the tag value records created earlier.

  Args:
    state: Migration state containing tag key and tag value records from
      ``run-taxonomy``.
    access: Loaded ``proposed_access_control.yaml`` plan dictionary.

  Returns:
    Mapping from ``(key_short_name, value_short_name)`` to the corresponding
    state record enriched with ``key_namespaced_name``.

  Raises:
    errors.MigrationError: If any tag value referenced by ``access`` is missing
      from ``state``.
  """
  resolved, missing = resolve_available_tag_values(state, access)
  if missing:
    raise errors.MigrationError(
        f"{len(missing)} tag value(s) referenced by the access plan were not "
        f"created yet: {', '.join(missing[:5])}"
        + (" ..." if len(missing) > 5 else ""),
        hint="run 'migrate.py run-taxonomy' with the same --state-file first",
    )
  return resolved


def _merge_tag_binding_entries(
    entries: Sequence[Mapping[str, Any]],
) -> list[JsonDict]:
  """Deduplicates planned tag binding entries per ``(resource, location)``."""
  merged_by_key: dict[tuple[str, str | None], JsonDict] = {}
  tags_by_key: dict[tuple[str, str | None], list[JsonDict]] = {}
  seen_tags: dict[tuple[str, str | None], set[tuple[str, str]]] = {}
  for tag_binding in entries:
    resource = tag_binding["resource"]
    location = tag_binding.get("location")
    key = (resource, location)
    merged = merged_by_key.get(key)
    if merged is None:
      tag_list: list[JsonDict] = []
      merged = {
          "resource": resource,
          "location": location,
          "source_asset": tag_binding.get("source_asset"),
          "tags": tag_list,
      }
      merged_by_key[key] = merged
      tags_by_key[key] = tag_list
      seen_tags[key] = set()
    elif not merged.get("source_asset") and tag_binding.get("source_asset"):
      merged["source_asset"] = tag_binding.get("source_asset")
    for tag in tag_binding.get("tags", []) or []:
      pair = (tag["key"], tag["value"])
      if pair not in seen_tags[key]:
        seen_tags[key].add(pair)
        tags_by_key[key].append(dict(tag))
  return list(merged_by_key.values())


def _create_or_adopt_tag_binding(
    crm: gcp_api.ResourceManagerApi,
    resource: str,
    location: str | None,
    key: str,
    value: str,
    tag_value_name: str,
) -> tuple[JsonDict, bool]:
  """Creates a tag binding or resolves the existing binding on 409 conflict."""
  try:
    return crm.create_tag_binding(resource, tag_value_name, location), False
  except errors.AlreadyExistsError as exc:
    existing_binding = next(
        (
            binding
            for binding in crm.list_tag_bindings(resource, location)
            if binding.get("tagValue") == tag_value_name
        ),
        None,
    )
    if existing_binding is None:
      raise errors.AlreadyExistsError(
          f"tag binding {key}/{value} -> {resource} reported as existing "
          "but could not be listed",
          hint=(
              "check tag binding permissions (resourcemanager.tagBindings.list)"
          ),
      ) from exc
    return existing_binding, True


def _ensure_resource_tag_bindings(
    tag_binding: Mapping[str, Any],
    *,
    crm: gcp_api.ResourceManagerApi,
    state: state_manager.MigrationState,
    values: Mapping[tuple[str, str], Mapping[str, Any]],
    report: stage_common.StageReport,
    dry_run: bool,
) -> None:
  """Ensures all planned tags on a single resource are bound idempotently."""
  resource = tag_binding["resource"]
  location = tag_binding.get("location")
  wanted = [
      (tag["key"], tag["value"]) for tag in tag_binding.get("tags", []) or []
  ]
  pending = [
      pair
      for pair in wanted
      if not state.has("tag_bindings", f"{resource}|{values[pair]['name']}")
  ]
  report.bump("skipped", len(wanted) - len(pending))
  if not pending:
    return
  existing: dict[str, str] = {}
  try:
    for binding in crm.list_tag_bindings(resource, location):
      if binding.get("tagValue"):
        existing[binding["tagValue"]] = binding.get("name", "")
  except errors.NotFoundError:
    if not dry_run:
      raise
  if len(existing) >= config.TAG_BINDINGS_WARN_THRESHOLD:
    report.note(
        f"{resource} already carries {len(existing)} tag bindings "
        f"(limit {config.MAX_TAG_BINDINGS_PER_RESOURCE})"
    )
  for key, value in pending:
    record = values[(key, value)]
    tag_value_name = record["name"]
    state_key = f"{resource}|{tag_value_name}"
    existing_name = existing.get(tag_value_name)
    if existing_name is not None:
      if not dry_run:
        state.record(
            "tag_bindings",
            state_key,
            {
                "name": existing_name,
                "resource": resource,
                "tag_value": tag_value_name,
                "tag": f"{key}/{value}",
                "location": location,
                "adopted": True,
                "source_asset": tag_binding.get("source_asset"),
            },
        )
      report.bump("adopted")
      continue
    if dry_run:
      report.bump("planned")
      report.note(f"[dry-run] would bind {key}/{value} to {resource}")
      continue
    created, adopted = _create_or_adopt_tag_binding(
        crm, resource, location, key, value, tag_value_name
    )
    state.record(
        "tag_bindings",
        state_key,
        {
            "name": created.get("name", ""),
            "resource": resource,
            "tag_value": tag_value_name,
            "tag": f"{key}/{value}",
            "location": location,
            "adopted": adopted,
            "source_asset": tag_binding.get("source_asset"),
        },
    )
    report.bump("adopted" if adopted else "created")


def ensure_tag_bindings(
    clients: gcp_api.GcpClients,
    state: state_manager.MigrationState,
    access: Mapping[str, Any],
    values: Mapping[tuple[str, str], Mapping[str, Any]],
    report: stage_common.StageReport,
    dry_run: bool,
    max_workers: int,
) -> None:
  """Attaches the planned tag values to every dataset and bucket idempotently.

  Args:
    clients: GCP REST API clients.
    state: Migration state tracking created or adopted tag bindings.
    access: Loaded ``proposed_access_control.yaml`` plan dictionary.
    values: Resolved tag value records keyed by ``(key, value)`` short names.
    report: Stage report accumulating counters and notes.
    dry_run: When ``True``, records planned mutations without modifying GCP.
    max_workers: Maximum number of concurrent tag binding calls.
  """
  deduped = _merge_tag_binding_entries(access.get("tag_bindings", []) or [])
  worker = functools.partial(
      _ensure_resource_tag_bindings,
      crm=clients.resource_manager,
      state=state,
      values=values,
      report=report,
      dry_run=dry_run,
  )
  stage_common.run_parallel(
      deduped,
      worker,
      max_workers,
      item_label="tag bindings",
  )


# --------------------------------------------------------------------------- #
# Conditional project IAM                                                      #
# --------------------------------------------------------------------------- #
def resolve_condition(
    binding: Mapping[str, Any],
    values: Mapping[tuple[str, str], Mapping[str, Any]],
) -> JsonDict:
  """Returns the IAM condition, built from the tag value recorded in the state.

  The expression is always derived from the tag key/value that run-taxonomy
  created (the authoritative ``namespacedName``), never copied from the plan,
  so an edited plan cannot widen a grant.

  Args:
    binding: One ``iam_policy_updates.bindings`` entry of the access plan.
    values: Tag value records from the state, keyed by (key, value) names.

  Returns:
    The condition dict (title, description, expression).

  Raises:
    errors.SecurityViolationError: If the referenced tag value is unknown.
  """
  condition = dict(binding.get("condition") or {})
  tag = binding.get("tag") or {}
  key, value = tag.get("key"), tag.get("value")
  record = values.get((key, value)) if key and value else None
  if not record or not record.get("key_namespaced_name"):
    raise errors.SecurityViolationError(
        f"SEC-01: IAM binding for {binding.get('role')} references tag "
        f"{tag.get('key')}/{tag.get('value')}, which run-taxonomy has not "
        "recorded in the state file",
        hint="run 'migrate.py run-taxonomy' with the same --state-file first",
    )
  condition["expression"] = planner.match_tag_expression(
      record["key_namespaced_name"].rsplit("/", 1)[0],
      tag["key"],
      record.get("short_name", tag["value"]),
  )
  return condition


def _binding_key(
    role: str, condition: Mapping[str, Any] | None
) -> tuple[str, str, str]:
  condition = condition or {}
  return (role, condition.get("expression", ""), condition.get("title", ""))


def _merge_policy_with_delta(
    policy: Mapping[str, Any],
    new_bindings: Sequence[Mapping[str, Any]],
) -> tuple[JsonDict, int, dict[tuple[str, str, str], list[str]]]:
  """Merges ``new_bindings`` into ``policy`` and tracks added members."""
  merged = copy.deepcopy(dict(policy))
  merged["version"] = config.IAM_POLICY_VERSION
  bindings = merged.get("bindings")
  if bindings is None:
    bindings = []
    merged["bindings"] = bindings
  index = {
      _binding_key(
          existing_binding.get("role", ""),
          existing_binding.get("condition"),
      ): existing_binding
      for existing_binding in bindings
  }
  added = 0
  delta_by_key: dict[tuple[str, str, str], list[str]] = {}
  for new_binding in new_bindings:
    condition = new_binding.get("condition") or {}
    key = _binding_key(new_binding["role"], condition)
    target: JsonDict | None = index.get(key)
    if target is None:
      target = {
          "role": new_binding["role"],
          "members": [],
          "condition": {
              field_name: field_value
              for field_name, field_value in condition.items()
              if field_name in ("title", "description", "expression")
          },
      }
      bindings.append(target)
      index[key] = target
      existing_members: set[str] = set()
    else:
      existing_members = set(target.get("members") or [])
    added_members = delta_by_key.setdefault(key, [])
    for member in new_binding.get("members") or []:
      if member not in existing_members:
        existing_members.add(member)
        added_members.append(member)
        added += 1
    target["members"] = sorted(existing_members)
  return merged, added, {k: v for k, v in delta_by_key.items() if v}


def merge_policy(
    policy: Mapping[str, Any], new_bindings: Sequence[Mapping[str, Any]]
) -> tuple[JsonDict, int]:
  """Merges ``new_bindings`` into ``policy``.

  Args:
    policy: Existing project IAM policy mapping.
    new_bindings: Conditional IAM bindings to merge into ``policy``.

  Returns:
    Tuple ``(merged_policy, members_added)`` without mutating ``policy``.
  """
  merged, added, _ = _merge_policy_with_delta(policy, new_bindings)
  return merged, added


def _apply_project_iam_updates(
    crm: gcp_api.ResourceManagerApi,
    project: str,
    bindings: Sequence[Mapping[str, Any]],
    report: stage_common.StageReport,
    dry_run: bool,
) -> dict[tuple[str, str, str], list[str]]:
  """Merges conditional bindings into one project's IAM policy with retry."""
  for attempt in range(1, _IAM_SET_ATTEMPTS + 1):
    policy = crm.get_project_iam_policy(project)
    merged, added, delta_by_key = _merge_policy_with_delta(policy, bindings)
    size = len(json.dumps(merged))
    if size > config.MAX_IAM_POLICY_BYTES:
      raise errors.MigrationError(
          f"the merged IAM policy of projects/{project} would be {size} "
          f"bytes, above the {config.MAX_IAM_POLICY_BYTES}-byte limit",
          hint=(
              "consolidate access at the zone level, use groups instead of "
              "individual users, or apply bindings at folder level"
          ),
      )
    if added == 0:
      report.bump("skipped", len(bindings))
      report.note(
          f"IAM policy of projects/{project} already contains all "
          f"{len(bindings)} conditional binding(s)"
      )
      return {}
    if dry_run:
      report.bump("planned", len(bindings))
      report.note(
          f"[dry-run] would add {added} member grant(s) across "
          f"{len(bindings)} conditional binding(s) to "
          f"projects/{project} (policy size {size} bytes)"
      )
      return {}
    try:
      crm.set_project_iam_policy(project, merged)
      report.bump("created", len(bindings))
      report.note(
          f"updated IAM policy of projects/{project}: {added} member "
          f"grant(s) across {len(bindings)} conditional binding(s)"
      )
      return delta_by_key
    except errors.ConflictError:
      if attempt == _IAM_SET_ATTEMPTS:
        raise
      LOG.warning(
          "IAM policy of %s changed concurrently; retrying (%d/%d)",
          project,
          attempt,
          _IAM_SET_ATTEMPTS,
      )
  return {}


def _record_project_iam_delta(
    state: state_manager.MigrationState,
    project: str,
    bindings: Sequence[Mapping[str, Any]],
    delta_by_key: Mapping[tuple[str, str, str], Sequence[str]],
) -> None:
  """Merges newly added IAM members for ``project`` and persists state."""
  state_key = f"projects/{project}"
  existing_entries = list(
      (state.data.get("iam_policy_updates") or {}).get("bindings") or []
  )
  merged_entries: list[JsonDict] = []
  index: dict[tuple[str, str, str, str], JsonDict] = {}
  for entry in existing_entries:
    copied = copy.deepcopy(dict(entry))
    merged_entries.append(copied)
    entry_key = (
        str(copied.get("resource", "")),
        *_binding_key(str(copied.get("role", "")), copied.get("condition")),
    )
    index[entry_key] = copied
  for binding in bindings:
    bkey = _binding_key(binding["role"], binding.get("condition"))
    added_members = delta_by_key.get(bkey)
    if not added_members:
      continue
    entry_key = (state_key, *bkey)
    existing_entry = index.get(entry_key)
    if existing_entry is None:
      created_entry: JsonDict = {
          "resource": state_key,
          "role": binding["role"],
          "members": sorted(set(added_members)),
          "condition": dict(binding["condition"]),
      }
      merged_entries.append(created_entry)
      index[entry_key] = created_entry
    else:
      existing_entry["members"] = sorted(
          set(existing_entry.get("members") or []) | set(added_members)
      )
  state.record(
      "iam_policy_updates",
      state_key,
      {
          "project": project,
          "bindings": sum(
              1
              for entry in merged_entries
              if entry.get("resource") == state_key
          ),
          "applied": True,
      },
      save=False,
  )
  state.set_iam_policy_updates(merged_entries)


def apply_iam_updates(
    clients: gcp_api.GcpClients,
    state: state_manager.MigrationState,
    access: Mapping[str, Any],
    values: Mapping[tuple[str, str], Mapping[str, Any]],
    report: stage_common.StageReport,
    dry_run: bool,
) -> None:
  """Merges the planned conditional IAM bindings into each project policy.

  Args:
    clients: GCP REST API clients.
    state: Migration state recording applied IAM policy updates.
    access: Loaded ``proposed_access_control.yaml`` plan dictionary.
    values: Resolved tag value records keyed by ``(key, value)`` short names.
    report: Stage report accumulating counters and notes.
    dry_run: When ``True``, records planned mutations without modifying GCP.

  Raises:
    errors.SecurityViolationError: If any binding references a tag value not
      recorded by ``run-taxonomy`` in ``state``.
    errors.MigrationError: If the merged IAM policy of a project would exceed
      ``config.MAX_IAM_POLICY_BYTES``.
    errors.ConflictError: If concurrent IAM policy updates exhaust
      ``_IAM_SET_ATTEMPTS`` retries.
    errors.ApiError: If reading or writing a project IAM policy fails.
  """
  crm = clients.resource_manager
  updates = (access.get("iam_policy_updates") or {}).get("bindings", []) or []
  by_project: dict[str, list[JsonDict]] = {}
  for binding in updates:
    project = binding["resource"].split("/", 1)[1]
    resolved = {
        "role": binding["role"],
        "members": list(binding.get("members") or []),
        "condition": resolve_condition(binding, values),
    }
    by_project.setdefault(project, []).append(resolved)
  for project, bindings in sorted(by_project.items()):
    delta_by_key = _apply_project_iam_updates(
        crm, project, bindings, report, dry_run
    )
    if not dry_run and delta_by_key:
      _record_project_iam_delta(state, project, bindings, delta_by_key)


# --------------------------------------------------------------------------- #
# Stage entry point                                                            #
# --------------------------------------------------------------------------- #
def run_access_control(
    args: argparse.Namespace, clients: gcp_api.GcpClients
) -> int:
  """Entry point of the run-access-control stage.

  Args:
    args: Parsed command-line arguments for ``run-access-control``.
    clients: GCP REST API clients.

  Returns:
    Process exit code (``0`` on success).

  Raises:
    errors.UsageError: If ``--max-workers`` is less than 1.
  """
  workers = args.max_workers
  if workers is None or workers < 1:
    raise errors.UsageError(f"--max-workers must be >= 1, got {workers!r}")
  workers = int(workers)
  dry_run = bool(args.dry_run)
  access = plan_io.load_plan(args.config, config.KIND_ACCESS)
  state = stage_common.load_state(
      access,
      state_file=args.state_file,
      output_dir=os.path.dirname(args.config) or None,
      dry_run=dry_run,
  )
  stage_common.require_stage(state, config.STAGE_TAXONOMY, config.STAGE_ACCESS)
  report = stage_common.StageReport(config.STAGE_ACCESS)

  # SEC-01: all validation happens before the first mutating API call.
  allowed = validate_project_boundary(access, state=state)
  values = resolve_tag_values(state, access)
  verify_bucket_ownership(clients, access, allowed)
  LOG.info(
      "SEC-01 boundary check passed for projects: %s",
      ", ".join(sorted(allowed)),
  )

  ensure_tag_bindings(clients, state, access, values, report, dry_run, workers)
  apply_iam_updates(clients, state, access, values, report, dry_run)

  unmapped = access.get("unmapped_bindings", []) or []
  if unmapped:
    report.note(
        f"{len(unmapped)} legacy IAM binding(s) need manual follow-up "
        "(see unmapped_bindings in the access plan)"
    )
  if not dry_run:
    state.mark_stage_complete(config.STAGE_ACCESS, report.as_dict())
  report.print_summary(dry_run)
  return 0
