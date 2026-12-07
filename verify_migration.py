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
"""Stage 5 - ``verify-migration``: read-only parity audit.

Checks that every planned data domain, subdomain, domain binding, discovery
scan, tag binding and conditional IAM binding exists in Google Cloud and
matches the plan (location, parent, members). Nothing is mutated; the stage
is only recorded as complete when all checks pass.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import dataclasses
import json
import logging
import os
from typing import Any

import access_control
import config
import errors
import gcp_api
import naming
import plan_io
import stage_common
import state_manager

LOG = logging.getLogger(__name__)
JsonDict = dict[str, Any]


@dataclasses.dataclass
class Check:
  """Outcome of one verification check.

  Attributes:
    category: Audit category name (for example, ``data_domain`` or
      ``iam_binding``).
    subject: Resource name or binding identifier being checked.
    ok: ``True`` when the resource or binding matches the migration plan.
    detail: Optional failure reason or informational note.
  """

  category: str
  subject: str
  ok: bool
  detail: str = ""


class VerificationReport:
  """Collects checks and renders the summary / JSON report.

  Attributes:
    checks: Recorded ``Check`` entries in execution order.
  """

  def __init__(self):
    """Initializes the instance."""
    self.checks: list[Check] = []

  def add(
      self, category: str, subject: str, ok: bool, detail: str = ""
  ) -> None:
    """Records one check result.

    Args:
      category: Audit category name (for example ``data_domain``).
      subject: Resource name or binding identifier being checked.
      ok: Whether the verification check passed.
      detail: Optional failure reason or informational note.
    """
    self.checks.append(Check(category, subject, ok, detail))
    (LOG.info if ok else LOG.error)(
        "%s %s: %s %s", "PASS" if ok else "FAIL", category, subject, detail
    )

  @property
  def failures(self) -> list[Check]:
    """Failed checks recorded so far."""
    return [check for check in self.checks if not check.ok]

  def summary(self) -> JsonDict:
    """Returns totals per category."""
    by_cat: dict[str, dict[str, int]] = {}
    for check in self.checks:
      entry = by_cat.setdefault(check.category, {"passed": 0, "failed": 0})
      entry["passed" if check.ok else "failed"] += 1
    return {
        "total": len(self.checks),
        "failed": len(self.failures),
        "categories": by_cat,
    }

  def print(self) -> None:
    """Prints the human-readable verification summary."""
    summary_data = self.summary()
    status = "PASS" if not summary_data["failed"] else "FAIL"
    passed = summary_data["total"] - summary_data["failed"]
    print(
        f"verify-migration {status}: {passed}/{summary_data['total']}"
        " checks passed"
    )
    for cat, counts in summary_data["categories"].items():
      print(
          f"  {cat:<18} passed={counts['passed']:<5} failed={counts['failed']}"
      )
    failures = self.failures
    for check in failures[:50]:
      print(f"  FAIL [{check.category}] {check.subject}: {check.detail}")
    if len(failures) > 50:
      print(f"  ... {len(failures) - 50} more failures")


# --------------------------------------------------------------------------- #
# Individual audits                                                            #
# --------------------------------------------------------------------------- #
def verify_taxonomy(
    dataplex: gcp_api.DataplexApi,
    taxonomy: Mapping[str, Any],
    report: VerificationReport,
    state: state_manager.MigrationState | None = None,
) -> None:
  """Checks that domains, subdomains and bindings match the plan.

  Args:
    dataplex: Dataplex v1 API client.
    taxonomy: Loaded ``proposed_taxonomy.yaml`` plan dictionary.
    report: Report collecting verification outcomes.
    state: Optional migration state supplying cached ``project_numbers``, or
      ``None`` when project-number mapping from state is unavailable.
  """
  project_numbers = (
      state.get_extra("project_numbers") if state is not None else None
  )
  for domain in taxonomy.get("data_domains", []) or []:
    _verify_domain(
        dataplex, domain, None, report, project_numbers=project_numbers
    )
    bound_cache: dict[str, list[str]] = {}
    for sub in domain.get("subdomains", []) or []:
      if _verify_domain(
          dataplex,
          sub,
          domain["name"],
          report,
          project_numbers=project_numbers,
      ):
        wanted = sub.get("bindings", []) or []
        if not wanted:
          continue
        if sub["name"] not in bound_cache:
          try:
            bound_cache[sub["name"]] = [
                existing_binding["resource"]
                for existing_binding in dataplex.list_domain_bindings(
                    sub["name"]
                )
                if existing_binding.get("resource")
            ]
          except errors.ApiError as exc:
            report.add(
                "domain_binding",
                sub["name"],
                False,
                f"cannot list bindings: {exc.message}",
            )
            continue
        present = bound_cache[sub["name"]]
        for binding in wanted:
          ok = any(
              naming.same_resource(
                  existing_res,
                  binding["resource"],
                  project_numbers=project_numbers,
              )
              for existing_res in present
          )
          report.add(
              "domain_binding",
              f"{sub['id']} -> {binding['resource']}",
              ok,
              "" if ok else "binding missing",
          )
      else:
        for binding in sub.get("bindings", []) or []:
          report.add(
              "domain_binding",
              f"{sub['id']} -> {binding['resource']}",
              False,
              "subdomain missing",
          )


def _verify_domain(
    dataplex: gcp_api.DataplexApi,
    entry: Mapping[str, Any],
    parent: str | None,
    report: VerificationReport,
    project_numbers: Mapping[str, str] | None = None,
) -> bool:
  """Checks that one domain or subdomain exists with the planned parent.

  Args:
    dataplex: Dataplex v1 API client.
    entry: Planned domain or subdomain dictionary.
    parent: Expected parent domain resource name, or ``None`` for a top-level
      domain.
    report: Report collecting verification outcomes.
    project_numbers: Optional mapping of project IDs to project numbers, or
      ``None`` if unavailable.

  Returns:
    ``True`` if the domain exists with matching location and parent; ``False``
    otherwise.
  """
  category = "subdomain" if parent else "data_domain"
  try:
    actual = dataplex.get_data_domain(entry["name"])
  except errors.NotFoundError:
    report.add(category, entry["name"], False, "not found")
    return False
  except errors.ApiError as exc:
    report.add(category, entry["name"], False, exc.message)
    return False
  expected_loc = entry.get("location")
  actual_name = str(actual.get("name") or "")
  actual_loc = (
      actual_name.split("/locations/", 1)[1].split("/", 1)[0]
      if "/locations/" in actual_name
      else None
  )
  if expected_loc and actual_loc != expected_loc:
    report.add(
        category,
        entry["name"],
        False,
        f"location {actual_loc or 'missing'} != planned {expected_loc}",
    )
    return False
  actual_parent = actual.get("parentDataDomain")
  if bool(parent) != bool(actual_parent) or (
      bool(parent)
      and not naming.same_resource(
          actual_parent, parent, project_numbers=project_numbers
      )
  ):
    report.add(
        category,
        entry["name"],
        False,
        f"parent {actual_parent or 'none'} != planned {parent or 'none'}",
    )
    return False
  report.add(category, entry["name"], True)
  return True


def verify_discovery(
    dataplex: gcp_api.DataplexApi,
    discovery: Mapping[str, Any],
    state: state_manager.MigrationState,
    report: VerificationReport,
) -> None:
  """Checks that planned DataScans exist, match plan, and have state ACTIVE.

  Args:
    dataplex: Dataplex v1 API client.
    discovery: Loaded ``proposed_discovery.yaml`` plan dictionary.
    state: Migration state containing recorded scans and ``project_numbers``.
    report: Report collecting verification outcomes.
  """
  project_numbers = state.get_extra("project_numbers")
  for scan in discovery.get("data_scans", []) or []:
    recorded = state.get("data_scans", scan["name"])
    if not scan.get("enabled") and not recorded:
      report.add(
          "data_scan",
          scan["name"],
          True,
          "skipped: discovery disabled on legacy asset",
      )
      continue
    try:
      actual = dataplex.get_data_scan(scan["name"])
    except errors.NotFoundError:
      report.add("data_scan", scan["name"], False, "not found")
      continue
    except errors.ApiError as exc:
      report.add("data_scan", scan["name"], False, exc.message)
      continue
    resource = (actual.get("data") or {}).get("resource")
    scan_type = actual.get("type")
    actual_state = actual.get("state")
    problems = []
    if not resource:
      problems.append(f"missing data.resource (expected {scan['resource']})")
    elif not naming.same_resource(
        resource, scan["resource"], project_numbers=project_numbers
    ):
      problems.append(f"scans {resource} instead of {scan['resource']}")
    if scan_type != "DATA_DISCOVERY":
      problems.append(f"type {scan_type or 'missing'} != DATA_DISCOVERY")
    if actual_state != "ACTIVE":
      problems.append(f"state {actual_state!r} != 'ACTIVE'")
    report.add("data_scan", scan["name"], not problems, "; ".join(problems))


def _accepted_tag_namespaces(
    namespace_name: str,
    project_numbers: Mapping[str, str] | None,
    *,
    org_scoped: bool,
) -> set[str]:
  """Returns accepted ``tagValueNamespacedName`` values for one tag value."""
  accepted = {namespace_name}
  if org_scoped or not project_numbers:
    return accepted
  prefix, sep, tail = namespace_name.partition("/")
  if not sep:
    return accepted
  mapped_number = project_numbers.get(prefix)
  if mapped_number is not None:
    accepted.add(f"{mapped_number}/{tail}")
  for project_id, project_number in project_numbers.items():
    if str(project_number) == prefix:
      accepted.add(f"{project_id}/{tail}")
  return accepted


def verify_tag_bindings(
    crm: gcp_api.ResourceManagerApi,
    access: Mapping[str, Any],
    state: state_manager.MigrationState,
    report: VerificationReport,
) -> None:
  """Checks that every planned tag binding is attached.

  Args:
    crm: Cloud Resource Manager API client.
    access: Loaded ``proposed_access_control.yaml`` plan dictionary.
    state: Migration state containing recorded tag values and project numbers.
    report: Report collecting verification outcomes.
  """
  project_numbers = state.get_extra("project_numbers")
  tags_cfg = access.get("tags") or {}
  tags_parent = str(tags_cfg.get("parent") or "")
  plan_namespace = tags_cfg.get("namespace")
  for tag_binding in access.get("tag_bindings", []) or []:
    resource = tag_binding["resource"]
    try:
      bindings = crm.list_tag_bindings(resource, tag_binding.get("location"))
    except errors.ApiError as exc:
      report.add(
          "tag_binding",
          resource,
          False,
          f"cannot list tag bindings: {exc.message}",
      )
      continue
    present_values = {
        binding.get("tagValue")
        for binding in bindings
        if binding.get("tagValue")
    }
    present_ns = {
        binding.get("tagValueNamespacedName")
        for binding in bindings
        if binding.get("tagValueNamespacedName")
    }
    for tag in tag_binding.get("tags", []) or []:
      key = f"{tag['key']}/{tag['value']}"
      record = state.get("tag_values", key) or {}
      name = record.get("name")
      ns_name = record.get("namespaced_name")
      key_parent = str(
          (state.get("tag_keys", tag["key"]) or {}).get("parent") or ""
      )
      org_scoped = tags_parent.startswith("organizations/") or (
          key_parent.startswith("organizations/")
      )
      if name or ns_name:
        if ns_name:
          accepted_state_ns = _accepted_tag_namespaces(
              str(ns_name), project_numbers, org_scoped=org_scoped
          )
        else:
          accepted_state_ns = set()
        ok = bool(
            (
                name
                and any(
                    val == name
                    or naming.same_resource(
                        val, name, project_numbers=project_numbers
                    )
                    for val in present_values
                )
            )
            or (ns_name and any(ns in accepted_state_ns for ns in present_ns))
        )
      elif plan_namespace:
        accepted_plan_ns = _accepted_tag_namespaces(
            f"{plan_namespace}/{tag['key']}/{tag['value']}",
            project_numbers,
            org_scoped=org_scoped,
        )
        ok = any(ns in accepted_plan_ns for ns in present_ns)
      else:
        ok = False
      report.add(
          "tag_binding",
          f"{resource} <- {key}",
          ok,
          "" if ok else "tag binding missing",
      )


def verify_iam(
    crm: gcp_api.ResourceManagerApi,
    access: Mapping[str, Any],
    state: state_manager.MigrationState,
    report: VerificationReport,
) -> None:
  """Checks that the conditional IAM bindings are present.

  Args:
    crm: Cloud Resource Manager API client.
    access: Loaded ``proposed_access_control.yaml`` plan dictionary.
    state: Migration state containing recorded tag value namespaces.
    report: Report collecting verification outcomes.
  """
  updates = (access.get("iam_policy_updates") or {}).get("bindings", []) or []
  if not updates:
    return
  values, missing_values = access_control.resolve_available_tag_values(
      state, access
  )
  if missing_values:
    LOG.warning(
        "tag value(s) not recorded in state (%s); verifying those IAM "
        "bindings with the preview expressions",
        ", ".join(missing_values[:5])
        + (" ..." if len(missing_values) > 5 else ""),
    )
  policies: dict[str, JsonDict] = {}
  policy_errors: dict[str, str] = {}
  for binding in updates:
    project = binding["resource"].split("/", 1)[1]
    if project not in policies and project not in policy_errors:
      try:
        policies[project] = crm.get_project_iam_policy(project)
      except errors.ApiError as exc:
        policy_errors[project] = exc.message
    condition_block = binding.get("condition") or {}
    subject = (
        f"projects/{project} {binding['role']}"
        f" [{condition_block.get('title', '')}]"
    )
    policy_error = policy_errors.get(project)
    if policy_error is not None:
      report.add("iam_binding", subject, False, policy_error)
      continue
    policy = policies[project]
    try:
      condition = access_control.resolve_condition(binding, values)
    except errors.MigrationError:
      condition = condition_block
    expression = condition.get("expression")
    if not isinstance(expression, str) or not (
        access_control.MATCH_TAG_EXPRESSION_RE.fullmatch(expression)
    ):
      report.add(
          "iam_binding",
          subject,
          False,
          (
              "missing IAM condition expression"
              if not expression
              else f"invalid IAM condition expression {expression!r}"
          ),
      )
      continue
    granted: set[str] = set()
    for actual in policy.get("bindings", []) or []:
      if actual.get("role") != binding["role"]:
        continue
      if (actual.get("condition") or {}).get("expression") != expression:
        continue
      granted.update(actual.get("members") or [])
    missing = sorted(set(binding.get("members") or []) - granted)
    report.add(
        "iam_binding",
        subject,
        not missing,
        "" if not missing else f"missing members: {', '.join(missing)}",
    )


# --------------------------------------------------------------------------- #
# Stage entry point                                                            #
# --------------------------------------------------------------------------- #
def run_verify(args: argparse.Namespace, clients: gcp_api.GcpClients) -> int:
  """Entry point of the verify-migration stage.

  Args:
    args: Parsed command-line arguments for ``verify-migration``.
    clients: GCP REST API clients.

  Returns:
    Process exit code (``0`` if all checks pass, ``1`` if any check fails).
  """
  taxonomy = plan_io.load_plan(args.config, config.KIND_TAXONOMY)
  output_dir = os.path.dirname(args.config) or None
  state_path = plan_io.resolve_state_path(args.state_file, output_dir)
  state = stage_common.load_state(
      taxonomy,
      state_file=args.state_file,
      output_dir=output_dir,
      dry_run=not os.path.lexists(state_path),
  )
  discovery = (
      plan_io.load_plan(args.discovery_config, config.KIND_DISCOVERY)
      if args.discovery_config
      else None
  )
  access = (
      plan_io.load_plan(args.access_config, config.KIND_ACCESS)
      if args.access_config
      else None
  )
  for plan in (discovery, access):
    if plan is not None:
      state.ensure_matches(
          plan_io.plan_target_project(plan) or "",
          (plan_io.plan_source(plan) or {}).get("lake"),
      )
  report = VerificationReport()

  verify_taxonomy(clients.dataplex, taxonomy, report, state=state)
  if discovery is not None:
    verify_discovery(clients.dataplex, discovery, state, report)
  else:
    LOG.warning("no --discovery-config given; data scans are not verified")
  if access is not None:
    verify_tag_bindings(clients.resource_manager, access, state, report)
    verify_iam(clients.resource_manager, access, state, report)
  else:
    LOG.warning("no --access-config given; tags and IAM are not verified")

  report.print()
  summary = report.summary()
  if args.report:
    if os.path.islink(args.report):
      raise errors.MigrationError(
          f"refusing to write verification report to symlink {args.report}"
      )
    try:
      with open(args.report, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "summary": summary,
                "checks": [
                    dataclasses.asdict(check) for check in report.checks
                ],
            },
            handle,
            indent=2,
        )
    except OSError as exc:
      raise errors.MigrationError(
          f"failed to write verification report to {args.report}: {exc}"
      ) from exc
    print(f"  report written to {args.report}")
  verified_configs = {
      "taxonomy": True,
      "discovery": discovery is not None,
      "access": access is not None,
  }
  state.record_stage_progress(
      config.STAGE_VERIFY,
      last_result=summary,
      verified_configs=verified_configs,
  )
  if summary["failed"]:
    return 1
  state.mark_stage_complete(
      config.STAGE_VERIFY,
      {"checks": summary["total"], "verified_configs": verified_configs},
  )
  return 0
