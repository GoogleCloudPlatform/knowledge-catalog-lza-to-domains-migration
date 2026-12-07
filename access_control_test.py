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
"""Tests for run-access-control: SEC-01, tag bindings, conditional IAM."""

from __future__ import annotations

import json
import os
from typing import Any
import unittest
from unittest import mock

import access_control
import config
import errors
import fake_gcp
import stage_common
import state_manager
import test_support


class _RacingTagLister:
  """Simulates an empty initial tagBindings read followed by real reads."""

  def __init__(self, orig_list, target_resource: str):
    self._orig_list = orig_list
    self._target_resource = target_resource
    self._seen = 0

  def list_tag_bindings(
      self, resource: str, location: str | None
  ) -> list[dict[str, Any]]:
    if resource == self._target_resource:
      self._seen += 1
      if self._seen == 1:
        return []
    return self._orig_list(resource, location)


class _AccessBase(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.ws = test_support.Workspace()
    self.env, self.lake = fake_gcp.hybrid_lake()
    for res in (
        test_support.preview(self.env, self.lake, self.ws),
        test_support.run_taxonomy(self.env, self.ws),
    ):
      self.assertEqual(0, res.exit_code, res.output)
    self.mutations_before = len(self.env.mutating_calls())

  def tearDown(self):
    self.ws.cleanup()
    super().tearDown()

  def access_plan(self):
    return self.ws.read_yaml(self.ws.access)

  def save_access_plan(self, plan):
    self.ws.write_yaml(self.ws.access, plan)


class HappyPathTest(_AccessBase):

  def test_tag_bindings_use_regional_endpoints_and_iam_is_conditional(self):
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    bindings = list(self.env.tag_bindings.values())
    self.assertEqual(4, len(bindings))  # 2 resources x (lake + zone)
    by_parent = {}
    for binding in bindings:
      by_parent.setdefault(binding["parent"], set()).add(binding["location"])
    self.assertEqual(
        {"us"},
        by_parent[
            "//bigquery.googleapis.com/projects/test-project/datasets/orders"
        ],
    )
    self.assertEqual(
        {"us-central1"},
        by_parent[
            "//storage.googleapis.com/projects/_/buckets/"
            "test-project-raw-bucket"
        ],
    )
    policy = self.env.project_policies["test-project"]
    self.assertEqual(3, policy["version"])
    self.assertEqual(3, len(policy["bindings"]))
    for binding in policy["bindings"]:
      self.assertIn(
          "resource.matchTag('test-project/dataplex-",
          binding["condition"]["expression"],
      )
    roles = sorted(binding["role"] for binding in policy["bindings"])
    self.assertEqual(
        [
            "roles/bigquery.dataEditor",
            "roles/bigquery.metadataViewer",
            "roles/storage.objectViewer",
        ],
        roles,
    )
    writer = next(
        binding
        for binding in policy["bindings"]
        if binding["role"] == "roles/bigquery.dataEditor"
    )
    self.assertEqual(["user:analyst@example.com"], writer["members"])
    set_calls = self.env.calls_matching(r":setIamPolicy$")
    self.assertEqual(1, len(set_calls))  # one optimistic write per project
    state = self.ws.read_state()
    self.assertIn("run-access-control", state["completed_stages"])
    self.assertEqual(3, len(state["iam_policy_updates"]["bindings"]))
    self.assertEqual(4, len(state["resources"]["tag_bindings"]))

  def test_rerun_is_idempotent(self):
    test_support.run_access(self.env, self.ws)
    after_first = len(self.env.mutating_calls())
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(after_first, len(self.env.mutating_calls()))
    self.assertIn("already contains", res.stdout)

  def test_pre_existing_tag_bindings_are_adopted_with_tag_metadata(self):
    self.assertEqual(0, test_support.run_access(self.env, self.ws).exit_code)
    state = self.ws.read_state()
    created_bindings = state["resources"]["tag_bindings"]
    state["resources"]["tag_bindings"] = {}
    with open(self.ws.state, "w", encoding="utf-8") as handle:
      json.dump(state, handle)

    after_first = len(self.env.mutating_calls())
    rerun_result = test_support.run_access(self.env, self.ws)
    self.assertEqual(0, rerun_result.exit_code, rerun_result.output)
    self.assertEqual(after_first, len(self.env.mutating_calls()))
    self.assertIn("adopted=4", rerun_result.stdout)

    adopted_bindings = self.ws.read_state()["resources"]["tag_bindings"]
    self.assertEqual(set(created_bindings), set(adopted_bindings))
    lake_tag_value = state["resources"]["tag_values"]["dataplex-lake/sales"][
        "name"
    ]
    orders_key = (
        "//bigquery.googleapis.com/projects/test-project/datasets/orders|"
        f"{lake_tag_value}"
    )
    self.assertEqual(
        dict(
            created_bindings[orders_key],
            adopted=True,
            recorded_at=adopted_bindings[orders_key]["recorded_at"],
        ),
        adopted_bindings[orders_key],
    )
    self.assertEqual("dataplex-lake/sales", adopted_bindings[orders_key]["tag"])

  def test_existing_policy_bindings_are_preserved_and_members_merged(self):
    self.env.set_project_policy(
        "test-project",
        [
            {"role": "roles/owner", "members": ["user:owner@example.com"]},
            {
                "role": "roles/storage.objectViewer",
                "members": ["user:existing@example.com"],
                "condition": {
                    "title": "LZA zone sales/raw",
                    "expression": (
                        "resource.matchTag('test-project/dataplex-zone',"
                        " 'sales__raw')"
                    ),
                },
            },
        ],
    )
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    policy = self.env.project_policies["test-project"]
    owner = next(
        binding
        for binding in policy["bindings"]
        if binding["role"] == "roles/owner"
    )
    self.assertEqual(["user:owner@example.com"], owner["members"])
    viewer = next(
        binding
        for binding in policy["bindings"]
        if binding["role"] == "roles/storage.objectViewer"
    )
    self.assertEqual(
        ["group:raw-readers@example.com", "user:existing@example.com"],
        viewer["members"],
    )

  def test_concurrent_policy_change_is_retried(self):
    # First setIamPolicy hits a stale etag; the tool must re-read and retry.
    self.env.fail(
        r":setIamPolicy$",
        fake_gcp.error_response(409, "concurrent policy changes", "ABORTED"),
        method="POST",
        times=1,
    )
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(2, len(self.env.calls_matching(r":setIamPolicy$")))
    self.assertEqual(
        3, len(self.env.project_policies["test-project"]["bindings"])
    )

  def test_dry_run_mutates_nothing(self):
    res = test_support.run_access(self.env, self.ws, "--dry-run")
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(self.mutations_before, len(self.env.mutating_calls()))
    self.assertEqual({}, self.env.tag_bindings)
    self.assertNotIn(
        "run-access-control", self.ws.read_state()["completed_stages"]
    )

  def test_requires_taxonomy_stage(self):
    ws2 = test_support.Workspace()
    try:
      env2, lake2 = fake_gcp.single_region_lake()
      test_support.preview(env2, lake2, ws2)
      res = test_support.run_access(env2, ws2)
      self.assertEqual(1, res.exit_code)
      self.assertIn("requires stage 'run-taxonomy'", res.stderr)
      self.assertEqual([], list(env2.mutating_calls()))
    finally:
      ws2.cleanup()

  def test_run_access_control_without_state_file_uses_config_dir(self):
    res = test_support.run_cli(
        self.env,
        ["run-access-control", f"--config={self.ws.access}"],
    )
    self.assertEqual(0, res.exit_code, res.output)
    self.assertIn(
        "run-access-control", self.ws.read_state()["completed_stages"]
    )
    self.assertEqual(4, len(self.env.tag_bindings))

  def test_invalid_max_workers_is_usage_error(self):
    for bad_workers in ("0", "-1"):
      with self.subTest(bad_workers=bad_workers):
        res = test_support.run_access(
            self.env, self.ws, f"--max-workers={bad_workers}"
        )
        self.assertEqual(2, res.exit_code, res.output)
        self.assertIn("--max-workers must be >= 1", res.stderr)
        self.assertEqual(self.mutations_before, len(self.env.mutating_calls()))

  def test_duplicate_tag_bindings_merged_and_409_race_records_name(self):
    plan = self.access_plan()
    orders_entry = next(
        tb for tb in plan["tag_bindings"] if "datasets/orders" in tb["resource"]
    )
    remaining = [
        tb
        for tb in plan["tag_bindings"]
        if "datasets/orders" not in tb["resource"]
    ]
    plan["tag_bindings"] = [
        *remaining,
        {**orders_entry, "tags": [orders_entry["tags"][0]]},
        orders_entry,
    ]
    self.save_access_plan(plan)

    state = state_manager.MigrationState.load(self.ws.state)
    values = access_control.resolve_tag_values(state, plan)
    lake_tag_value = values[("dataplex-lake", "sales")]["name"]
    existing_binding = {
        "name": "tagBindings/race-existing-1",
        "parent": orders_entry["resource"],
        "tagValue": lake_tag_value,
        "tagValueNamespacedName": "test-project/dataplex-lake/sales",
        "location": "us",
    }
    self.env.tag_bindings["tagBindings/race-existing-1"] = existing_binding
    clients = self.env.clients()
    crm = clients.resource_manager
    racing_list = _RacingTagLister(
        crm.list_tag_bindings, orders_entry["resource"]
    )

    report = stage_common.StageReport(config.STAGE_ACCESS)
    with mock.patch.object(
        crm,
        "list_tag_bindings",
        autospec=True,
        side_effect=racing_list.list_tag_bindings,
    ):
      access_control.ensure_tag_bindings(
          clients, state, plan, values, report, dry_run=False, max_workers=2
      )
    self.assertEqual(4, len(self.env.tag_bindings))
    recorded = state.get(
        "tag_bindings", f"{orders_entry['resource']}|{lake_tag_value}"
    )
    self.assertEqual("tagBindings/race-existing-1", recorded["name"])
    self.assertTrue(recorded["adopted"])
    self.assertEqual(1, report.adopted)
    self.assertEqual(3, report.created)

  def test_ensure_tag_bindings_dry_run_leaves_persistent_state_untouched(self):
    self.assertEqual(0, test_support.run_access(self.env, self.ws).exit_code)
    state_json = self.ws.read_state()
    state_json["resources"]["tag_bindings"] = {}
    with open(self.ws.state, "w", encoding="utf-8") as handle:
      json.dump(state_json, handle)
    with open(self.ws.state, "rb") as handle:
      bytes_before = handle.read()

    plan = self.access_plan()
    state = state_manager.MigrationState.load(self.ws.state, persist=True)
    values = access_control.resolve_tag_values(state, plan)
    report = stage_common.StageReport(config.STAGE_ACCESS)
    access_control.ensure_tag_bindings(
        self.env.clients(),
        state,
        plan,
        values,
        report,
        dry_run=True,
        max_workers=2,
    )
    with open(self.ws.state, "rb") as handle:
      self.assertEqual(bytes_before, handle.read())
    self.assertEqual({}, state.items("tag_bindings"))
    self.assertEqual(4, report.adopted)

  def test_apply_iam_updates_records_delta_only_and_preserves_noop(self):
    self.env.set_project_policy(
        "test-project",
        [
            {
                "role": "roles/storage.objectViewer",
                "members": ["user:existing@example.com"],
                "condition": {
                    "title": "LZA zone sales/raw",
                    "expression": (
                        "resource.matchTag('test-project/dataplex-zone',"
                        " 'sales__raw')"
                    ),
                },
            },
            {
                "role": "roles/bigquery.metadataViewer",
                "members": ["group:lake-viewers@example.com"],
                "condition": {
                    "title": "LZA lake sales",
                    "expression": (
                        "resource.matchTag('test-project/dataplex-lake',"
                        " 'sales')"
                    ),
                },
            },
        ],
    )
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    bindings = self.ws.read_state()["iam_policy_updates"]["bindings"]
    by_role = {entry["role"]: entry for entry in bindings}
    self.assertNotIn("roles/bigquery.metadataViewer", by_role)
    self.assertEqual(
        ["group:raw-readers@example.com"],
        by_role["roles/storage.objectViewer"]["members"],
    )
    self.assertEqual(
        ["user:analyst@example.com"],
        by_role["roles/bigquery.dataEditor"]["members"],
    )

    # Re-running (added == 0) must keep the recorded delta intact.
    rerun = test_support.run_access(self.env, self.ws)
    self.assertEqual(0, rerun.exit_code, rerun.output)
    self.assertEqual(
        bindings, self.ws.read_state()["iam_policy_updates"]["bindings"]
    )

  def test_apply_iam_updates_persists_incrementally_on_partial_failure(self):
    self.env.add_project("z-project", "234567890123")
    plan = self.access_plan()
    plan["allowed_projects"] = ["test-project", "z-project"]
    plan["iam_policy_updates"]["bindings"].append({
        "resource": "projects/z-project",
        "role": "roles/bigquery.dataViewer",
        "members": ["user:z@example.com"],
        "tag": {"key": "dataplex-lake", "value": "sales"},
        "condition": {
            "title": "LZA lake sales",
            "expression": (
                "resource.matchTag('test-project/dataplex-lake', 'sales')"
            ),
        },
    })
    self.env.fail(
        r"projects/z-project:setIamPolicy$",
        fake_gcp.permission_error("resourcemanager.projects.setIamPolicy"),
        method="POST",
        times=1,
    )
    state = state_manager.MigrationState.load(self.ws.state)
    values = access_control.resolve_tag_values(state, plan)
    report = stage_common.StageReport(config.STAGE_ACCESS)
    with self.assertRaisesRegex(errors.PermissionDeniedError, "setIamPolicy"):
      access_control.apply_iam_updates(
          self.env.clients(), state, plan, values, report, dry_run=False
      )
    persisted = self.ws.read_state()
    self.assertIn(
        "projects/test-project", persisted["resources"]["iam_policy_updates"]
    )
    self.assertEqual(3, len(persisted["iam_policy_updates"]["bindings"]))
    self.assertEqual(
        3, len(self.env.project_policies["test-project"]["bindings"])
    )


class Sec01BoundaryTest(_AccessBase):
  """SEC-01: cross-project injections are refused before any mutation."""

  def _assert_rejected(self, res, fragment):
    self.assertEqual(1, res.exit_code, res.output)
    self.assertIn("SEC-01", res.stderr)
    self.assertIn(fragment, res.stderr)
    self.assertNotIn("Traceback", res.stderr)
    self.assertEqual(self.mutations_before, len(self.env.mutating_calls()))
    self.assertEqual({}, self.env.tag_bindings)
    self.assertNotIn(
        "run-access-control", self.ws.read_state()["completed_stages"]
    )

  def test_foreign_project_iam_update_is_rejected(self):
    plan = self.access_plan()
    plan["iam_policy_updates"]["bindings"][0][
        "resource"
    ] = "projects/evil-project"
    self.save_access_plan(plan)
    self._assert_rejected(
        test_support.run_access(self.env, self.ws), "projects/evil-project"
    )

  def test_foreign_bucket_tag_binding_is_rejected(self):
    plan = self.access_plan()
    plan["tag_bindings"].append({
        "resource": "//storage.googleapis.com/projects/_/buckets/victim-bucket",
        "resource_type": "STORAGE_BUCKET",
        "project_id": "evil-project",
        "location": "us-central1",
        "tags": [{"key": "dataplex-lake", "value": "sales"}],
    })
    self.save_access_plan(plan)
    self._assert_rejected(
        test_support.run_access(self.env, self.ws), "evil-project"
    )

  def test_foreign_dataset_with_spoofed_project_label_is_rejected(self):
    plan = self.access_plan()
    plan["tag_bindings"].append({
        "resource": (
            "//bigquery.googleapis.com/projects/evil-project/datasets/d"
        ),
        "resource_type": "BIGQUERY_DATASET",
        "project_id": "test-project",
        "location": "us",
        "tags": [{"key": "dataplex-lake", "value": "sales"}],
    })
    self.save_access_plan(plan)
    self._assert_rejected(
        test_support.run_access(self.env, self.ws), "evil-project"
    )

  def test_wildcard_allowed_projects_is_rejected(self):
    plan = self.access_plan()
    plan["allowed_projects"] = ["projects/*"]
    self.save_access_plan(plan)
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("wildcards", res.stderr)
    self.assertEqual(self.mutations_before, len(self.env.mutating_calls()))

  def test_unconditional_grant_is_rejected(self):
    plan = self.access_plan()
    plan["iam_policy_updates"]["bindings"][0]["condition"] = {
        "title": "t",
        "expression": "true",
    }
    self.save_access_plan(plan)
    self._assert_rejected(
        test_support.run_access(self.env, self.ws), "matchTag"
    )

  def test_widened_match_tag_expression_is_rejected(self):
    # "matchTag(...) || true" still contains matchTag but grants to everything.
    plan = self.access_plan()
    binding = plan["iam_policy_updates"]["bindings"][0]
    binding["condition"]["expression"] += " || true"
    self.save_access_plan(plan)
    self._assert_rejected(
        test_support.run_access(self.env, self.ws), "exactly one"
    )

  def test_binding_without_tag_reference_is_rejected(self):
    plan = self.access_plan()
    del plan["iam_policy_updates"]["bindings"][0]["tag"]
    self.save_access_plan(plan)
    self._assert_rejected(
        test_support.run_access(self.env, self.ws), "does not reference a tag"
    )

  def test_role_outside_the_translation_table_is_rejected(self):
    plan = self.access_plan()
    plan["iam_policy_updates"]["bindings"][0]["role"] = "roles/owner"
    self.save_access_plan(plan)
    self._assert_rejected(
        test_support.run_access(self.env, self.ws), "roles/owner"
    )

  def test_public_principals_are_rejected(self):
    plan = self.access_plan()
    plan["iam_policy_updates"]["bindings"][0]["members"].append("allUsers")
    self.save_access_plan(plan)
    self._assert_rejected(
        test_support.run_access(self.env, self.ws), "public principal"
    )

  def test_condition_is_rebuilt_from_state_not_copied_from_plan(self):
    # Even a well-formed expression is ignored: the tool rebuilds it from the
    # tag value that run-taxonomy recorded, so an edited plan cannot point a
    # grant at another tag.
    plan = self.access_plan()
    binding = plan["iam_policy_updates"]["bindings"][0]
    binding["condition"][
        "expression"
    ] = "resource.matchTag('test-project/dataplex-lake', 'other-lake')"
    self.save_access_plan(plan)
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    expressions = {
        binding_item["condition"]["expression"]
        for binding_item in self.env.project_policies["test-project"][
            "bindings"
        ]
    }
    self.assertNotIn(binding["condition"]["expression"], expressions)
    for expr in expressions:
      self.assertNotIn("other-lake", expr)

  def test_tag_value_unknown_to_state_is_rejected_before_mutation(self):
    plan = self.access_plan()
    plan["iam_policy_updates"]["bindings"][0]["tag"]["value"] = "ghost"
    self.save_access_plan(plan)
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(1, res.exit_code, res.output)
    self.assertIn("not created yet", res.stderr)
    self.assertIn("/ghost", res.stderr)
    self.assertEqual(self.mutations_before, len(self.env.mutating_calls()))
    self.assertEqual({}, self.env.tag_bindings)

  def test_resolve_condition_requires_a_recorded_tag_value(self):
    # Defence in depth behind the up-front check: the condition can only be
    # built from a tag value that run-taxonomy recorded in the state file.
    binding = {
        "role": "roles/bigquery.dataViewer",
        "tag": {"key": "dataplex-lake", "value": "ghost"},
        "condition": {
            "title": "t",
            "expression": "resource.matchTag('p/dataplex-lake', 'ghost')",
        },
    }
    with self.assertRaisesRegex(
        errors.SecurityViolationError, "has not recorded"
    ):
      access_control.resolve_condition(binding, {})

  def test_bucket_owned_by_other_project_is_rejected_at_runtime(self):
    # The plan says the bucket is ours but Cloud Storage reports a foreign
    # project number (e.g. the bucket was re-created by somebody else).
    self.env.buckets["test-project-raw-bucket"][
        "projectNumber"
    ] = "999999999999"
    self._assert_rejected(
        test_support.run_access(self.env, self.ws), "999999999999"
    )

  def test_bucket_without_project_number_is_rejected_at_runtime(self):
    for missing_value in ("", None):
      with self.subTest(missing_value=missing_value):
        if missing_value is None:
          self.env.buckets["test-project-raw-bucket"].pop("projectNumber", None)
        else:
          self.env.buckets["test-project-raw-bucket"][
              "projectNumber"
          ] = missing_value
        self._assert_rejected(
            test_support.run_access(self.env, self.ws), "<unknown>"
        )

  def test_validate_project_boundary_is_pure(self):
    plan = self.access_plan()
    allowed = access_control.validate_project_boundary(plan)
    self.assertEqual({"test-project"}, allowed)
    plan["allowed_projects"] = []
    with self.assertRaisesRegex(errors.SecurityViolationError, "empty"):
      access_control.validate_project_boundary(plan)

  def test_validate_project_boundary_accepts_null_iam_bindings(self):
    plan = self.access_plan()
    state = state_manager.MigrationState.load(self.ws.state)
    plan["iam_policy_updates"] = {"bindings": None}
    self.assertEqual(
        {"test-project"}, access_control.validate_project_boundary(plan)
    )
    self.assertTrue(access_control.resolve_tag_values(state, plan))

    plan["iam_policy_updates"] = None
    self.assertEqual(
        {"test-project"}, access_control.validate_project_boundary(plan)
    )
    self.assertTrue(access_control.resolve_tag_values(state, plan))

  def test_tampered_allowed_projects_rejected_against_state_and_tag_scope(self):
    state = state_manager.MigrationState.load(self.ws.state)
    plan = self.access_plan()
    plan["allowed_projects"].append("foreign-project")
    plan["iam_policy_updates"]["bindings"].append({
        "resource": "projects/foreign-project",
        "role": "roles/bigquery.dataViewer",
        "members": ["user:attacker@example.com"],
        "tag": {"key": "dataplex-lake", "value": "sales"},
        "condition": {
            "title": "t",
            "expression": (
                "resource.matchTag('test-project/dataplex-lake', 'sales')"
            ),
        },
    })
    with self.assertRaisesRegex(
        errors.SecurityViolationError, "project-scoped tags.parent"
    ):
      access_control.validate_project_boundary(plan)

    plan["tags"] = {"parent": "organizations/123456", "namespace": "123456"}
    with self.assertRaisesRegex(
        errors.SecurityViolationError, "not recorded in migration state"
    ):
      access_control.validate_project_boundary(plan, state=state)

    self.save_access_plan(plan)
    self._assert_rejected(
        test_support.run_access(self.env, self.ws),
        "not recorded in migration state",
    )

  def test_target_project_mismatch_with_state_is_rejected(self):
    state = state_manager.MigrationState.load(self.ws.state)
    plan = self.access_plan()
    plan["target"] = {"project_id": "other-project"}
    plan["allowed_projects"] = ["other-project"]
    plan["tags"] = {"parent": "organizations/123456", "namespace": "123456"}
    with self.assertRaisesRegex(
        errors.SecurityViolationError, "does not match state project"
    ):
      access_control.validate_project_boundary(plan, state=state)

  def test_minimal_state_without_lakes_allows_org_scoped_plan(self):
    minimal_path = os.path.join(self.ws.dir, "minimal_state.json")
    minimal_state = state_manager.MigrationState.create(
        minimal_path,
        "test-project",
        "projects/test-project/locations/us-central1/lakes/sales",
    )
    plan = self.access_plan()
    plan["allowed_projects"] = ["test-project", "other-project"]
    plan["tags"] = {"parent": "organizations/123456", "namespace": "123456"}
    self.assertEqual(
        {"test-project", "other-project"},
        access_control.validate_project_boundary(plan, state=minimal_state),
    )

  def test_bucket_tag_binding_requires_underscore_project_form(self):
    plan = self.access_plan()
    for tag_binding in plan["tag_bindings"]:
      if tag_binding["resource_type"] == config.KIND_STORAGE_BUCKET:
        tag_binding["resource"] = (
            "//storage.googleapis.com/projects/test-project/buckets/"
            "test-project-raw-bucket"
        )
    with self.assertRaisesRegex(
        errors.SecurityViolationError, "projects/_/buckets/NAME"
    ):
      access_control.validate_project_boundary(plan)

  def test_invalid_allowed_project_id_raises_security_violation(self):
    plan = self.access_plan()
    plan["allowed_projects"] = ["123456"]
    with self.assertRaisesRegex(errors.SecurityViolationError, "SEC-01"):
      access_control.validate_project_boundary(plan)

  def test_verify_bucket_ownership_propagates_vpc_sc_error(self):
    self.env.fail(r"/v3/projects/", fake_gcp.vpc_sc_error())
    plan = self.access_plan()
    with self.assertRaisesRegex(
        errors.VpcServiceControlsError, "abc123-perimeter"
    ):
      access_control.verify_bucket_ownership(
          self.env.clients(), plan, {"test-project"}
      )


class Sec02VpcScTest(_AccessBase):

  def test_tag_binding_vpc_sc_violation_fails_fast(self):
    self.env.fail(
        r"/tagBindings$", fake_gcp.vpc_sc_error(), method="POST", times=None
    )
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("VPC Service Controls perimeter", res.stderr)
    self.assertIn("abc123-perimeter", res.stderr)
    posts = self.env.calls_matching(r"/tagBindings$", method="POST")
    self.assertLessEqual(len(posts), config.DEFAULT_MAX_WORKERS)
    self.assertEqual(
        [],
        self.env.project_policies.get("test-project", {}).get("bindings", []),
    )

  def test_transient_errors_still_retry(self):
    self.env.fail(
        r"/tagBindings$",
        fake_gcp.error_response(503, "unavailable"),
        method="POST",
        times=2,
    )
    res = test_support.run_access(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(4, len(self.env.tag_bindings))


class MergePolicyTest(unittest.TestCase):

  def test_merge_dedupes_members_and_bumps_version(self):
    policy = {
        "version": 1,
        "etag": "e",
        "bindings": [
            {"role": "roles/viewer", "members": ["user:a@example.com"]}
        ],
    }
    new = [
        {
            "role": "roles/viewer",
            "members": ["user:a@example.com"],
            "condition": {
                "title": "t",
                "expression": "resource.matchTag('p/k', 'v')",
            },
        },
        {
            "role": "roles/viewer",
            "members": ["user:b@example.com"],
            "condition": {
                "title": "t",
                "expression": "resource.matchTag('p/k', 'v')",
            },
        },
    ]
    merged, added = access_control.merge_policy(policy, new)
    self.assertEqual(2, added)
    self.assertEqual(3, merged["version"])
    self.assertEqual("e", merged["etag"])
    self.assertEqual(2, len(merged["bindings"]))
    self.assertEqual(["user:a@example.com"], merged["bindings"][0]["members"])
    self.assertEqual(
        ["user:a@example.com", "user:b@example.com"],
        merged["bindings"][1]["members"],
    )
    # input is not mutated
    self.assertEqual(1, len(policy["bindings"]))

  def test_merge_normalizes_none_bindings_and_dedupes_existing_members(self):
    none_bindings_policy = {"version": 1, "etag": "e", "bindings": None}
    new_binding = [{
        "role": "roles/viewer",
        "members": ["user:a@example.com"],
        "condition": {
            "title": "t",
            "expression": "resource.matchTag('p/k', 'v')",
        },
    }]
    merged_none, added_none = access_control.merge_policy(
        none_bindings_policy, new_binding
    )
    self.assertEqual(1, added_none)
    self.assertEqual(1, len(merged_none["bindings"]))
    self.assertEqual(
        ["user:a@example.com"], merged_none["bindings"][0]["members"]
    )

    dup_policy = {
        "version": 3,
        "bindings": [{
            "role": "roles/viewer",
            "members": [
                "user:b@example.com",
                "user:a@example.com",
                "user:b@example.com",
            ],
            "condition": {
                "title": "t",
                "expression": "resource.matchTag('p/k', 'v')",
            },
        }],
    }
    merged_dup, added_dup = access_control.merge_policy(dup_policy, new_binding)
    self.assertEqual(0, added_dup)
    self.assertEqual(
        ["user:a@example.com", "user:b@example.com"],
        merged_dup["bindings"][0]["members"],
    )

  def test_policy_size_limit_blocks_set(self):
    ws = test_support.Workspace()
    try:
      env, lake = fake_gcp.hybrid_lake()
      filler = [
          {"role": f"roles/custom.r{i}", "members": [f"user:u{i}@example.com"]}
          for i in range(950)
      ]
      env.set_project_policy("test-project", filler)
      self.assertGreater(
          len(json.dumps(env.project_policies["test-project"])),
          config.MAX_IAM_POLICY_BYTES - 1000,
      )
      test_support.preview(env, lake, ws)
      test_support.run_taxonomy(env, ws)
      res = test_support.run_access(env, ws)
      self.assertEqual(1, res.exit_code)
      self.assertIn("above the 65536-byte limit", res.stderr)
      self.assertEqual([], env.calls_matching(r":setIamPolicy$"))
    finally:
      ws.cleanup()


if __name__ == "__main__":
  unittest.main()
