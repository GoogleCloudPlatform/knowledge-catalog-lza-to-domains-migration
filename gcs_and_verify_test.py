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
"""Tests for run-gcs-migration and verify-migration."""

from __future__ import annotations

import json
import os
import unittest

import fake_gcp
import gcs_migration
import state_manager
import test_support
import verify_migration


class DataScanBodyTest(unittest.TestCase):

  def test_body_for_scheduled_biglake_scan(self):
    body = gcs_migration.build_data_scan_body({
        "id": "disc-b",
        "bucket": "b",
        "source_asset": "a",
        "resource": "//storage.googleapis.com/projects/p/buckets/b",
        "schedule": "0 * * * *",
        "include_patterns": ["*.csv"],
        "exclude_patterns": [],
        "csv_options": {"header_rows": 1, "delimiter": ";"},
        "json_options": None,
        "publishing": {
            "table_type": "BIGLAKE",
            "connection": "projects/p/locations/l/connections/c",
            "location": "us-central1",
        },
        "labels": {"k": "v"},
    })
    self.assertEqual("DATA_DISCOVERY", body["type"])
    self.assertEqual(
        "//storage.googleapis.com/projects/p/buckets/b",
        body["data"]["resource"],
    )
    spec = body["dataDiscoverySpec"]
    self.assertEqual(
        {
            "tableType": "BIGLAKE",
            "connection": "projects/p/locations/l/connections/c",
            "location": "us-central1",
        },
        spec["bigqueryPublishingConfig"],
    )
    self.assertEqual(["*.csv"], spec["storageConfig"]["includePatterns"])
    self.assertEqual(
        {"headerRows": 1, "delimiter": ";"}, spec["storageConfig"]["csvOptions"]
    )
    self.assertNotIn("jsonOptions", spec["storageConfig"])
    self.assertEqual(
        {"cron": "0 * * * *"}, body["executionSpec"]["trigger"]["schedule"]
    )
    self.assertEqual({"k": "v"}, body["labels"])

  def test_body_for_on_demand_external_scan_drops_connection(self):
    body = gcs_migration.build_data_scan_body({
        "id": "disc-b",
        "resource": "//storage.googleapis.com/projects/p/buckets/b",
        "schedule": None,
        "publishing": {
            "table_type": "EXTERNAL",
            "connection": None,
            "location": "us",
        },
    })
    self.assertEqual({"onDemand": {}}, body["executionSpec"]["trigger"])
    self.assertEqual(
        {"tableType": "EXTERNAL", "location": "us"},
        body["dataDiscoverySpec"]["bigqueryPublishingConfig"],
    )


class GcsStageTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.ws = test_support.Workspace()
    self.env, self.lake = fake_gcp.hybrid_lake()
    for res in (
        test_support.preview(self.env, self.lake, self.ws),
        test_support.run_taxonomy(self.env, self.ws),
    ):
      self.assertEqual(0, res.exit_code, res.output)

  def tearDown(self):
    self.ws.cleanup()
    super().tearDown()

  def test_creates_discovery_scan_for_enabled_bucket(self):
    res = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    name = (
        "projects/test-project/locations/us-central1/dataScans/"
        "disc-test-project-raw-bucket"
    )
    self.assertIn(name, self.env.data_scans)
    scan = self.env.data_scans[name]
    self.assertEqual(
        "//storage.googleapis.com/projects/test-project/buckets/"
        "test-project-raw-bucket",
        scan["data"]["resource"],
    )
    self.assertEqual(
        {"cron": "0 */6 * * *"}, scan["executionSpec"]["trigger"]["schedule"]
    )
    state = self.ws.read_state()
    self.assertIn("run-gcs-migration", state["completed_stages"])
    record = state["resources"]["data_scans"][name]
    self.assertEqual(
        "projects/test-project/locations/us-central1/dataDomains/sales-raw",
        record["target_subdomain"],
    )

  def test_rerun_skips_existing_scan(self):
    test_support.run_gcs(self.env, self.ws)
    before = len(self.env.mutating_calls())
    res = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(0, res.exit_code)
    self.assertEqual(before, len(self.env.mutating_calls()))
    self.assertIn("skipped=1", res.stdout)

  def test_disabled_discovery_is_skipped_unless_requested(self):
    discovery = self.ws.read_yaml(self.ws.discovery)
    discovery["data_scans"][0]["enabled"] = False
    self.ws.write_yaml(self.ws.discovery, discovery)
    res = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual({}, self.env.data_scans)
    self.assertIn("--include-disabled", res.stdout)
    res = test_support.run_gcs(self.env, self.ws, "--include-disabled")
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(1, len(self.env.data_scans))

  def test_lake_without_buckets_is_a_noop(self):
    ws = test_support.Workspace()
    try:
      env = fake_gcp.FakeGcp()
      lake = env.add_lake("test-project", "us-central1", "bq-only")
      zone = env.add_zone(lake, "raw")
      env.add_dataset_asset(zone, "d", "d", "us-central1")
      test_support.preview(env, lake, ws)
      res = test_support.run_gcs(env, ws)
      self.assertEqual(0, res.exit_code, res.output)
      self.assertIn("nothing to do", res.stdout)
      self.assertIn("run-gcs-migration", ws.read_state()["completed_stages"])
    finally:
      ws.cleanup()

  def test_dry_run_creates_nothing(self):
    before = len(self.env.mutating_calls())
    res = test_support.run_gcs(self.env, self.ws, "--dry-run")
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(before, len(self.env.mutating_calls()))
    self.assertEqual({}, self.env.data_scans)

  def test_adopts_matching_existing_scan_and_rejects_mismatched_scan(self):
    name = (
        "projects/test-project/locations/us-central1/dataScans/"
        "disc-test-project-raw-bucket"
    )
    self.env.data_scans[name] = {
        "name": name,
        "type": "DATA_DISCOVERY",
        "data": {
            "resource": (
                "//storage.googleapis.com/projects/123456789012/buckets/"
                "test-project-raw-bucket"
            )
        },
    }
    res = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertIn("adopted=1", res.stdout)

    # Clear state and replace with a scan pointing to a different bucket.
    state = state_manager.MigrationState.load(self.ws.state)
    state.forget("data_scans", name)
    self.env.data_scans[name] = {
        "name": name,
        "type": "DATA_DISCOVERY",
        "data": {
            "resource": (
                "//storage.googleapis.com/projects/test-project/buckets/wrong"
            )
        },
    }
    bad = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(1, bad.exit_code)
    self.assertIn("instead of", bad.stderr)

    # A DATA_QUALITY scan with the planned ID is also rejected.
    self.env.data_scans[name] = {
        "name": name,
        "type": "DATA_QUALITY",
        "data": {
            "resource": (
                "//storage.googleapis.com/projects/test-project/buckets/"
                "test-project-raw-bucket"
            )
        },
    }
    bad_type = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(1, bad_type.exit_code)
    self.assertIn("DATA_QUALITY", bad_type.stderr)


class VerifyStageTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.ws = test_support.Workspace()
    self.env, self.lake = fake_gcp.hybrid_lake()
    results = test_support.full_pipeline(self.env, self.lake, self.ws)
    test_support.assert_all_ok(self, results[:-1])
    self.verify_result = results[-1]

  def tearDown(self):
    self.ws.cleanup()
    super().tearDown()

  def test_verification_passes_after_full_pipeline_and_is_read_only(self):
    self.assertEqual(0, self.verify_result.exit_code, self.verify_result.output)
    self.assertIn("verify-migration PASS", self.verify_result.stdout)
    before = len(self.env.mutating_calls())
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(0, res.exit_code)
    self.assertEqual(before, len(self.env.mutating_calls()))
    self.assertIn("verify-migration", self.ws.read_state()["completed_stages"])

  def test_detects_deleted_binding_and_missing_iam_member(self):
    self.env.domain_bindings.clear()
    policy = self.env.project_policies["test-project"]
    for binding in policy["bindings"]:
      if binding["role"] == "roles/bigquery.dataEditor":
        binding["members"] = []
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("verify-migration FAIL", res.stdout)
    self.assertIn("binding missing", res.stdout)
    self.assertIn("missing members: user:analyst@example.com", res.stdout)

  def test_detects_missing_domain_tag_binding_and_scan(self):
    del self.env.data_domains[
        "projects/test-project/locations/us/dataDomains/sales-curated"
    ]
    self.env.tag_bindings.clear()
    self.env.data_scans.clear()
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("subdomain", res.stdout)
    self.assertIn("tag binding missing", res.stdout)
    self.assertIn("data_scan", res.stdout)

  def test_detects_hierarchy_drift_in_both_directions(self):
    # A subdomain that lost its parent (now top-level) and a top-level domain
    # that gained one are both reported, not silently accepted.
    sub = self.env.data_domains[
        "projects/test-project/locations/us/dataDomains/sales-curated"
    ]
    sub.pop("parentDataDomain", None)
    top = self.env.data_domains[
        "projects/test-project/locations/us-central1/dataDomains/"
        "sales-us-central1"
    ]
    top["parentDataDomain"] = (
        "projects/test-project/locations/us-central1/dataDomains/sales-raw"
    )
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("verify-migration FAIL", res.stdout)
    self.assertIn("parent none != planned", res.stdout)
    self.assertIn("!= planned none", res.stdout)
    # The stage was completed by the pipeline in setUp; the later failure is
    # recorded as the last result so that downstream tooling can see it.
    last = self.ws.read_state()["stages"]["verify-migration"]["last_result"]
    self.assertGreaterEqual(last["failed"], 2)

  def test_json_report_is_written(self):
    report = f"{self.ws.dir}/report.json"
    res = test_support.run_verify(self.env, self.ws, f"--report={report}")
    self.assertEqual(0, res.exit_code)

    with open(report, encoding="utf-8") as handle:
      data = json.load(handle)
    self.assertEqual(0, data["summary"]["failed"])
    self.assertGreater(len(data["checks"]), 10)

  def test_verify_before_taxonomy_reports_failures_without_crashing(self):
    fresh_ws = test_support.Workspace()
    try:
      fresh_env, fresh_lake = fake_gcp.hybrid_lake()
      self.assertEqual(
          0, test_support.preview(fresh_env, fresh_lake, fresh_ws).exit_code
      )
      res = test_support.run_verify(fresh_env, fresh_ws)
      self.assertEqual(1, res.exit_code, res.output)
      self.assertIn("verify-migration FAIL", res.stdout)
      self.assertIn("missing members:", res.stdout)
      self.assertNotIn("Traceback", res.stderr)

      # Direct call fails closed even when an unconditional binding for the
      # same role and member exists on the project.
      fresh_env.project_policies["test-project"] = {
          "version": 3,
          "etag": "e1",
          "bindings": [{
              "role": "roles/bigquery.dataViewer",
              "members": ["user:extra@example.com"],
          }],
      }
      report = verify_migration.VerificationReport()
      state = state_manager.MigrationState.load(fresh_ws.state)
      verify_migration.verify_iam(
          fresh_env.clients().resource_manager,
          {
              "iam_policy_updates": {
                  "bindings": [{
                      "resource": "projects/test-project",
                      "role": "roles/bigquery.dataViewer",
                      "members": ["user:extra@example.com"],
                      "condition": None,
                  }]
              }
          },
          state,
          report,
      )
      self.assertEqual(1, len(report.failures))
      self.assertIn("missing IAM condition", report.failures[0].detail)
    finally:
      fresh_ws.cleanup()

  def test_verify_discovery_rejects_missing_resource_or_wrong_type(self):
    scan_name = next(iter(self.env.data_scans))
    self.env.data_scans[scan_name] = {
        "name": scan_name,
        "type": "DATA_PROFILE",
        "data": {},
    }
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("missing data.resource", res.stdout)
    self.assertIn("DATA_PROFILE != DATA_DISCOVERY", res.stdout)

    self.env.data_scans[scan_name] = {"name": scan_name, "data": {}}
    missing_type_result = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, missing_type_result.exit_code)
    self.assertIn("type missing != DATA_DISCOVERY", missing_type_result.stdout)

  def test_verify_discovery_rejects_non_active_scan_state(self):
    scan_name = next(iter(self.env.data_scans))
    self.env.data_scans[scan_name]["state"] = "CREATING"
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("state 'CREATING' != 'ACTIVE'", res.stdout)

  def test_verify_tag_bindings_does_not_match_empty_namespaced_name(self):
    # Replace existing tag bindings with an unrelated binding that omits
    # tagValueNamespacedName, and omit namespaced_name from state tag_values.
    self.env.tag_bindings = {
        "tagBindings/unrelated": {
            "name": "tagBindings/unrelated",
            "parent": (
                "//bigquery.googleapis.com/projects/test-project/"
                "datasets/orders"
            ),
            "tagValue": "tagValues/999999999",
            "location": "us",
        }
    }
    state = state_manager.MigrationState.load(self.ws.state)
    for key, rec in state.items("tag_values").items():
      updated = dict(rec)
      updated.pop("namespaced_name", None)
      state.record("tag_values", key, updated, save=False)
    state.save()
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("tag binding missing", res.stdout)

  def test_verify_taxonomy_only_warns_about_missing_configs(self):
    res = test_support.run_cli(
        self.env,
        [
            "verify-migration",
            f"--config={self.ws.taxonomy}",
            f"--state-file={self.ws.state}",
        ],
    )
    self.assertEqual(0, res.exit_code, res.output)
    self.assertIn("not verified", res.stderr)

  def test_verify_taxonomy_accepts_project_number_domain_bindings(self):
    for binding in self.env.domain_bindings.values():
      binding["resource"] = (
          "//bigquery.googleapis.com/projects/123456789012/datasets/orders"
      )
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)

  def test_verify_taxonomy_detects_location_mismatch_from_api(self):
    domain_name = "projects/test-project/locations/us/dataDomains/sales-us"
    self.env.data_domains[domain_name][
        "name"
    ] = "projects/test-project/locations/europe-west1/dataDomains/sales-us"
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("location europe-west1 != planned us", res.stdout)

  def test_verify_tag_bindings_rejects_foreign_namespace_and_allows_pnum(self):
    # Foreign-namespace tag with matching key/value short names must fail
    # both when state records tag_values and when state has no tag_values.
    self.env.tag_bindings = {
        "tagBindings/foreign": {
            "name": "tagBindings/foreign",
            "parent": (
                "//bigquery.googleapis.com/projects/test-project/"
                "datasets/orders"
            ),
            "tagValue": "tagValues/999999",
            "tagValueNamespacedName": "other-project/dataplex-lake/sales",
            "location": "us",
        }
    }
    res = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("tag binding missing", res.stdout)

    state = state_manager.MigrationState.load(self.ws.state)
    for key in list(state.items("tag_values")):
      state.forget("tag_values", key, save=False)
    state.save()
    res_no_state_tags = test_support.run_verify(self.env, self.ws)
    self.assertEqual(1, res_no_state_tags.exit_code)
    self.assertIn("tag binding missing", res_no_state_tags.stdout)

    # Numeric project number in tagValueNamespacedName matches project_numbers.
    state.record(
        "tag_values",
        "dataplex-lake/sales",
        {
            "name": "tagValues/1",
            "namespaced_name": "test-project/dataplex-lake/sales",
        },
    )
    report = verify_migration.VerificationReport()
    self.env.tag_bindings = {
        "tagBindings/pnum": {
            "name": "tagBindings/pnum",
            "parent": (
                "//bigquery.googleapis.com/projects/test-project/"
                "datasets/orders"
            ),
            "tagValue": "tagValues/999999",
            "tagValueNamespacedName": "123456789012/dataplex-lake/sales",
            "location": "us",
        }
    }
    verify_migration.verify_tag_bindings(
        self.env.clients().resource_manager,
        {
            "tags": {
                "parent": "projects/test-project",
                "namespace": "test-project",
            },
            "tag_bindings": [{
                "resource": (
                    "//bigquery.googleapis.com/projects/test-project/"
                    "datasets/orders"
                ),
                "location": "us",
                "tags": [{"key": "dataplex-lake", "value": "sales"}],
            }],
        },
        state,
        report,
    )
    self.assertEqual([], report.failures)

  def test_verify_iam_rejects_invalid_fallback_and_uses_partial_state(self):
    state = state_manager.MigrationState.load(self.ws.state)
    # Remove only dataplex-lake/sales from state; keep dataplex-zone/sales__raw.
    state.forget("tag_values", "dataplex-lake/sales")
    report = verify_migration.VerificationReport()
    verify_migration.verify_iam(
        self.env.clients().resource_manager,
        {
            "iam_policy_updates": {
                "bindings": [
                    {
                        "resource": "projects/test-project",
                        "role": "roles/storage.objectViewer",
                        "members": ["group:raw-readers@example.com"],
                        "tag": {
                            "key": "dataplex-zone",
                            "value": "sales__raw",
                        },
                        "condition": {
                            "title": "tampered",
                            "expression": (
                                "resource.matchTag("
                                "'test-project/dataplex-zone', 'wrong')"
                            ),
                        },
                    },
                    {
                        "resource": "projects/test-project",
                        "role": "roles/bigquery.metadataViewer",
                        "members": ["group:lake-viewers@example.com"],
                        "tag": {
                            "key": "dataplex-lake",
                            "value": "sales",
                        },
                        "condition": {
                            "title": "widened",
                            "expression": (
                                "resource.matchTag("
                                "'test-project/dataplex-lake', 'sales') || true"
                            ),
                        },
                    },
                ]
            }
        },
        state,
        report,
    )
    self.assertEqual(2, len(report.checks))
    self.assertTrue(report.checks[0].ok)
    self.assertFalse(report.checks[1].ok)
    self.assertIn("invalid IAM condition expression", report.checks[1].detail)

  def test_verify_without_state_file_resolves_workspace_and_missing_is_ro(self):
    res = test_support.run_cli(
        self.env,
        [
            "verify-migration",
            f"--config={self.ws.taxonomy}",
            f"--discovery-config={self.ws.discovery}",
            f"--access-config={self.ws.access}",
        ],
    )
    self.assertEqual(0, res.exit_code, res.output)
    state = self.ws.read_state()
    self.assertIn("verify-migration", state["completed_stages"])
    self.assertEqual(
        {"taxonomy": True, "discovery": True, "access": True},
        state["stages"]["verify-migration"]["verified_configs"],
    )

    os.remove(self.ws.state)
    before = len(self.env.mutating_calls())
    res_no_state = test_support.run_cli(
        self.env,
        [
            "verify-migration",
            f"--config={self.ws.taxonomy}",
            f"--discovery-config={self.ws.discovery}",
            f"--access-config={self.ws.access}",
        ],
    )
    self.assertEqual(0, res_no_state.exit_code, res_no_state.output)
    self.assertFalse(os.path.exists(self.ws.state))
    self.assertEqual(before, len(self.env.mutating_calls()))

  def test_verify_rejects_mismatched_discovery_or_access_plan(self):
    lake_other = self.env.add_lake("test-project", "us-central1", "other")
    zone_other = self.env.add_zone(lake_other, "raw", "RAW")
    self.env.add_bucket_asset(zone_other, "bkt", "other-bkt", "us-central1")
    with test_support.Workspace() as other_ws:
      self.assertEqual(
          0,
          test_support.preview(self.env, lake_other, other_ws).exit_code,
      )
      for flag in (
          f"--discovery-config={other_ws.discovery}",
          f"--access-config={other_ws.access}",
      ):
        with self.subTest(flag=flag):
          res = test_support.run_cli(
              self.env,
              [
                  "verify-migration",
                  f"--config={self.ws.taxonomy}",
                  f"--state-file={self.ws.state}",
                  flag,
              ],
          )
          self.assertEqual(1, res.exit_code, res.output)
          self.assertIn("other", res.stderr)
          self.assertNotIn("Traceback", res.stderr)

  def test_verify_rejects_symlink_and_unwritable_report(self):
    target_path = f"{self.ws.dir}/real_target.json"
    link_path = f"{self.ws.dir}/report_link.json"
    os.symlink(target_path, link_path)
    res_link = test_support.run_verify(
        self.env, self.ws, f"--report={link_path}"
    )
    self.assertEqual(1, res_link.exit_code, res_link.output)
    self.assertIn("symlink", res_link.stderr)
    self.assertFalse(os.path.exists(target_path))

    missing_dir_report = f"{self.ws.dir}/missing_dir/report.json"
    res_err = test_support.run_verify(
        self.env, self.ws, f"--report={missing_dir_report}"
    )
    self.assertEqual(1, res_err.exit_code, res_err.output)
    self.assertIn("failed to write verification report", res_err.stderr)
    self.assertNotIn("Traceback", res_err.stderr)


if __name__ == "__main__":
  unittest.main()
