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
"""Resilience tests: interruption, resumption, state preservation, retries.

Models the real-world workloads from the test plan: the 73.2% hybrid lake,
a multi-zone enterprise topology, and an interrupted ``run-gcs-migration`` that
is resumed without data loss.
"""

from __future__ import annotations

import unittest

import config
import fake_gcp
import test_support


def _enterprise_lake() -> tuple[fake_gcp.FakeGcp, str]:
  """3 zones, 12 assets (6 buckets + 6 datasets), 4 principal roles."""
  env = fake_gcp.FakeGcp()
  lake = env.add_lake(
      "test-project", "us-central1", "enterprise", display_name="Enterprise"
  )
  zones = {
      zone_id: env.add_zone(
          lake, zone_id, "RAW" if zone_id == "raw" else "CURATED"
      )
      for zone_id in ("raw", "curated", "analytics")
  }
  for zone_id, zone_name in zones.items():
    for i in range(2):
      env.add_bucket_asset(
          zone_name,
          f"{zone_id}-bucket-{i}",
          f"ent-{zone_id}-bucket-{i}",
          "US-CENTRAL1",
      )
      env.add_dataset_asset(
          zone_name, f"{zone_id}-ds-{i}", f"{zone_id}_ds_{i}", "us-central1"
      )
  env.set_iam(
      lake,
      [{"role": "roles/dataplex.viewer", "members": ["group:all@example.com"]}],
  )
  env.set_iam(
      zones["raw"],
      [{
          "role": "roles/dataplex.dataReader",
          "members": ["group:eng@example.com"],
      }],
  )
  env.set_iam(
      zones["curated"],
      [{
          "role": "roles/dataplex.dataWriter",
          "members": ["group:etl@example.com"],
      }],
  )
  env.set_iam(
      zones["analytics"],
      [{
          "role": "roles/dataplex.dataOwner",
          "members": ["user:lead@example.com"],
      }],
  )
  return env, lake


class HybridLakeWorkloadTest(unittest.TestCase):
  """Scenario 1: the 73.2% commercial customer hybrid lake."""

  def test_full_pipeline_on_hybrid_lake(self):
    ws = test_support.Workspace()
    self.addCleanup(ws.cleanup)
    env, lake = fake_gcp.hybrid_lake()
    results = test_support.full_pipeline(env, lake, ws)
    test_support.assert_all_ok(self, results)
    state = ws.read_state()
    self.assertEqual(list(config.STAGES), state["completed_stages"])
    domains = state["lakes"]["sales"]["domains"]
    self.assertEqual({"sales-us", "sales-us-central1"}, set(domains))
    self.assertEqual(
        ["projects/test-project/datasets/orders"],
        domains["sales-us"]["assets"],
    )
    self.assertEqual(
        ["projects/test-project/buckets/test-project-raw-bucket"],
        domains["sales-us-central1"]["assets"],
    )
    self.assertEqual(0o600, ws.state_mode())


class EnterpriseWorkloadTest(unittest.TestCase):
  """Scenario 2: multi-zone, multi-asset enterprise topology."""

  def test_three_zones_twelve_assets_four_roles(self):
    ws = test_support.Workspace()
    self.addCleanup(ws.cleanup)
    env, lake = _enterprise_lake()
    results = test_support.full_pipeline(env, lake, ws)
    test_support.assert_all_ok(self, results)
    taxonomy = ws.read_yaml(ws.taxonomy)
    self.assertEqual(1, len(taxonomy["data_domains"]))
    subs = taxonomy["data_domains"][0]["subdomains"]
    self.assertEqual(
        {"enterprise-raw", "enterprise-curated", "enterprise-analytics"},
        {sub["id"] for sub in subs},
    )
    self.assertEqual(6, sum(len(sub["bindings"]) for sub in subs))
    self.assertEqual(6, sum(len(sub["pending_bindings"]) for sub in subs))
    self.assertEqual(6, len(env.domain_bindings))
    self.assertEqual(6, len(env.data_scans))
    self.assertEqual(24, len(env.tag_bindings))  # 12 assets x 2 tags
    roles = sorted(
        binding["role"]
        for binding in env.project_policies["test-project"]["bindings"]
    )
    self.assertEqual(
        [
            "roles/bigquery.dataEditor",
            "roles/bigquery.dataOwner",
            "roles/bigquery.dataViewer",
            "roles/bigquery.metadataViewer",
            "roles/storage.objectAdmin",
            "roles/storage.objectUser",
            "roles/storage.objectViewer",
        ],
        roles,
    )
    self.assertIn("verify-migration PASS", results[-1].stdout)


class InterruptedLifecycleTest(unittest.TestCase):
  """Scenario 3: interruption during run-gcs-migration and safe recovery."""

  def setUp(self):
    super().setUp()
    self.ws = test_support.Workspace()
    self.addCleanup(self.ws.cleanup)
    self.env, self.lake = _enterprise_lake()
    test_support.assert_all_ok(
        self,
        [
            test_support.preview(self.env, self.lake, self.ws),
            test_support.run_taxonomy(self.env, self.ws),
        ],
    )

  def test_resume_after_persistent_failure_mid_stage(self):
    # The first data scan creation keeps failing with an internal error that
    # exhausts the retry budget -> the stage aborts.
    failure = self.env.fail(
        r"/dataScans$",
        fake_gcp.error_response(500, "boom"),
        method="POST",
        times=None,
    )
    res = test_support.run_gcs(self.env, self.ws, "--max-workers=1")
    self.assertEqual(1, res.exit_code)
    state = self.ws.read_state()
    self.assertEqual(["preview", "run-taxonomy"], state["completed_stages"])
    created_before = len(state["resources"]["data_scans"])
    self.assertEqual(0, created_before)  # first POST already failed
    failure.times = 0  # heal
    res = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(6, len(self.env.data_scans))
    state = self.ws.read_state()
    self.assertIn("run-gcs-migration", state["completed_stages"])
    self.assertEqual(6, len(state["resources"]["data_scans"]))

  def test_partial_progress_is_kept_and_not_duplicated(self):
    # Fail only the 4th create: three scans exist when the stage aborts.
    self.env.fail(
        r"/dataScans$",
        fake_gcp.permission_error("dataplex.datascans.create"),
        method="POST",
        times=None,
    )
    # allow the first three creates through by consuming the failure lazily
    failure = self.env.failures[-1]
    original = failure.matcher
    posts = 0

    def matcher(method: str, url: str) -> bool:
      nonlocal posts
      if original(method, url):
        posts += 1
        return posts > 3
      return False

    failure.matcher = matcher
    res = test_support.run_gcs(self.env, self.ws, "--max-workers=1")
    self.assertEqual(1, res.exit_code)
    self.assertEqual(3, len(self.env.data_scans))
    self.assertEqual(3, len(self.ws.read_state()["resources"]["data_scans"]))
    self.assertIn("roles/dataplex.admin", res.stderr)
    failure.times = 0
    before = len(self.env.calls_matching(r"/dataScans$", method="POST"))
    res = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(6, len(self.env.data_scans))
    after = len(self.env.calls_matching(r"/dataScans$", method="POST"))
    self.assertEqual(3, after - before)  # only the remaining three were created
    self.assertIn("skipped=3", res.stdout)
    # the rest of the pipeline proceeds without manual intervention
    test_support.assert_all_ok(
        self,
        [
            test_support.run_access(self.env, self.ws),
            test_support.run_verify(self.env, self.ws),
        ],
    )
    self.assertEqual(
        list(config.STAGES), self.ws.read_state()["completed_stages"]
    )

  def test_transient_network_errors_are_absorbed(self):
    self.env.fail_transport(r"/dataScans$", times=2)
    res = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(6, len(self.env.data_scans))

  def test_sequential_stages_never_wipe_earlier_state(self):
    snapshots = []
    for runner in (
        test_support.run_gcs,
        test_support.run_access,
        test_support.run_verify,
    ):
      res = runner(self.env, self.ws)
      self.assertEqual(0, res.exit_code, res.output)
      snapshots.append(self.ws.read_state())
    for earlier, later in zip(snapshots, snapshots[1:]):
      for kind, entries in earlier["resources"].items():
        for key in entries:
          self.assertIn(key, later["resources"][kind])
      self.assertTrue(
          set(earlier["completed_stages"]).issubset(
              set(later["completed_stages"])
          )
      )
      self.assertEqual(earlier["project_id"], later["project_id"])
      self.assertEqual(earlier["version"], later["version"])
      self.assertEqual(earlier["created_at"], later["created_at"])


if __name__ == "__main__":
  unittest.main()
