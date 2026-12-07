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
"""Tests for run-taxonomy and run-gcs-migration stages."""

from __future__ import annotations

import datetime
import json
import os
import time
import unittest
from unittest import mock

import config
import errors
import fake_gcp
import gcp_api
import gcs_migration
import stage_common
import state_manager
import taxonomy
import test_support


class TaxonomyStageTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.ws = test_support.Workspace()
    self.env, self.lake = fake_gcp.hybrid_lake()
    res = test_support.preview(self.env, self.lake, self.ws)
    self.assertEqual(0, res.exit_code, res.output)

  def tearDown(self):
    self.ws.cleanup()
    super().tearDown()

  def test_creates_tags_domains_subdomains_and_bindings(self):
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(
        {"dataplex-lake", "dataplex-zone"},
        {item["shortName"] for item in self.env.tag_keys.values()},
    )
    self.assertEqual(
        {"sales", "sales__raw", "sales__curated"},
        {item["shortName"] for item in self.env.tag_values.values()},
    )
    self.assertEqual(
        {
            "projects/test-project/locations/us/dataDomains/sales-us",
            "projects/test-project/locations/us/dataDomains/sales-curated",
            (
                "projects/test-project/locations/us-central1/dataDomains/"
                "sales-us-central1"
            ),
            "projects/test-project/locations/us-central1/dataDomains/sales-raw",
        },
        set(self.env.data_domains),
    )
    sub = self.env.data_domains[
        "projects/test-project/locations/us/dataDomains/sales-curated"
    ]
    # the API canonicalises the parent to the project-number form
    self.assertEqual(
        "projects/123456789012/locations/us/dataDomains/sales-us",
        sub["parentDataDomain"],
    )
    identity = sub["contacts"]["identities"][0]
    self.assertEqual(
        {
            "contactName": "owner",
            "contactRole": "owner",
            "contactId": "owner@example.com",
        },
        identity,
    )
    self.assertEqual("curated", sub["labels"][config.LABEL_ZONE_TYPE])
    bindings = list(self.env.domain_bindings.values())
    self.assertEqual(1, len(bindings))
    self.assertEqual(
        "//bigquery.googleapis.com/projects/test-project/datasets/orders",
        bindings[0]["resource"],
    )
    # the subdomain identity was authorised on the dataset before binding
    access = self.env.datasets[("test-project", "orders")]["access"]
    self.assertEqual(1, len(access))
    self.assertEqual("OWNER", access[0]["role"])  # BigQuery's legacy spelling
    self.assertEqual(
        "principal://dataplex.googleapis.com/projects/123456789012/name/"
        "locations/us/dataDomains/sales-curated",
        access[0]["iamMember"],
    )
    state = self.ws.read_state()
    self.assertEqual(["preview", "run-taxonomy"], state["completed_stages"])
    self.assertEqual(2, len(state["resources"]["data_domains"]))
    self.assertEqual(2, len(state["resources"]["subdomains"]))
    self.assertEqual(1, len(state["resources"]["domain_bindings"]))
    self.assertEqual(1, len(state["resources"]["identity_grants"]))
    self.assertEqual("123456789012", state["project_numbers"]["test-project"])
    self.assertIn("created=10", res.stdout)

  def test_rerun_is_idempotent_without_duplicate_mutations(self):
    test_support.run_taxonomy(self.env, self.ws)
    before = len(self.env.mutating_calls())
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(before, len(self.env.mutating_calls()))
    self.assertIn("created=0", res.stdout)
    self.assertIn("skipped=10", res.stdout)
    self.assertEqual(4, len(self.env.data_domains))

  def test_pre_existing_resources_are_adopted_when_state_is_lost(self):
    test_support.run_taxonomy(self.env, self.ws)
    state = self.ws.read_state()
    state["resources"] = {kind: {} for kind in state["resources"]}
    state["completed_stages"] = ["preview"]

    with open(self.ws.state, "w", encoding="utf-8") as handle:
      json.dump(state, handle)
    before = len(self.env.mutating_calls())
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(before, len(self.env.mutating_calls()))
    self.assertIn("adopted=10", res.stdout)
    adopted = self.ws.read_state()["resources"]
    self.assertTrue(
        all(entry["adopted"] for entry in adopted["data_domains"].values())
    )
    domain_entry = adopted["data_domains"][
        "projects/test-project/locations/us/dataDomains/sales-us"
    ]
    self.assertIsNone(domain_entry["source"])
    self.assertIsNone(domain_entry["parent"])
    subdomain_entry = adopted["subdomains"][
        "projects/test-project/locations/us/dataDomains/sales-curated"
    ]
    self.assertTrue(subdomain_entry["adopted"])
    self.assertEqual(
        "projects/test-project/locations/us-central1/lakes/sales/zones/curated",
        subdomain_entry["source"],
    )
    binding_key = (
        "projects/test-project/locations/us/dataDomains/sales-curated|"
        "//bigquery.googleapis.com/projects/test-project/datasets/orders"
    )
    binding_entry = adopted["domain_bindings"][binding_key]
    self.assertTrue(binding_entry["adopted"])
    self.assertEqual(
        "projects/test-project/locations/us-central1/lakes/sales/"
        "zones/curated/assets/orders",
        binding_entry["source_asset"],
    )

  def test_409_race_is_adopted(self):
    # Simulate another operator creating the first domain between our GET and
    # POST: the existence check returns 404 once, the create then returns 409
    # (the fake already holds the resource) and the tool must adopt it.
    name = "projects/test-project/locations/us/dataDomains/sales-us"
    self.env.data_domains[name] = {
        "name": name,
        "contacts": {"owners": [{"email": "x@example.com"}]},
    }
    self.env.fail(
        r"/dataDomains/sales-us$",
        fake_gcp.error_response(404, "not found", "NOT_FOUND"),
        method="GET",
        times=1,
    )
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertIn("adopted=1", res.stdout)
    self.assertTrue(
        self.ws.read_state()["resources"]["data_domains"][name]["adopted"]
    )

  def test_dry_run_mutates_nothing_and_does_not_advance_state(self):
    with open(self.ws.state, "rb") as handle:
      state_before = handle.read()
    res = test_support.run_taxonomy(self.env, self.ws, "--dry-run")
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual([], self.env.mutating_calls())
    self.assertEqual({}, self.env.data_domains)
    # The state file is left byte-for-byte untouched (no adopted resources,
    # no cached project number, no stage progress).
    with open(self.ws.state, "rb") as handle:
      self.assertEqual(state_before, handle.read())
    self.assertEqual(["preview"], self.ws.read_state()["completed_stages"])
    self.assertIn("dry run", res.stdout)
    self.assertIn("planned=", res.stdout)
    self.assertIn("[dry-run] would grant", res.stdout)

  def test_dry_run_without_state_file_does_not_create_one(self):
    os.remove(self.ws.state)
    res = test_support.run_taxonomy(self.env, self.ws, "--dry-run")
    self.assertEqual(0, res.exit_code, res.output)
    self.assertFalse(os.path.exists(self.ws.state))
    self.assertEqual([], self.env.mutating_calls())
    self.assertIn("in-memory state", res.stderr)

  def test_dry_run_when_subdomain_already_exists_adopts_existing_bindings(self):
    test_support.run_taxonomy(self.env, self.ws)
    os.remove(self.ws.state)
    res = test_support.run_taxonomy(self.env, self.ws, "--dry-run")
    self.assertEqual(0, res.exit_code, res.output)
    self.assertFalse(os.path.exists(self.ws.state))
    self.assertIn("adopted=10", res.stdout)
    self.assertIn("planned=0", res.stdout)

  def test_existing_top_level_domain_is_not_adopted_as_subdomain(self):
    # A top-level domain already carries the planned subdomain id. Adopting it
    # would silently flatten the hierarchy, so the stage must stop and the
    # resource must not be recorded as a subdomain.
    name = "projects/test-project/locations/us/dataDomains/sales-curated"
    self.env.data_domains[name] = {"name": name, "displayName": "curated"}
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, res.exit_code, res.output)
    self.assertIn(
        "already exists with parent none (top-level domain)", res.stderr
    )
    self.assertIn(
        "expected projects/test-project/locations/us/dataDomains/sales-us",
        res.stderr,
    )
    self.assertNotIn("Traceback", res.stderr)
    state = self.ws.read_state()
    self.assertNotIn(name, state["resources"]["subdomains"])
    self.assertNotIn("run-taxonomy", state["completed_stages"])

  def test_binding_id_taken_by_another_resource_is_an_error(self):
    taxonomy_plan = self.ws.read_yaml(self.ws.taxonomy)
    us_domain = next(
        domain
        for domain in taxonomy_plan["data_domains"]
        if domain["location"] == "us"
    )
    sub = us_domain["subdomains"][0]
    binding = sub["bindings"][0]
    taken = f"{sub['name']}/bindings/{binding['id']}"
    self.env.domain_bindings[taken] = {
        "name": taken,
        "resource": (
            "//bigquery.googleapis.com/projects/test-project/datasets/other"
        ),
    }
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, res.exit_code, res.output)
    self.assertIn("bound to a different resource", res.stderr)
    self.assertIn("rename the binding id", res.stderr)
    self.assertNotIn("Traceback", res.stderr)
    # The planned resource is not bound, so no success is recorded for it.
    recorded = self.ws.read_state()["resources"]["domain_bindings"]
    self.assertNotIn(f"{sub['name']}|{binding['resource']}", recorded)
    self.assertEqual([taken], list(self.env.domain_bindings))

  def test_cross_location_binding_is_rejected_by_api_with_hint(self):
    # Tamper: move the US dataset binding into the us-central1 subdomain.
    taxonomy_plan = self.ws.read_yaml(self.ws.taxonomy)
    us_domain = next(
        domain
        for domain in taxonomy_plan["data_domains"]
        if domain["location"] == "us"
    )
    c1_domain = next(
        domain
        for domain in taxonomy_plan["data_domains"]
        if domain["location"] == "us-central1"
    )
    binding = us_domain["subdomains"][0]["bindings"].pop()
    c1_domain["subdomains"][0]["bindings"].append(binding)
    self.ws.write_yaml(self.ws.taxonomy, taxonomy_plan)
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("does not match data domain location", res.stderr)
    self.assertIn("Location(domain) == Location(resource)", res.stderr)
    self.assertIn("--multi-region-handling=split", res.stderr)
    self.assertIn(
        "not already bound to another Data Domain in this location across the"
        " organization",
        res.stderr,
    )
    self.assertNotIn("Traceback", res.stderr)
    # domains created before the failure are persisted for resumption
    self.assertGreaterEqual(
        len(self.ws.read_state()["resources"]["data_domains"]), 1
    )
    self.assertNotIn("run-taxonomy", self.ws.read_state()["completed_stages"])

  def test_existing_binding_with_project_number_is_adopted(self):
    test_support.run_taxonomy(self.env, self.ws)
    state = self.ws.read_state()
    state["resources"]["domain_bindings"] = {}
    state["completed_stages"] = ["preview"]
    with open(self.ws.state, "w", encoding="utf-8") as handle:
      json.dump(state, handle)

    # Simulate the API returning a project number in the bound resource name.
    for binding_obj in self.env.domain_bindings.values():
      binding_obj["resource"] = (
          "//bigquery.googleapis.com/projects/123456789012/datasets/orders"
      )
    before = len(self.env.mutating_calls())
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(before, len(self.env.mutating_calls()))
    self.assertIn("adopted=1", res.stdout)
    binding_key = (
        "projects/test-project/locations/us/dataDomains/sales-curated|"
        "//bigquery.googleapis.com/projects/test-project/datasets/orders"
    )
    self.assertTrue(
        self.ws.read_state()["resources"]["domain_bindings"][binding_key][
            "adopted"
        ]
    )

    # Also verify the 409 AlreadyExistsError fallback matches project numbers.
    state = self.ws.read_state()
    state["resources"]["domain_bindings"] = {}
    state["completed_stages"] = ["preview"]
    with open(self.ws.state, "w", encoding="utf-8") as handle:
      json.dump(state, handle)
    self.env.fail(
        r"/dataDomains/sales-curated/bindings$",
        gcp_api.HttpResponse(
            status=200, body={"dataDomainBindings": []}, text="{}"
        ),
        method="GET",
        times=1,
    )
    self.env.fail(
        r"/dataDomains/sales-curated/bindings$",
        fake_gcp.error_response(409, "already exists", "ALREADY_EXISTS"),
        method="POST",
        times=1,
    )
    res_race = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res_race.exit_code, res_race.output)
    self.assertTrue(
        self.ws.read_state()["resources"]["domain_bindings"][binding_key][
            "adopted"
        ]
    )

  def test_subdomain_under_wrong_parent_is_rejected_before_mutation(self):
    taxonomy_plan = self.ws.read_yaml(self.ws.taxonomy)
    taxonomy_plan["data_domains"][0]["subdomains"][0][
        "parent"
    ] = "projects/x/locations/us/dataDomains/other"
    self.ws.write_yaml(self.ws.taxonomy, taxonomy_plan)
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("declares parent", res.stderr)

  def test_wrong_config_kind_is_rejected(self):
    res = test_support.run_cli(
        self.env,
        [
            "run-taxonomy",
            f"--config={self.ws.discovery}",
            f"--state-file={self.ws.state}",
        ],
    )
    self.assertEqual(1, res.exit_code)
    self.assertIn("has kind", res.stderr)

  def test_permission_denied_surfaces_remediation(self):
    self.env.fail(
        r"/tagKeys$",
        fake_gcp.permission_error("resourcemanager.tagKeys.create"),
        method="POST",
    )
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("resourcemanager.tagKeys.create", res.stderr)
    self.assertIn("roles/resourcemanager.tagAdmin", res.stderr)

  def test_vpc_sc_violation_fails_fast(self):
    self.env.fail(
        r"/dataDomains$", fake_gcp.vpc_sc_error(), method="POST", times=None
    )
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("VPC Service Controls perimeter", res.stderr)
    self.assertIn("SEC-02", res.stderr)
    posts = self.env.calls_matching(r"/dataDomains$", method="POST")
    self.assertEqual(1, len(posts))  # no retries, no further domains attempted

  def test_state_project_mismatch_is_rejected(self):
    other_ws = test_support.Workspace()
    try:
      env2, lake2 = fake_gcp.single_region_lake(project="other-proj-1")
      test_support.preview(env2, lake2, other_ws)
      res = test_support.run_cli(
          self.env,
          [
              "run-taxonomy",
              f"--config={self.ws.taxonomy}",
              f"--state-file={other_ws.state}",
          ],
      )
      self.assertEqual(1, res.exit_code)
      self.assertIn("belongs to project", res.stderr)
    finally:
      other_ws.cleanup()

  def test_run_taxonomy_defaults_state_file_next_to_config(self):
    res = test_support.run_cli(
        self.env,
        ["run-taxonomy", f"--config={self.ws.taxonomy}"],
    )
    self.assertEqual(0, res.exit_code, res.output)
    state = self.ws.read_state()
    self.assertIn("run-taxonomy", state["completed_stages"])
    self.assertEqual(1, len(self.env.domain_bindings))

  def test_max_workers_less_than_one_is_usage_error(self):
    res = test_support.run_taxonomy(self.env, self.ws, "--max-workers=0")
    self.assertEqual(2, res.exit_code, res.output)
    self.assertIn("--max-workers must be >= 1", res.stderr)

  def test_cached_parent_mismatch_is_not_blindly_skipped(self):
    state = state_manager.MigrationState.load(self.ws.state)
    clients = self.env.clients()
    report = stage_common.StageReport(config.STAGE_TAXONOMY)

    # Cached tag key under an old parent must not satisfy a new parent.
    state.record(
        "tag_keys",
        "dataplex-lake",
        {
            "name": "tagKeys/old-key",
            "short_name": "dataplex-lake",
            "parent": "projects/test-project",
            "namespaced_name": "test-project/dataplex-lake",
            "adopted": False,
        },
    )
    new_key = taxonomy.ensure_tag_key(
        clients.resource_manager,
        state,
        "organizations/999",
        {"short_name": "dataplex-lake", "description": "lake tag"},
        report,
        dry_run=False,
    )
    self.assertIsNotNone(new_key)
    assert new_key is not None
    self.assertEqual("organizations/999", new_key["parent"])
    self.assertNotEqual("tagKeys/old-key", new_key["name"])

    # Cached tag value under an old tag key must not satisfy a new tag key.
    state.record(
        "tag_values",
        taxonomy.tag_value_key("dataplex-lake", "sales"),
        {
            "name": "tagValues/old-val",
            "short_name": "sales",
            "tag_key": "tagKeys/old-key",
            "key_short_name": "dataplex-lake",
            "namespaced_name": "test-project/dataplex-lake/sales",
            "adopted": False,
        },
    )
    new_val = taxonomy.ensure_tag_value(
        clients.resource_manager,
        state,
        new_key,
        {"short_name": "sales", "description": "sales"},
        report,
        dry_run=False,
    )
    self.assertIsNotNone(new_val)
    assert new_val is not None
    self.assertEqual(new_key["name"], new_val["tag_key"])
    self.assertNotEqual("tagValues/old-val", new_val["name"])

    # Cached subdomain under one parent must re-check when parent changes.
    sub_name = "projects/test-project/locations/us/dataDomains/sales-curated"
    self.env.data_domains[
        "projects/test-project/locations/us/dataDomains/sales-us"
    ] = {"name": "projects/test-project/locations/us/dataDomains/sales-us"}
    self.env.data_domains[sub_name] = {
        "name": sub_name,
        "parentDataDomain": (
            "projects/123456789012/locations/us/dataDomains/sales-us"
        ),
    }
    state.record(
        "subdomains",
        sub_name,
        {
            "name": sub_name,
            "location": "us",
            "adopted": True,
            "parent": "projects/test-project/locations/us/dataDomains/sales-us",
        },
    )
    with self.assertRaisesRegex(errors.InvalidArgumentError, "already exists"):
      taxonomy.ensure_data_domain(
          clients.dataplex,
          state,
          {"id": "sales-curated", "name": sub_name, "location": "us"},
          "subdomains",
          report,
          dry_run=False,
          parent_domain=(
              "projects/test-project/locations/us/dataDomains/other-parent"
          ),
      )

  def test_multi_project_same_dataset_name_does_not_falsely_adopt(self):
    with test_support.Workspace() as ws:
      env = fake_gcp.FakeGcp("test-project", "123456789012")
      env.add_project("proj-a", "111111111111")
      env.add_project("proj-b", "222222222222")
      lake = env.add_lake("proj-a", "us-central1", "sales")
      zone = env.add_zone(lake, "curated", "CURATED")
      env.add_dataset_asset(zone, "events-a", "events", "US", project="proj-a")
      env.add_dataset_asset(zone, "events-b", "events", "US", project="proj-b")
      res_preview = test_support.preview(
          env,
          lake,
          ws,
          "--target-project=test-project",
          "--org-id=999888777",
      )
      self.assertEqual(0, res_preview.exit_code, res_preview.output)

      # Pre-create the domain, subdomain, and ONLY proj-a's binding using
      # Dataplex's canonical project-number resource form.
      domain_name = "projects/test-project/locations/us/dataDomains/sales"
      sub_name = "projects/test-project/locations/us/dataDomains/sales-curated"
      env.data_domains[domain_name] = {"name": domain_name}
      env.data_domains[sub_name] = {
          "name": sub_name,
          "parentDataDomain": (
              "projects/123456789012/locations/us/dataDomains/sales"
          ),
      }
      existing_binding_name = f"{sub_name}/bindings/b-a"
      env.domain_bindings[existing_binding_name] = {
          "name": existing_binding_name,
          "resource": (
              "//bigquery.googleapis.com/projects/111111111111/datasets/events"
          ),
      }

      res = test_support.run_taxonomy(env, ws)
      self.assertEqual(0, res.exit_code, res.output)
      state = ws.read_state()
      self.assertEqual("111111111111", state["project_numbers"]["proj-a"])
      self.assertEqual("222222222222", state["project_numbers"]["proj-b"])
      self.assertEqual(2, len(env.domain_bindings))
      self.assertEqual(2, len(state["resources"]["domain_bindings"]))
      key_a = (
          f"{sub_name}|//bigquery.googleapis.com/projects/proj-a/"
          "datasets/events"
      )
      key_b = (
          f"{sub_name}|//bigquery.googleapis.com/projects/proj-b/"
          "datasets/events"
      )
      self.assertTrue(state["resources"]["domain_bindings"][key_a]["adopted"])
      self.assertFalse(state["resources"]["domain_bindings"][key_b]["adopted"])


class DomainIdentityGrantTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.ws = test_support.Workspace()
    self.env, self.lake = fake_gcp.hybrid_lake()
    self.assertEqual(
        0, test_support.preview(self.env, self.lake, self.ws).exit_code
    )

  def tearDown(self):
    self.ws.cleanup()
    super().tearDown()

  def test_binding_fails_without_identity_grant(self):
    # Sanity-check the fake: bindings require the domain identity grant.
    self.env.require_domain_identity_grant = True

    with mock.patch.object(
        taxonomy, "authorize_domain_identity", autospec=True, return_value=False
    ):
      res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("data domain identity cannot access", res.stderr)

  def test_grant_is_idempotent_and_recorded(self):
    self.assertEqual(0, test_support.run_taxonomy(self.env, self.ws).exit_code)
    patches = len(self.env.calls_matching(r"/datasets/orders$", method="PATCH"))
    self.assertEqual(1, patches)
    # wipe the state ledger: the existing grant must be adopted, not re-applied

    state = self.ws.read_state()
    state["resources"]["identity_grants"] = {}
    state["resources"]["domain_bindings"] = {}
    self.env.domain_bindings.clear()
    with open(self.ws.state, "w", encoding="utf-8") as handle:
      json.dump(state, handle)
    self.assertEqual(0, test_support.run_taxonomy(self.env, self.ws).exit_code)
    self.assertEqual(
        1, len(self.env.calls_matching(r"/datasets/orders$", method="PATCH"))
    )
    grants = self.ws.read_state()["resources"]["identity_grants"]
    self.assertEqual(1, len(grants))
    self.assertTrue(list(grants.values())[0]["adopted"])
    self.assertEqual(
        1, len(self.env.datasets[("test-project", "orders")]["access"])
    )

  def test_iam_propagation_403_is_retried_but_vpc_sc_is_not(self):
    self.env.fail(
        r"/bindings$",
        fake_gcp.permission_error("dataplex.dataDomainBindings.create"),
        method="POST",
        times=2,
    )
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(
        3, len(self.env.calls_matching(r"/bindings$", method="POST"))
    )
    self.assertEqual(1, len(self.env.domain_bindings))

    with test_support.Workspace() as ws_vpc:
      env_vpc, lake_vpc = fake_gcp.hybrid_lake()
      self.assertEqual(
          0, test_support.preview(env_vpc, lake_vpc, ws_vpc).exit_code
      )
      env_vpc.fail(
          r"/bindings$", fake_gcp.vpc_sc_error(), method="POST", times=None
      )
      res_vpc = test_support.run_taxonomy(env_vpc, ws_vpc)
      self.assertEqual(1, res_vpc.exit_code, res_vpc.output)
      self.assertIn("VPC Service Controls perimeter", res_vpc.stderr)
      self.assertEqual(
          1, len(env_vpc.calls_matching(r"/bindings$", method="POST"))
      )
      self.assertEqual({}, env_vpc.domain_bindings)

  def test_partial_propagation_failed_precondition_is_retried(self):
    self.env.fail(
        r"/bindings$",
        fake_gcp.error_response(
            400,
            "Data Domain has admin permission but not read permission on the "
            "resource",
            "FAILED_PRECONDITION",
        ),
        method="POST",
        times=1,
    )
    self.env.fail(
        r"/bindings$",
        gcp_api.HttpResponse(
            status=200,
            body={
                "name": "projects/test-project/locations/us/operations/op-fp",
                "done": True,
                "error": {
                    "code": 9,
                    "message": (
                        "Data Domain has write permission but not read "
                        "permission on the resource"
                    ),
                },
            },
            text="{}",
        ),
        method="POST",
        times=1,
    )
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(
        3, len(self.env.calls_matching(r"/bindings$", method="POST"))
    )
    self.assertEqual(1, len(self.env.domain_bindings))

    # Non-permission FAILED_PRECONDITION must fail fast without retrying.
    with test_support.Workspace() as ws_perm:
      env_perm, lake_perm = fake_gcp.hybrid_lake()
      self.assertEqual(
          0, test_support.preview(env_perm, lake_perm, ws_perm).exit_code
      )
      env_perm.fail(
          r"/bindings$",
          fake_gcp.error_response(
              400, "Data domain is being deleted", "FAILED_PRECONDITION"
          ),
          method="POST",
          times=None,
      )
      res_perm = test_support.run_taxonomy(env_perm, ws_perm)
      self.assertEqual(1, res_perm.exit_code)
      self.assertEqual(
          1, len(env_perm.calls_matching(r"/bindings$", method="POST"))
      )
      self.assertIn("Data domain is being deleted", res_perm.stderr)

  def test_resumed_run_within_propagation_window_retries_binding(self):
    # Interrupt after Pass 1 completes and records identity_grants.
    self.env.fail(
        r"/bindings$",
        fake_gcp.error_response(400, "temporary error", "INVALID_ARGUMENT"),
        method="POST",
        times=1,
    )
    first = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, first.exit_code)
    grants = self.ws.read_state()["resources"]["identity_grants"]
    self.assertEqual(1, len(grants))
    grant_entry = list(grants.values())[0]
    self.assertFalse(grant_entry["adopted"])
    self.assertIn("granted_at", grant_entry)

    # Resuming immediately inside the 420s window must still retry 403s.
    self.env.fail(
        r"/bindings$",
        fake_gcp.permission_error("dataplex.dataDomainBindings.create"),
        method="POST",
        times=2,
    )
    resumed = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, resumed.exit_code, resumed.output)
    self.assertEqual(
        4, len(self.env.calls_matching(r"/bindings$", method="POST"))
    )
    self.assertEqual(1, len(self.env.domain_bindings))

    # Verify recorded_at ISO fallback works when granted_at is omitted, and
    # expired grants (> 420s) do not retry.
    state_data = self.ws.read_state()
    state_data["resources"]["domain_bindings"] = {}
    state_data["completed_stages"] = ["preview"]
    self.env.domain_bindings.clear()
    grant_key = next(iter(state_data["resources"]["identity_grants"]))
    state_data["resources"]["identity_grants"][grant_key].pop(
        "granted_at", None
    )
    state_data["resources"]["identity_grants"][grant_key]["recorded_at"] = (
        datetime.datetime.now(datetime.timezone.utc).isoformat(
            timespec="seconds"
        )
    )
    with open(self.ws.state, "w", encoding="utf-8") as handle:
      json.dump(state_data, handle)
    self.env.fail(
        r"/bindings$",
        fake_gcp.permission_error("dataplex.dataDomainBindings.create"),
        method="POST",
        times=1,
    )
    res_fallback = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res_fallback.exit_code, res_fallback.output)

    state_data = self.ws.read_state()
    state_data["resources"]["domain_bindings"] = {}
    state_data["completed_stages"] = ["preview"]
    self.env.domain_bindings.clear()
    expired = time.time() - (
        config.IAM_PROPAGATION_ATTEMPTS * config.IAM_PROPAGATION_DELAY_SECONDS
        + 60
    )
    state_data["resources"]["identity_grants"][grant_key][
        "granted_at"
    ] = expired
    with open(self.ws.state, "w", encoding="utf-8") as handle:
      json.dump(state_data, handle)
    before_posts = len(self.env.calls_matching(r"/bindings$", method="POST"))
    self.env.fail(
        r"/bindings$",
        fake_gcp.permission_error("dataplex.dataDomainBindings.create"),
        method="POST",
        times=1,
    )
    res_expired = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, res_expired.exit_code)
    self.assertEqual(
        before_posts + 1,
        len(self.env.calls_matching(r"/bindings$", method="POST")),
    )

  def test_dataset_and_bucket_etag_conflict_retries(self):
    self.env.fail(
        r"/datasets/orders$",
        fake_gcp.error_response(
            412,
            "Precondition check failed: dataset etag mismatch",
            "FAILED_PRECONDITION",
        ),
        method="PATCH",
        times=2,
    )
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    self.assertEqual(
        3, len(self.env.calls_matching(r"/datasets/orders$", method="PATCH"))
    )
    self.assertEqual(1, len(self.env.domain_bindings))

    state = state_manager.MigrationState.load(self.ws.state)
    report = stage_common.StageReport("x")
    self.env.fail(
        r"/storage/v1/b/test-project-raw-bucket/iam$",
        fake_gcp.error_response(
            412,
            "Precondition check failed: bucket IAM policy etag mismatch",
            "FAILED_PRECONDITION",
        ),
        method="PUT",
        times=2,
    )
    granted = taxonomy.authorize_domain_identity(
        self.env.clients(),
        state,
        "projects/test-project/locations/us-central1/dataDomains/sales-raw",
        "//storage.googleapis.com/projects/_/buckets/test-project-raw-bucket",
        "123456789012",
        report,
        dry_run=False,
    )
    self.assertTrue(granted)
    self.assertEqual(
        3,
        len(
            self.env.calls_matching(
                r"/storage/v1/b/test-project-raw-bucket/iam$", method="PUT"
            )
        ),
    )

    state.forget(
        "identity_grants",
        "//storage.googleapis.com/projects/_/buckets/"
        "test-project-raw-bucket|principal://dataplex.googleapis.com/"
        "projects/123456789012/name/locations/us-central1/dataDomains/"
        "sales-raw",
    )
    self.env.bucket_iam.clear()
    self.env.fail(
        r"/storage/v1/b/test-project-raw-bucket/iam$",
        fake_gcp.error_response(
            412,
            "Precondition check failed: bucket IAM policy etag mismatch",
            "FAILED_PRECONDITION",
        ),
        method="PUT",
        times=3,
    )
    with self.assertRaisesRegex(errors.ConflictError, "etag mismatch"):
      taxonomy.authorize_domain_identity(
          self.env.clients(),
          state,
          "projects/test-project/locations/us-central1/dataDomains/sales-raw",
          "//storage.googleapis.com/projects/_/buckets/test-project-raw-bucket",
          "123456789012",
          report,
          dry_run=False,
      )

  def test_authorize_domain_identity_dry_run_does_not_mutate_state(self):
    state = state_manager.MigrationState.load(self.ws.state)
    report = stage_common.StageReport(config.STAGE_TAXONOMY)
    domain = "projects/test-project/locations/us/dataDomains/sales-curated"
    resource = "//bigquery.googleapis.com/projects/test-project/datasets/orders"
    self.assertFalse(
        taxonomy.authorize_domain_identity(
            self.env.clients(),
            state,
            domain,
            resource,
            "123456789012",
            report,
            dry_run=True,
        )
    )
    self.assertEqual(1, report.planned)
    self.assertEqual([], self.env.mutating_calls())
    self.assertEqual({}, state.items("identity_grants"))

    # Even if the grant already exists in GCP, dry_run=True never mutates state.
    principal = taxonomy.domain_identity_principal("123456789012", domain)
    self.env.datasets[("test-project", "orders")]["access"].append(
        {"role": "OWNER", "iamMember": principal}
    )
    self.assertFalse(
        taxonomy.authorize_domain_identity(
            self.env.clients(),
            state,
            domain,
            resource,
            "123456789012",
            report,
            dry_run=True,
        )
    )
    self.assertEqual([], self.env.mutating_calls())
    self.assertEqual({}, state.items("identity_grants"))

  def test_duplicate_resource_bindings_deduplicated_in_pass_1(self):
    state = state_manager.MigrationState.load(self.ws.state)
    report = stage_common.StageReport(config.STAGE_TAXONOMY)
    domain = "projects/test-project/locations/us/dataDomains/sales"
    sub_name = "projects/test-project/locations/us/dataDomains/sales-curated"
    self.env.data_domains[domain] = {"name": domain}
    self.env.data_domains[sub_name] = {
        "name": sub_name,
        "parentDataDomain": (
            "projects/123456789012/locations/us/dataDomains/sales"
        ),
    }
    resource = "//bigquery.googleapis.com/projects/test-project/datasets/orders"
    sub = {
        "id": "sales-curated",
        "name": sub_name,
        "bindings": [
            {"id": "b1", "resource": resource},
            {"id": "b2", "resource": resource},
        ],
    }
    taxonomy.ensure_bindings(
        self.env.clients(),
        state,
        sub,
        "123456789012",
        report,
        dry_run=False,
        max_workers=2,
        sub_present=True,
    )
    self.assertEqual(
        1, len(self.env.calls_matching(r"/datasets/orders$", method="PATCH"))
    )
    self.assertEqual(1, len(self.env.domain_bindings))

  def test_persistent_403_after_grant_gives_propagation_hint(self):
    self.env.fail(
        r"/bindings$",
        fake_gcp.permission_error("dataplex.dataDomainBindings.create"),
        method="POST",
        times=None,
    )
    res = test_support.run_taxonomy(self.env, self.ws)
    self.assertEqual(1, res.exit_code)
    self.assertIn("still be propagating", res.stderr)
    self.assertEqual(
        config.IAM_PROPAGATION_ATTEMPTS,
        len(self.env.calls_matching(r"/bindings$", method="POST")),
    )

  def test_bucket_identity_grant_uses_bucket_iam(self):
    # Make the bucket bindable in the fake to exercise the bucket branch.
    state = state_manager.MigrationState.load(self.ws.state)
    report = stage_common.StageReport("x")
    granted = taxonomy.authorize_domain_identity(
        self.env.clients(),
        state,
        "projects/test-project/locations/us-central1/dataDomains/sales-raw",
        "//storage.googleapis.com/projects/_/buckets/test-project-raw-bucket",
        "123456789012",
        report,
        dry_run=False,
    )
    self.assertTrue(granted)
    policy = self.env.bucket_iam["test-project-raw-bucket"]
    self.assertEqual(
        config.DOMAIN_IDENTITY_BUCKET_ROLE, policy["bindings"][0]["role"]
    )
    self.assertIn("dataDomains/sales-raw", policy["bindings"][0]["members"][0])
    again = taxonomy.authorize_domain_identity(
        self.env.clients(),
        state,
        "projects/test-project/locations/us-central1/dataDomains/sales-raw",
        "//storage.googleapis.com/projects/_/buckets/test-project-raw-bucket",
        "123456789012",
        report,
        dry_run=False,
    )
    self.assertFalse(again)


class SingleRegionTaxonomyTest(unittest.TestCase):

  def test_single_region_lake_uses_plain_domain_id(self):
    ws = test_support.Workspace()
    try:
      env, lake = fake_gcp.single_region_lake()
      test_support.preview(env, lake, ws)
      res = test_support.run_taxonomy(env, ws)
      self.assertEqual(0, res.exit_code, res.output)
      self.assertIn(
          "projects/test-project/locations/us-central1/dataDomains/finance",
          env.data_domains,
      )
      self.assertEqual(1, len(env.domain_bindings))
    finally:
      ws.cleanup()


class GcsMigrationTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.ws = test_support.Workspace()
    self.env, self.lake = fake_gcp.hybrid_lake()
    self.assertEqual(
        0, test_support.preview(self.env, self.lake, self.ws).exit_code
    )

  def tearDown(self):
    self.ws.cleanup()
    super().tearDown()

  def test_build_data_scan_body_populates_discovery_and_schedule(self):
    scheduled = {
        "id": "sales-raw-events",
        "bucket": "events-bucket",
        "source_asset": (
            "projects/test-project/locations/us-central1/lakes/sales/"
            "zones/raw/assets/events"
        ),
        "resource": "//storage.googleapis.com/projects/p/buckets/events-bucket",
        "labels": {"env": "prod"},
        "schedule": "0 * * * *",
        "publishing": {
            "table_type": "biglake",
            "connection": (
                "projects/test-project/locations/us-central1/connections/conn1"
            ),
            "location": "us-central1",
        },
        "include_patterns": ["raw/*.csv"],
        "exclude_patterns": ["tmp/*"],
        "csv_options": {
            "header_rows": 1,
            "delimiter": ",",
            "encoding": "UTF-8",
            "type_inference_disabled": False,
        },
        "json_options": {
            "encoding": "UTF-8",
            "type_inference_disabled": True,
        },
    }
    body = gcs_migration.build_data_scan_body(scheduled)
    self.assertEqual("DATA_DISCOVERY", body["type"])
    self.assertEqual("LZA discovery events-bucket", body["displayName"])
    self.assertEqual({"env": "prod"}, body["labels"])
    self.assertEqual(
        {"schedule": {"cron": "0 * * * *"}}, body["executionSpec"]["trigger"]
    )
    pub = body["dataDiscoverySpec"]["bigqueryPublishingConfig"]
    self.assertEqual("BIGLAKE", pub["tableType"])
    self.assertIn("connections/conn1", pub["connection"])
    storage = body["dataDiscoverySpec"]["storageConfig"]
    self.assertEqual(["raw/*.csv"], storage["includePatterns"])
    self.assertEqual(1, storage["csvOptions"]["headerRows"])
    self.assertTrue(storage["jsonOptions"]["typeInferenceDisabled"])

    on_demand = gcs_migration.build_data_scan_body({
        "id": "scan-ondemand",
        "resource": "//storage.googleapis.com/projects/p/buckets/b1",
        "publishing": {
            "table_type": "external",
            "connection": "ignored-for-external",
        },
    })
    self.assertEqual({"onDemand": {}}, on_demand["executionSpec"]["trigger"])
    self.assertNotIn(
        "connection",
        on_demand["dataDiscoverySpec"]["bigqueryPublishingConfig"],
    )

  def test_ensure_data_scan_dry_run_create_cache_and_adopt(self):
    discovery = self.ws.read_yaml(self.ws.discovery)
    scan = discovery["data_scans"][0]
    state = state_manager.MigrationState.load(self.ws.state)
    dataplex = self.env.clients().dataplex

    dry_report = stage_common.StageReport(config.STAGE_GCS)
    self.assertIsNone(
        gcs_migration.ensure_data_scan(
            dataplex, state, scan, dry_report, dry_run=True
        )
    )
    self.assertEqual(1, dry_report.planned)
    self.assertEqual({}, self.env.data_scans)

    create_report = stage_common.StageReport(config.STAGE_GCS)
    created = gcs_migration.ensure_data_scan(
        dataplex, state, scan, create_report, dry_run=False
    )
    self.assertIsNotNone(created)
    assert created is not None
    self.assertFalse(created["adopted"])
    self.assertEqual(1, create_report.created)
    self.assertIn(scan["name"], self.env.data_scans)

    cached_report = stage_common.StageReport(config.STAGE_GCS)
    cached = gcs_migration.ensure_data_scan(
        dataplex, state, scan, cached_report, dry_run=False
    )
    assert cached is not None
    self.assertEqual(created["name"], cached["name"])
    self.assertEqual(1, cached_report.skipped)

    state.forget("data_scans", scan["name"])
    adopt_report = stage_common.StageReport(config.STAGE_GCS)
    adopted = gcs_migration.ensure_data_scan(
        dataplex, state, scan, adopt_report, dry_run=False
    )
    self.assertIsNotNone(adopted)
    assert adopted is not None
    self.assertTrue(adopted["adopted"])
    self.assertEqual(1, adopt_report.adopted)

  def test_run_gcs_migration_skips_disabled_unless_requested(self):
    discovery = self.ws.read_yaml(self.ws.discovery)
    disabled_scan = dict(discovery["data_scans"][0])
    disabled_scan["id"] = "sales-raw-disabled"
    disabled_scan["name"] = (
        "projects/test-project/locations/us-central1/dataScans/"
        "sales-raw-disabled"
    )
    disabled_scan["enabled"] = False
    discovery["data_scans"].append(disabled_scan)
    self.ws.write_yaml(self.ws.discovery, discovery)

    dry = test_support.run_gcs(self.env, self.ws, "--dry-run")
    self.assertEqual(0, dry.exit_code, dry.output)
    self.assertEqual({}, self.env.data_scans)

    first = test_support.run_gcs(self.env, self.ws)
    self.assertEqual(0, first.exit_code, first.output)
    self.assertIn("created=1", first.stdout)
    self.assertIn("skipped=1", first.stdout)
    self.assertNotIn(disabled_scan["name"], self.env.data_scans)

    second = test_support.run_gcs(self.env, self.ws, "--include-disabled")
    self.assertEqual(0, second.exit_code, second.output)
    self.assertIn(disabled_scan["name"], self.env.data_scans)

  def test_ensure_data_scan_verifies_existing_scan_resource_and_type(self):
    discovery = self.ws.read_yaml(self.ws.discovery)
    scan = discovery["data_scans"][0]
    state = state_manager.MigrationState.load(self.ws.state)
    dataplex = self.env.clients().dataplex

    # Pre-existing scan echoing project number instead of project ID is adopted.
    self.env.data_scans[scan["name"]] = {
        "name": scan["name"],
        "type": "DATA_DISCOVERY",
        "data": {
            "resource": (
                "//storage.googleapis.com/projects/123456789012/buckets/"
                "test-project-raw-bucket"
            )
        },
    }
    report = stage_common.StageReport(config.STAGE_GCS)
    adopted = gcs_migration.ensure_data_scan(
        dataplex, state, scan, report, dry_run=False
    )
    assert adopted is not None
    self.assertTrue(adopted["adopted"])
    self.assertEqual(bool(scan.get("enabled")), adopted["enabled"])

    # Pre-existing scan targeting a different bucket is rejected.
    state.forget("data_scans", scan["name"])
    self.env.data_scans[scan["name"]] = {
        "name": scan["name"],
        "type": "DATA_DISCOVERY",
        "data": {
            "resource": (
                "//storage.googleapis.com/projects/test-project/buckets/other"
            )
        },
    }
    with self.assertRaisesRegex(errors.AlreadyExistsError, "instead of"):
      gcs_migration.ensure_data_scan(
          dataplex, state, scan, report, dry_run=False
      )

    # Pre-existing DATA_QUALITY scan with the same ID is rejected.
    self.env.data_scans[scan["name"]] = {
        "name": scan["name"],
        "type": "DATA_QUALITY",
        "data": {"resource": scan["resource"]},
    }
    with self.assertRaisesRegex(errors.AlreadyExistsError, "DATA_QUALITY"):
      gcs_migration.ensure_data_scan(
          dataplex, state, scan, report, dry_run=False
      )

  def test_ensure_data_scan_rejects_wildcard_project_resource(self):
    discovery = self.ws.read_yaml(self.ws.discovery)
    scan = dict(discovery["data_scans"][0])
    scan["resource"] = "//storage.googleapis.com/projects/_/buckets/b1"
    state = state_manager.MigrationState.load(self.ws.state)
    dataplex = self.env.clients().dataplex
    report = stage_common.StageReport(config.STAGE_GCS)
    before_calls = len(self.env.calls)
    with self.assertRaisesRegex(errors.ValidationError, r"/projects/_/"):
      gcs_migration.ensure_data_scan(
          dataplex, state, scan, report, dry_run=False
      )
    self.assertEqual(before_calls, len(self.env.calls))

  def test_run_gcs_migration_defaults_state_file_next_to_config(self):
    self.assertEqual(0, test_support.run_taxonomy(self.env, self.ws).exit_code)
    res = test_support.run_cli(
        self.env,
        ["run-gcs-migration", f"--config={self.ws.discovery}"],
    )
    self.assertEqual(0, res.exit_code, res.output)
    state = self.ws.read_state()
    self.assertIn("run-gcs-migration", state["completed_stages"])
    self.assertEqual(1, len(self.env.data_scans))

  def test_run_gcs_migration_rejects_invalid_max_workers(self):
    res = test_support.run_gcs(self.env, self.ws, "--max-workers=0")
    self.assertEqual(2, res.exit_code, res.output)
    self.assertIn("--max-workers must be >= 1", res.stderr)


if __name__ == "__main__":
  unittest.main()
