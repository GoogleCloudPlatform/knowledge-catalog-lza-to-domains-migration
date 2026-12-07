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
"""Boundary and multi-region tests for the planning engine and preview.

Covers hybrid lakes (``us-central1`` + ``US``, ``europe-west1`` + ``EU``),
split / fail / skip handling, subdomain sharding, empty lakes, extreme
identifiers, cross-project lakes and the IAM role translation table.
"""

from __future__ import annotations

import os
import unittest
from unittest import mock

import config
import errors
import fake_gcp
import gcp_api
import migrate
import naming
import planner
import preview
import state_manager
import test_support


def _asset(
    zone_id,
    asset_id,
    kind,
    project,
    short,
    location,
    iam=None,
    discovery=None,
    dual_regions=(),
    raw_location=None,
):
  return planner.AssetInfo(
      name=(
          f"projects/{project}/locations/us-central1/lakes/sales/zones/"
          f"{zone_id}/assets/{asset_id}"
      ),
      asset_id=asset_id,
      zone_id=zone_id,
      kind=kind,
      resource=naming.ResourceRef(kind, project, short),
      location=location,
      iam_bindings=iam or [],
      discovery=discovery or {},
      raw_location=raw_location,
      dual_regions=tuple(dual_regions),
  )


def _lake(
    zones,
    project="test-project",
    location="us-central1",
    lake_id="sales",
    iam=None,
):
  return planner.LakeInfo(
      name=f"projects/{project}/locations/{location}/lakes/{lake_id}",
      project=project,
      location=location,
      lake_id=lake_id,
      display_name="Sales",
      zones=zones,
      iam_bindings=iam or [],
  )


def _opts(**kwargs):
  kwargs.setdefault("target_project", "test-project")
  kwargs.setdefault("owner_email", "o@example.com")
  return planner.PlanOptions(**kwargs)


def _hybrid_lake():
  raw = planner.ZoneInfo(
      name="projects/test-project/locations/us-central1/lakes/sales/zones/raw",
      zone_id="raw",
      zone_type="RAW",
      iam_bindings=[
          planner.IamBinding(
              "roles/dataplex.dataReader", ["group:readers@example.com"]
          )
      ],
      assets=[
          _asset(
              "raw",
              "bucket-asset",
              config.KIND_STORAGE_BUCKET,
              "test-project",
              "raw-bucket",
              "us-central1",
          )
      ],
  )
  curated = planner.ZoneInfo(
      name=(
          "projects/test-project/locations/us-central1/lakes/sales/"
          "zones/curated"
      ),
      zone_id="curated",
      zone_type="CURATED",
      assets=[
          _asset(
              "curated",
              "orders",
              config.KIND_BIGQUERY_DATASET,
              "test-project",
              "orders",
              "us",
          )
      ],
  )
  return _lake([raw, curated])


class MultiRegionSplitTest(unittest.TestCase):

  def test_hybrid_lake_is_split_per_location(self):
    result = planner.build_plans(_hybrid_lake(), _opts())
    domains = {
        domain["id"]: domain for domain in result.taxonomy["data_domains"]
    }
    self.assertEqual({"sales-us", "sales-us-central1"}, set(domains))
    self.assertEqual("us", domains["sales-us"]["location"])
    self.assertEqual(
        "projects/test-project/locations/us/dataDomains/sales-us",
        domains["sales-us"]["name"],
    )
    self.assertTrue(result.taxonomy["target"]["hybrid"])
    # dataset bound in the US domain, bucket pending in us-central1 domain
    us_sub = domains["sales-us"]["subdomains"][0]
    self.assertEqual("sales-curated", us_sub["id"])
    self.assertEqual(
        "//bigquery.googleapis.com/projects/test-project/datasets/orders",
        us_sub["bindings"][0]["resource"],
    )
    c1_sub = domains["sales-us-central1"]["subdomains"][0]
    self.assertEqual("sales-raw", c1_sub["id"])
    self.assertEqual([], c1_sub["bindings"])
    self.assertEqual(1, len(c1_sub["pending_bindings"]))
    self.assertIn("GAP-01", c1_sub["pending_bindings"][0]["reason"])

  def test_every_binding_location_matches_its_domain(self):
    result = planner.build_plans(_hybrid_lake(), _opts())
    for domain in result.taxonomy["data_domains"]:
      for sub in domain["subdomains"]:
        self.assertEqual(domain["location"], sub["location"])
        self.assertEqual(domain["name"], sub["parent"])
        for binding in sub["bindings"]:
          self.assertEqual(domain["location"], binding["location"])

  def test_single_location_lake_keeps_plain_domain_id(self):
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=[
            _asset(
                "raw",
                "a",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "a",
                "us-central1",
            )
        ],
    )
    result = planner.build_plans(_lake([raw]), _opts())
    self.assertEqual(
        ["sales"], [domain["id"] for domain in result.taxonomy["data_domains"]]
    )
    self.assertFalse(result.taxonomy["target"]["hybrid"])

  def test_all_assets_in_other_single_location_moves_domain_without_suffix(
      self,
  ):
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=[
            _asset(
                "raw",
                "a",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "a",
                "us",
            )
        ],
    )
    result = planner.build_plans(_lake([raw]), _opts())
    domain = result.taxonomy["data_domains"][0]
    self.assertEqual(("sales", "us"), (domain["id"], domain["location"]))
    self.assertTrue(
        any("created in 'us'" in warning for warning in result.warnings),
        msg=result.warnings,
    )

  def test_european_hybrid_lake(self):
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/europe-west1/lakes/eu-lake/"
            "zones/raw"
        ),
        zone_id="raw",
        assets=[
            _asset(
                "raw",
                "b",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "b",
                "europe-west1",
            ),
            _asset(
                "raw",
                "d",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "d",
                "eu",
            ),
        ],
    )
    lake = _lake([raw], location="europe-west1", lake_id="eu-lake")
    result = planner.build_plans(lake, _opts())
    ids = sorted(domain["id"] for domain in result.taxonomy["data_domains"])
    self.assertEqual(["eu-lake-eu", "eu-lake-europe-west1"], ids)
    # the raw zone is duplicated in both regional domains by design
    for domain in result.taxonomy["data_domains"]:
      self.assertEqual(
          ["eu-lake-raw"], [sub["id"] for sub in domain["subdomains"]]
      )

  def test_multi_asset_multi_region_creates_distinct_domains(self):
    assets = [
        _asset(
            "raw",
            f"ds{i}",
            config.KIND_BIGQUERY_DATASET,
            "test-project",
            f"ds{i}",
            loc,
        )
        for i, loc in enumerate(
            ["us", "us-central1", "eu", "us", "europe-west1"]
        )
    ]
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=assets,
    )
    result = planner.build_plans(_lake([raw]), _opts())
    ids = sorted(domain["id"] for domain in result.taxonomy["data_domains"])
    self.assertEqual(
        ["sales-eu", "sales-europe-west1", "sales-us", "sales-us-central1"], ids
    )
    self.assertEqual(5, result.summary["domain_bindings"])

  def test_empty_zone_lands_in_home_location_only(self):
    empty = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/"
            "lakes/sales/zones/empty"
        ),
        zone_id="empty",
    )
    lake = _hybrid_lake()
    lake.zones.append(empty)
    result = planner.build_plans(lake, _opts())
    placements = []
    for domain in result.taxonomy["data_domains"]:
      for sub in domain["subdomains"]:
        if sub["id"] == "sales-empty":
          placements.append((domain["id"], sub["id"]))
    self.assertEqual([("sales-us-central1", "sales-empty")], placements)

  def test_long_lake_id_split_ids_stay_valid(self):
    lake_id = "l" * 63
    raw = planner.ZoneInfo(
        name=(
            f"projects/test-project/locations/us-central1/lakes/{lake_id}/"
            "zones/raw"
        ),
        zone_id="raw",
        assets=[
            _asset(
                "raw",
                "a",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "a",
                "us",
            ),
            _asset(
                "raw",
                "b",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "b",
                "us-central1",
            ),
        ],
    )
    result = planner.build_plans(_lake([raw], lake_id=lake_id), _opts())
    for domain in result.taxonomy["data_domains"]:
      naming.validate_resource_id(domain["id"])
      self.assertTrue(domain["id"].endswith(f"-{domain['location']}"))
      for sub in domain["subdomains"]:
        naming.validate_resource_id(sub["id"])


class MultiRegionFailAndSkipTest(unittest.TestCase):

  def test_fail_mode_aborts_with_clear_mismatch_error(self):
    with self.assertRaisesRegex(
        errors.ValidationError,
        "outside the primary location 'us-central1'",
    ) as ctx:
      planner.build_plans(_hybrid_lake(), _opts(multi_region_handling="fail"))
    self.assertIn("datasets/orders (us)", ctx.exception.message)
    self.assertIn("split", ctx.exception.hint or "")

  def test_fail_mode_passes_for_matching_regions(self):
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=[
            _asset(
                "raw",
                "a",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "a",
                "us-central1",
            )
        ],
    )
    result = planner.build_plans(
        _lake([raw]), _opts(multi_region_handling="fail")
    )
    self.assertEqual(1, result.summary["domain_bindings"])

  def test_skip_mode_excludes_mismatched_assets_with_warning(self):
    result = planner.build_plans(
        _hybrid_lake(), _opts(multi_region_handling="skip")
    )
    self.assertEqual(
        ["sales"], [domain["id"] for domain in result.taxonomy["data_domains"]]
    )
    skipped = result.taxonomy["skipped_assets"]
    self.assertEqual(1, len(skipped))
    self.assertIn("datasets/orders", skipped[0]["resource"])
    self.assertIn("multi-region-handling=skip", skipped[0]["reason"])
    self.assertEqual(0, result.summary["domain_bindings"])
    self.assertTrue(
        any("were skipped" in warning for warning in result.warnings),
        msg=result.warnings,
    )
    # the skipped dataset gets neither tag bindings nor IAM
    self.assertEqual(1, len(result.access["tag_bindings"]))

  def test_target_location_overrides_primary(self):
    result = planner.build_plans(
        _hybrid_lake(),
        _opts(multi_region_handling="skip", target_location="us"),
    )
    domain = result.taxonomy["data_domains"][0]
    self.assertEqual("us", domain["location"])
    self.assertEqual(1, result.summary["domain_bindings"])
    self.assertEqual(1, result.summary["skipped_assets"])

  def test_invalid_mode_rejected(self):
    with self.assertRaisesRegex(ValueError, "explode"):
      planner.build_plans(
          _hybrid_lake(), _opts(multi_region_handling="explode")
      )


class EmptyAndBoundaryTest(unittest.TestCase):

  def test_empty_lake_produces_empty_plans_without_errors(self):
    result = planner.build_plans(_lake([]), _opts())
    self.assertEqual(1, len(result.taxonomy["data_domains"]))
    self.assertEqual([], result.taxonomy["data_domains"][0]["subdomains"])
    self.assertEqual([], result.discovery["data_scans"])
    self.assertEqual([], result.access["tag_bindings"])
    self.assertEqual([], result.access["iam_policy_updates"]["bindings"])
    self.assertTrue(
        any("no assets" in warning for warning in result.warnings),
        msg=result.warnings,
    )

  def test_zones_without_assets_become_empty_subdomains(self):
    zones = [
        planner.ZoneInfo(
            name=(
                "projects/test-project/locations/us-central1/"
                f"lakes/sales/zones/z{i}"
            ),
            zone_id=f"z{i}",
        )
        for i in range(3)
    ]
    result = planner.build_plans(_lake(zones), _opts())
    subs = result.taxonomy["data_domains"][0]["subdomains"]
    self.assertEqual(
        ["sales-z0", "sales-z1", "sales-z2"], [sub["id"] for sub in subs]
    )
    self.assertTrue(all(not sub["bindings"] for sub in subs))

  def test_unresolved_location_assets_are_skipped_not_fatal(self):
    asset = _asset(
        "raw",
        "ghost",
        config.KIND_BIGQUERY_DATASET,
        "test-project",
        "ghost",
        None,
    )
    asset.location_error = "resource no longer exists"
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=[asset],
    )
    result = planner.build_plans(_lake([raw]), _opts())
    self.assertEqual(1, len(result.taxonomy["skipped_assets"]))
    self.assertIn(
        "no longer exists", result.taxonomy["skipped_assets"][0]["reason"]
    )

  def test_unsupported_asset_kind_is_skipped(self):
    asset = _asset(
        "raw", "weird", "SPANNER_DATABASE", "test-project", "x", "us-central1"
    )
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=[asset],
    )
    result = planner.build_plans(_lake([raw]), _opts())
    self.assertIn("unsupported", result.taxonomy["skipped_assets"][0]["reason"])

  def test_invalid_lake_id_rejected(self):
    for bad in ("Upper", "ü-lake", "x" * 64):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(errors.ValidationError, "lake id"):
          planner.build_plans(_lake([], lake_id=bad), _opts())

  def test_subdomain_sharding_above_binding_limit(self):
    assets = [
        _asset(
            "raw",
            f"ds-{i:04d}",
            config.KIND_BIGQUERY_DATASET,
            "test-project",
            f"ds{i}",
            "us",
        )
        for i in range(1203)
    ]
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=assets,
    )
    result = planner.build_plans(_lake([raw]), _opts())
    subs = result.taxonomy["data_domains"][0]["subdomains"]
    self.assertEqual(
        ["sales-raw", "sales-raw-shard-2", "sales-raw-shard-3"],
        [sub["id"] for sub in subs],
    )
    self.assertEqual([500, 500, 203], [len(sub["bindings"]) for sub in subs])
    self.assertEqual([1, 2, 3], [sub["shard"] for sub in subs])
    self.assertTrue(
        any("sharding into 3" in warning for warning in result.warnings),
        msg=result.warnings,
    )
    # one zone tag value regardless of sharding
    zone_key = next(
        key
        for key in result.taxonomy["tags"]["keys"]
        if key["short_name"] == config.TAG_KEY_ZONE
    )
    self.assertEqual(1, len(zone_key["values"]))

  def test_custom_shard_size(self):
    assets = [
        _asset(
            "raw",
            f"d{i}",
            config.KIND_BIGQUERY_DATASET,
            "test-project",
            f"d{i}",
            "us",
        )
        for i in range(5)
    ]
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=assets,
    )
    result = planner.build_plans(_lake([raw]), _opts(max_bindings_per_domain=2))
    subs = result.taxonomy["data_domains"][0]["subdomains"]
    self.assertEqual(3, len(subs))

  def test_invalid_max_bindings_per_domain_rejected(self):
    for bad in (0, -1, config.MAX_BINDINGS_PER_DOMAIN + 1):
      with self.subTest(max_bindings_per_domain=bad):
        with self.assertRaisesRegex(
            errors.ValidationError, "max_bindings_per_domain"
        ) as ctx:
          planner.build_plans(_lake([]), _opts(max_bindings_per_domain=bad))
        self.assertIn("--max-bindings-per-domain", ctx.exception.hint or "")

  def test_max_subdomains_per_domain_limit_enforced(self):
    zones_51 = [
        planner.ZoneInfo(
            name=(
                "projects/test-project/locations/us-central1/"
                f"lakes/sales/zones/z{i:02d}"
            ),
            zone_id=f"z{i:02d}",
        )
        for i in range(51)
    ]
    with self.assertRaisesRegex(
        errors.ValidationError,
        "requires 51 subdomains .* exceeding the Data Domains limit of 50",
    ):
      planner.build_plans(_lake(zones_51), _opts())

    # Sharding a single zone past max_subdomains_per_domain also fails.
    sharded_zone = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=[
            _asset(
                "raw",
                f"d{i}",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                f"d{i}",
                "us-central1",
            )
            for i in range(6)
        ],
    )
    with self.assertRaisesRegex(
        errors.ValidationError,
        r"requires 3 subdomains .* after 2-asset sharding.* limit of 2",
    ) as ctx:
      planner.build_plans(
          _lake([sharded_zone]),
          _opts(max_bindings_per_domain=2, max_subdomains_per_domain=2),
      )
    self.assertIn(">2-asset shards", ctx.exception.hint or "")

  def test_subdomain_and_scan_id_collisions_raise_validation_error(self):
    assets = [
        _asset(
            "raw",
            f"d{i}",
            config.KIND_BIGQUERY_DATASET,
            "test-project",
            f"d{i}",
            "us",
        )
        for i in range(3)
    ]
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=assets,
    )
    colliding_zone = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/"
            "raw-shard-2"
        ),
        zone_id="raw-shard-2",
        assets=[
            _asset(
                "raw-shard-2",
                "d9",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "d9",
                "us",
            )
        ],
    )
    with self.assertRaisesRegex(errors.ValidationError, "collides"):
      planner.build_plans(
          _lake([raw, colliding_zone]), _opts(max_bindings_per_domain=2)
      )

    dup_buckets = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        assets=[
            _asset(
                "raw",
                "b1",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "same-bucket",
                "us-central1",
            ),
            _asset(
                "raw",
                "b2",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "same-bucket",
                "us-central1",
            ),
        ],
    )
    with self.assertRaisesRegex(errors.ValidationError, "collides"):
      planner.build_plans(_lake([dup_buckets]), _opts())


class TagsAndIamTranslationTest(unittest.TestCase):

  def test_two_tag_default_and_asset_tag_only_on_override(self):
    lake = _hybrid_lake()
    lake.zones[1].assets[0].iam_bindings = [
        planner.IamBinding("roles/dataplex.dataReader", ["user:a@example.com"])
    ]
    result = planner.build_plans(lake, _opts())
    keys = [key["short_name"] for key in result.taxonomy["tags"]["keys"]]
    self.assertEqual(
        [config.TAG_KEY_LAKE, config.TAG_KEY_ZONE, config.TAG_KEY_ASSET], keys
    )
    by_resource = {tb["resource"]: tb for tb in result.access["tag_bindings"]}
    bucket = by_resource[
        "//storage.googleapis.com/projects/_/buckets/raw-bucket"
    ]
    dataset = by_resource[
        "//bigquery.googleapis.com/projects/test-project/datasets/orders"
    ]
    self.assertEqual(
        [config.TAG_KEY_LAKE, config.TAG_KEY_ZONE],
        [tag["key"] for tag in bucket["tags"]],
    )
    self.assertEqual(
        [config.TAG_KEY_LAKE, config.TAG_KEY_ZONE, config.TAG_KEY_ASSET],
        [tag["key"] for tag in dataset["tags"]],
    )
    self.assertEqual("sales__curated__orders", dataset["tags"][2]["value"])

  def test_include_asset_tags_flag_tags_everything(self):
    result = planner.build_plans(_hybrid_lake(), _opts(include_asset_tags=True))
    for tb in result.access["tag_bindings"]:
      self.assertEqual(3, len(tb["tags"]))

  def test_role_translation_filters_by_resource_kind(self):
    result = planner.build_plans(_hybrid_lake(), _opts())
    bindings = result.access["iam_policy_updates"]["bindings"]
    # raw zone only has a bucket -> storage role only, no BigQuery role
    roles = sorted(binding["role"] for binding in bindings)
    self.assertEqual(["roles/storage.objectViewer"], roles)
    binding = bindings[0]
    self.assertEqual("projects/test-project", binding["resource"])
    self.assertEqual(["group:readers@example.com"], binding["members"])
    self.assertEqual(
        "resource.matchTag('test-project/dataplex-zone', 'sales__raw')",
        binding["condition"]["expression"],
    )
    self.assertEqual(
        {"key": "dataplex-zone", "value": "sales__raw"}, binding["tag"]
    )
    self.assertEqual("roles/dataplex.dataReader", binding["source"]["role"])

  def test_lake_level_roles_fan_out_to_both_kinds(self):
    lake = _hybrid_lake()
    lake.zones[0].iam_bindings = []
    lake.iam_bindings = [
        planner.IamBinding("roles/dataplex.dataWriter", ["group:w@example.com"])
    ]
    result = planner.build_plans(lake, _opts())
    roles = sorted(
        binding["role"]
        for binding in result.access["iam_policy_updates"]["bindings"]
    )
    self.assertEqual(
        ["roles/bigquery.dataEditor", "roles/storage.objectUser"], roles
    )
    for binding in result.access["iam_policy_updates"]["bindings"]:
      self.assertIn(
          "dataplex-lake', 'sales'", binding["condition"]["expression"]
      )

  def test_unmapped_roles_and_conditions_are_reported(self):
    lake = _hybrid_lake()
    lake.zones[0].iam_bindings = [
        planner.IamBinding("roles/dataplex.admin", ["user:admin@example.com"]),
        planner.IamBinding(
            "roles/dataplex.dataReader",
            ["user:c@example.com"],
            condition={"expression": "request.time < x"},
        ),
    ]
    result = planner.build_plans(lake, _opts())
    unmapped = result.access["unmapped_bindings"]
    self.assertEqual(2, len(unmapped))
    reasons = " ".join(entry["reason"] for entry in unmapped)
    self.assertIn("no data-plane equivalent", reasons)
    self.assertIn("IAM condition", reasons)
    self.assertEqual([], result.access["iam_policy_updates"]["bindings"])

  def test_mismatched_asset_kind_role_is_recorded_in_unmapped(self):
    lake = _hybrid_lake()
    # raw zone (zones[0]) governs only a STORAGE_BUCKET; roles/dataplex.viewer
    # translates solely to roles/bigquery.metadataViewer.
    lake.zones[0].iam_bindings = [
        planner.IamBinding("roles/dataplex.viewer", ["user:v@example.com"])
    ]
    lake.zones[1].iam_bindings = []
    result = planner.build_plans(lake, _opts())
    self.assertEqual([], result.access["iam_policy_updates"]["bindings"])
    unmapped = result.access["unmapped_bindings"]
    self.assertEqual(1, len(unmapped))
    self.assertEqual("roles/dataplex.viewer", unmapped[0]["role"])
    self.assertIn("do not apply to the asset types", unmapped[0]["reason"])
    self.assertTrue(
        any("roles/dataplex.viewer" in warning for warning in result.warnings),
        msg=result.warnings,
    )

  def test_deleted_members_are_dropped(self):
    bindings = planner.IamBinding.from_policy({
        "bindings": [
            {
                "role": "roles/dataplex.dataReader",
                "members": [
                    "deleted:user:x@example.com?uid=1",
                    "user:ok@example.com",
                ],
            },
            {
                "role": "roles/dataplex.viewer",
                "members": ["deleted:group:g?uid=2"],
            },
        ]
    })
    self.assertEqual(1, len(bindings))
    self.assertEqual(["user:ok@example.com"], bindings[0].members)

  def test_identical_bindings_are_merged(self):
    lake = _hybrid_lake()
    lake.zones[0].iam_bindings = [
        planner.IamBinding("roles/dataplex.dataReader", ["user:a@example.com"]),
        planner.IamBinding("roles/dataplex.dataReader", ["user:b@example.com"]),
    ]
    result = planner.build_plans(lake, _opts())
    bindings = result.access["iam_policy_updates"]["bindings"]
    self.assertEqual(1, len(bindings))
    self.assertEqual(
        ["user:a@example.com", "user:b@example.com"], bindings[0]["members"]
    )

  def test_policy_size_estimate_warns_above_threshold(self):
    lake = _hybrid_lake()
    result = planner.build_plans(
        lake, _opts(iam_policy_sizes={"test-project": 41000})
    )
    est = result.access["policy_size_estimate"]["test-project"]
    self.assertEqual(41000, est["current_bytes"])
    self.assertGreater(est["projected_bytes"], 41000)
    self.assertTrue(
        any("warning threshold" in warning for warning in result.warnings),
        msg=result.warnings,
    )
    result = planner.build_plans(
        lake, _opts(iam_policy_sizes={"test-project": 65400})
    )
    self.assertGreater(
        result.access["policy_size_estimate"]["test-project"][
            "projected_bytes"
        ],
        config.MAX_IAM_POLICY_BYTES,
    )
    self.assertTrue(
        any(
            "hard" in warning and "limit" in warning
            for warning in result.warnings
        ),
        msg=result.warnings,
    )

  def test_org_scoped_tags_prefix_lake_value_with_project(self):
    result = planner.build_plans(_hybrid_lake(), _opts(org_id="123456"))
    self.assertEqual("organizations/123456", result.taxonomy["tags"]["parent"])
    lake_key = result.taxonomy["tags"]["keys"][0]
    self.assertEqual("test-project__sales", lake_key["values"][0]["short_name"])
    binding = result.access["iam_policy_updates"]["bindings"][0]
    self.assertIn("'123456/dataplex-zone'", binding["condition"]["expression"])


class CrossProjectTest(unittest.TestCase):

  def _cross_project_lake(self):
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        iam_bindings=[
            planner.IamBinding(
                "roles/dataplex.dataReader", ["group:r@example.com"]
            )
        ],
        assets=[
            _asset(
                "raw",
                "a",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "a",
                "us",
            ),
            _asset(
                "raw",
                "b",
                config.KIND_BIGQUERY_DATASET,
                "other-project",
                "b",
                "us",
            ),
        ],
    )
    return _lake([raw])

  def test_cross_project_requires_org_id(self):
    with self.assertRaisesRegex(errors.ValidationError, "other-project") as ctx:
      planner.build_plans(self._cross_project_lake(), _opts())
    self.assertIn("--org-id", ctx.exception.hint or "")

  def test_target_project_differing_from_asset_project_requires_org_id(self):
    # The tag keys are scoped to the *target* project: assets living in the
    # lake's own project are just as "foreign" when the target differs.
    same_project_lake = _lake([
        planner.ZoneInfo(
            name=(
                "projects/test-project/locations/us-central1/lakes/sales/"
                "zones/raw"
            ),
            zone_id="raw",
            assets=[
                _asset(
                    "raw",
                    "a",
                    config.KIND_BIGQUERY_DATASET,
                    "test-project",
                    "a",
                    "us",
                )
            ],
        )
    ])
    with self.assertRaisesRegex(
        errors.ValidationError, "governance-project"
    ) as ctx:
      planner.build_plans(
          same_project_lake, _opts(target_project="governance-project")
      )
    self.assertIn("test-project", ctx.exception.message)
    self.assertIn("--target-project", ctx.exception.hint or "")
    # With an organization-scoped tag parent the same topology is fine.
    result = planner.build_plans(
        same_project_lake,
        _opts(target_project="governance-project", org_id="987654321"),
    )
    self.assertEqual(
        ["governance-project", "test-project"],
        result.access["allowed_projects"],
    )

  def test_cross_project_with_org_fans_out_iam_and_allowed_projects(self):
    result = planner.build_plans(
        self._cross_project_lake(), _opts(org_id="987654321")
    )
    self.assertEqual(
        ["other-project", "test-project"], result.access["allowed_projects"]
    )
    targets = sorted(
        binding["resource"]
        for binding in result.access["iam_policy_updates"]["bindings"]
    )
    self.assertEqual(
        ["projects/other-project", "projects/test-project"], targets
    )
    projects = sorted(tb["project_id"] for tb in result.access["tag_bindings"])
    self.assertEqual(["other-project", "test-project"], projects)


class DiscoveryPlanTest(unittest.TestCase):

  def test_bucket_scans_inherit_zone_discovery_and_target_subdomain(self):
    lake = _hybrid_lake()
    lake.zones[0].discovery = {
        "enabled": True,
        "schedule": "0 * * * *",
        "include_patterns": ["*.csv"],
        "csv_options": {"header_rows": 1},
    }
    result = planner.build_plans(
        lake,
        _opts(
            biglake_connection=(
                "projects/test-project/locations/us-central1/connections/c"
            )
        ),
    )
    scans = result.discovery["data_scans"]
    self.assertEqual(1, len(scans))
    scan = scans[0]
    self.assertEqual("disc-raw-bucket", scan["id"])
    self.assertEqual(
        "//storage.googleapis.com/projects/test-project/buckets/raw-bucket",
        scan["resource"],
    )
    self.assertEqual(
        "//storage.googleapis.com/projects/_/buckets/raw-bucket",
        scan["tag_binding_resource"],
    )
    self.assertEqual("us-central1", scan["location"])
    self.assertTrue(scan["enabled"])
    self.assertEqual("0 * * * *", scan["schedule"])
    self.assertEqual(["*.csv"], scan["include_patterns"])
    self.assertEqual({"header_rows": 1}, scan["csv_options"])
    self.assertEqual("BIGLAKE", scan["publishing"]["table_type"])
    self.assertEqual(
        "projects/test-project/locations/us-central1/dataDomains/sales-raw",
        scan["target_subdomain"],
    )
    self.assertTrue(
        any("GAP-01" in notice for notice in result.discovery["notices"]),
        msg=result.discovery["notices"],
    )

  def test_asset_discovery_overrides_zone_and_multi_region_bucket_scan_location(
      self,
  ):
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "mr",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "mr-bucket",
                "us",
                discovery={"enabled": False},
            )
        ],
    )
    result = planner.build_plans(_lake([raw]), _opts())
    scan = result.discovery["data_scans"][0]
    self.assertFalse(scan["enabled"])
    self.assertEqual("us-central1", scan["location"])  # lake region fallback
    self.assertEqual("us", scan["publishing"]["location"])
    self.assertEqual("EXTERNAL", scan["publishing"]["table_type"])

  def test_enabled_discovery_without_schedule_defaults_to_hourly(self):
    # Legacy discovery with no cron ran every 60 minutes; an on-demand
    # DataScan would never run, so the plan pins the hourly default and says so.
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "b",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "b-bucket",
                "us-central1",
            )
        ],
    )
    result = planner.build_plans(_lake([raw]), _opts())
    scan = result.discovery["data_scans"][0]
    self.assertTrue(scan["enabled"])
    self.assertEqual(config.DEFAULT_DISCOVERY_CRON, scan["schedule"])
    self.assertTrue(
        any(
            "scheduled hourly" in notice
            for notice in result.discovery["notices"]
        ),
        msg=result.discovery["notices"],
    )

  def test_asia_multi_region_bucket_is_skipped_with_warning(self):
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "asia-bkt",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "asia-bucket",
                "asia",
            ),
            _asset(
                "raw",
                "us-ds",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "orders",
                "us-central1",
            ),
        ],
    )
    result = planner.build_plans(_lake([raw]), _opts())
    self.assertEqual(1, len(result.taxonomy["skipped_assets"]))
    skipped = result.taxonomy["skipped_assets"][0]
    self.assertEqual("asia", skipped["location"])
    self.assertIn("does not support 'asia'", skipped["reason"])
    self.assertTrue(
        any(
            "multi-region 'asia'" in warning and "skipping asset" in warning
            for warning in result.warnings
        ),
        msg=result.warnings,
    )
    self.assertEqual([], result.discovery["data_scans"])
    self.assertEqual(
        ["us-central1"],
        [domain["location"] for domain in result.taxonomy["data_domains"]],
    )

  def test_dual_region_buckets_map_to_valid_domain_and_scan_locations(self):
    # 1. asia1 bucket in a us-central1 lake -> split into asia-northeast1
    raw_asia1 = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "a1-bkt",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "asia1-bucket",
                "asia1",
            ),
            _asset(
                "raw",
                "c1-ds",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "orders",
                "us-central1",
            ),
        ],
    )
    res_asia1 = planner.build_plans(_lake([raw_asia1]), _opts())
    domains_asia1 = {
        domain["location"]: domain
        for domain in res_asia1.taxonomy["data_domains"]
    }
    self.assertIn("asia-northeast1", domains_asia1)
    scan_asia1 = res_asia1.discovery["data_scans"][0]
    self.assertEqual("asia-northeast1", scan_asia1["location"])
    self.assertEqual("asia-northeast1", scan_asia1["publishing"]["location"])
    self.assertEqual("asia1", scan_asia1["bucket_location"])
    tb_asia1 = next(
        tb
        for tb in res_asia1.access["tag_bindings"]
        if "asia1-bucket" in tb["resource"]
    )
    self.assertEqual("asia1", tb_asia1["location"])

    # 2. nam4 bucket in a europe-west1 lake -> split into 'us' domain, scan in
    #    us-central1; and in a us-east1 lake -> stays in 'us-east1'.
    raw_nam4 = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/europe-west1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "nam4-bkt",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "nam4-bucket",
                "nam4",
            ),
            _asset(
                "raw",
                "ew1-ds",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "eu_orders",
                "europe-west1",
            ),
        ],
    )
    res_nam4 = planner.build_plans(
        _lake([raw_nam4], location="europe-west1"), _opts()
    )
    domains_nam4 = {
        domain["location"]: domain
        for domain in res_nam4.taxonomy["data_domains"]
    }
    self.assertIn("us", domains_nam4)
    scan_nam4 = res_nam4.discovery["data_scans"][0]
    self.assertEqual("us-central1", scan_nam4["location"])
    self.assertEqual("us", scan_nam4["publishing"]["location"])
    self.assertEqual("nam4", scan_nam4["bucket_location"])

    # 3. eur4 bucket in a us-central1 lake -> split into 'europe-north1'
    #    domain and publishing location, scan in europe-north1, raw_location
    #    'eur4' preserved for tag bindings.
    raw_eur4 = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "eur4-bkt",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "eur4-bucket",
                "eur4",
            ),
            _asset(
                "raw",
                "c1-ds",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "orders",
                "us-central1",
            ),
        ],
    )
    res_eur4 = planner.build_plans(_lake([raw_eur4]), _opts())
    domains_eur4 = {
        domain["location"]: domain
        for domain in res_eur4.taxonomy["data_domains"]
    }
    self.assertIn("europe-north1", domains_eur4)
    self.assertNotIn("eu", domains_eur4)
    scan_eur4 = res_eur4.discovery["data_scans"][0]
    self.assertEqual("europe-north1", scan_eur4["location"])
    self.assertEqual("europe-north1", scan_eur4["publishing"]["location"])
    self.assertEqual("eur4", scan_eur4["bucket_location"])
    tb_eur4 = next(
        entry
        for entry in res_eur4.access["tag_bindings"]
        if "eur4-bucket" in entry["resource"]
    )
    self.assertEqual("eur4", tb_eur4["location"])

  def test_eu_multi_region_bucket_in_invalid_eu_scan_region_falls_back_to_west1(
      self,
  ):
    for invalid_loc in ("europe-west2", "europe-west6"):
      with self.subTest(invalid_loc=invalid_loc):
        raw = planner.ZoneInfo(
            name=(
                f"projects/test-project/locations/{invalid_loc}/"
                "lakes/sales/zones/raw"
            ),
            zone_id="raw",
            discovery={"enabled": True},
            assets=[
                _asset(
                    "raw",
                    "eu-bkt",
                    config.KIND_STORAGE_BUCKET,
                    "test-project",
                    "eu-mr-bucket",
                    "eu",
                ),
                _asset(
                    "raw",
                    "local-ds",
                    config.KIND_BIGQUERY_DATASET,
                    "test-project",
                    "local_ds",
                    invalid_loc,
                ),
            ],
        )
        result = planner.build_plans(
            _lake([raw], location=invalid_loc), _opts()
        )
        domain_locs = {
            domain["location"] for domain in result.taxonomy["data_domains"]
        }
        self.assertEqual({invalid_loc, "europe-west1"}, domain_locs)
        scan = result.discovery["data_scans"][0]
        self.assertEqual("europe-west1", scan["location"])
        self.assertEqual("europe-west1", scan["publishing"]["location"])
        self.assertEqual("eu", scan["bucket_location"])
        tb_eu = next(
            entry
            for entry in result.access["tag_bindings"]
            if "eu-mr-bucket" in entry["resource"]
        )
        self.assertEqual("eu", tb_eu["location"])
        self.assertTrue(
            any(
                f"cannot run in '{invalid_loc}'" in warning
                and "europe-west1" in warning
                for warning in result.warnings
            ),
            msg=result.warnings,
        )

  def test_nam4_in_us_east1_lake_stays_in_us_east1(self):
    raw = planner.ZoneInfo(
        name="projects/test-project/locations/us-east1/lakes/sales/zones/raw",
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "nam4-bkt",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "nam4-bucket",
                "nam4",
            ),
            _asset(
                "raw",
                "e1-ds",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "east_orders",
                "us-east1",
            ),
        ],
    )
    res = planner.build_plans(_lake([raw], location="us-east1"), _opts())
    self.assertEqual(
        ["sales"], [domain["id"] for domain in res.taxonomy["data_domains"]]
    )
    self.assertEqual("us-east1", res.taxonomy["data_domains"][0]["location"])
    scan = res.discovery["data_scans"][0]
    self.assertEqual("us-east1", scan["location"])
    self.assertEqual("us-east1", scan["publishing"]["location"])
    self.assertEqual("nam4", scan["bucket_location"])
    tb = next(
        entry
        for entry in res.access["tag_bindings"]
        if "nam4-bucket" in entry["resource"]
    )
    self.assertEqual("nam4", tb["location"])

  def test_custom_dual_region_buckets_map_to_valid_domain_and_scan_locations(
      self,
  ):
    cases = [
        (
            "us_multi_region_lake",
            "us",
            "us",
            ("us-central1", "us-east1"),
            "us",
            "us-central1",
        ),
        (
            "us_matching_single_region_lake",
            "us-east1",
            "us",
            ("us-central1", "us-east1"),
            "us-east1",
            "us-east1",
        ),
        (
            "us_fallback_in_eu_lake",
            "europe-west1",
            "us",
            ("us-central1", "us-east1"),
            "us-central1",
            "us-central1",
        ),
        (
            "eu_valid_dual_regions",
            "eu",
            "eu",
            ("europe-west1", "europe-west4"),
            "europe-west1",
            "europe-west1",
        ),
        (
            "eu_invalid_scan_regions_fallback",
            "eu",
            "eu",
            ("europe-west2", "europe-west6"),
            "europe-west2",
            "europe-west2",
        ),
        (
            "eu_mixed_invalid_scan_region_fallback",
            "eu",
            "eu",
            ("europe-west1", "europe-west2"),
            "europe-west1",
            "europe-west1",
        ),
        (
            "asia_dual_region_in_us_lake_not_skipped",
            "us-central1",
            "asia",
            ("asia-east1", "asia-northeast1"),
            "asia-east1",
            "asia-east1",
        ),
        (
            "asia_dual_region_matching_lake",
            "asia-northeast1",
            "asia",
            ("asia-east1", "asia-northeast1"),
            "asia-northeast1",
            "asia-northeast1",
        ),
    ]
    for (
        name,
        lake_loc,
        bucket_loc,
        dual_regions,
        expected_domain_loc,
        expected_scan_loc,
    ) in cases:
      with self.subTest(case=name):
        raw = planner.ZoneInfo(
            name=(
                f"projects/test-project/locations/{lake_loc}/lakes/sales/"
                "zones/raw"
            ),
            zone_id="raw",
            discovery={"enabled": True},
            assets=[
                _asset(
                    "raw",
                    "custom-bkt",
                    config.KIND_STORAGE_BUCKET,
                    "test-project",
                    "custom-bucket",
                    bucket_loc,
                    dual_regions=dual_regions,
                )
            ],
        )
        res = planner.build_plans(_lake([raw], location=lake_loc), _opts())
        self.assertEqual([], res.taxonomy["skipped_assets"])
        self.assertEqual(
            [expected_domain_loc],
            [domain["location"] for domain in res.taxonomy["data_domains"]],
        )
        scan = res.discovery["data_scans"][0]
        self.assertEqual(expected_scan_loc, scan["location"])
        self.assertEqual(expected_domain_loc, scan["publishing"]["location"])
        self.assertEqual(bucket_loc, scan["bucket_location"])

  def test_build_plans_does_not_mutate_assets_and_skip_uses_physical_location(
      self,
  ):
    nam4_asset = _asset(
        "raw",
        "nam4-bkt",
        config.KIND_STORAGE_BUCKET,
        "test-project",
        "nam4-bucket",
        "nam4",
    )
    asia_asset = _asset(
        "raw",
        "asia-bkt",
        config.KIND_STORAGE_BUCKET,
        "test-project",
        "asia-bucket",
        "asia",
    )
    local_ds = _asset(
        "raw",
        "local-ds",
        config.KIND_BIGQUERY_DATASET,
        "test-project",
        "orders",
        "us-west1",
    )
    raw = planner.ZoneInfo(
        name="projects/test-project/locations/us-west1/lakes/sales/zones/raw",
        zone_id="raw",
        assets=[nam4_asset, asia_asset, local_ds],
    )
    lake = _lake([raw], location="us-west1")

    planner.build_plans(lake, _opts())
    self.assertEqual("nam4", nam4_asset.location)
    self.assertIsNone(nam4_asset.raw_location)
    self.assertEqual((), nam4_asset.dual_regions)
    self.assertEqual("asia", asia_asset.location)

    skip_res = planner.build_plans(lake, _opts(multi_region_handling="skip"))
    skipped_by_asset = {
        entry["source_asset"]: entry["location"]
        for entry in skip_res.taxonomy["skipped_assets"]
    }
    self.assertEqual(
        {nam4_asset.name: "nam4", asia_asset.name: "asia"},
        skipped_by_asset,
    )
    self.assertEqual("nam4", nam4_asset.location)
    self.assertIsNone(nam4_asset.raw_location)
    self.assertEqual((), nam4_asset.dual_regions)

  def test_biglake_connection_validation_and_location_matching(self):
    for bad in (
        "conn-only",
        "projects/test-project/locations/us-central1/connections/",
    ):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(
            errors.ValidationError, "biglake connection"
        ) as ctx:
          planner.build_plans(_hybrid_lake(), _opts(biglake_connection=bad))
        self.assertIn("--biglake-connection", ctx.exception.hint or "")
    with self.assertRaisesRegex(
        errors.ValidationError, "biglake connection project.*project id"
    ) as ctx:
      planner.build_plans(
          _hybrid_lake(),
          _opts(
              biglake_connection=(
                  "projects/12345/locations/us-central1/connections/c"
              )
          ),
      )
    self.assertIn("project ID", ctx.exception.hint or "")
    with self.assertRaisesRegex(
        errors.ValidationError, "biglake connection location.*location id"
    ):
      planner.build_plans(
          _hybrid_lake(),
          _opts(
              biglake_connection=(
                  "projects/test-project/locations/bad_loc/connections/c"
              )
          ),
      )

    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "regional-bkt",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "regional-bucket",
                "us-central1",
            ),
            _asset(
                "raw",
                "nam4-bkt",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "nam4-bucket",
                "nam4",
            ),
        ],
    )
    conn = "projects/test-project/locations/US-CENTRAL1/connections/c"
    res = planner.build_plans(
        _lake([raw], location="us-west1"), _opts(biglake_connection=conn)
    )
    scans_by_bkt = {
        scan["bucket"]: scan for scan in res.discovery["data_scans"]
    }
    regional = scans_by_bkt["regional-bucket"]
    self.assertEqual("BIGLAKE", regional["publishing"]["table_type"])
    self.assertEqual(conn, regional["publishing"]["connection"])

    nam4 = scans_by_bkt["nam4-bucket"]
    self.assertEqual("EXTERNAL", nam4["publishing"]["table_type"])
    self.assertIsNone(nam4["publishing"]["connection"])
    self.assertEqual("us", nam4["publishing"]["location"])
    self.assertTrue(
        any(
            "falling back to EXTERNAL" in warning and "nam4-bkt" in warning
            for warning in res.warnings
        ),
        msg=res.warnings,
    )
    self.assertTrue(
        any(
            "falling back to EXTERNAL" in notice and "nam4-bkt" in notice
            for notice in res.discovery["notices"]
        ),
        msg=res.discovery["notices"],
    )

  def test_eu_bucket_uses_single_region_while_eu_dataset_keeps_eu_domain(self):
    raw = planner.ZoneInfo(
        name="projects/test-project/locations/eu/lakes/sales/zones/raw",
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "eu-bkt",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "eu-bucket",
                "eu",
            ),
            _asset(
                "raw",
                "eu-ds",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "eu_orders",
                "eu",
            ),
        ],
    )
    res = planner.build_plans(_lake([raw], location="eu"), _opts())
    domains_by_loc = {
        domain["location"]: domain for domain in res.taxonomy["data_domains"]
    }
    self.assertEqual({"eu", "europe-west1"}, set(domains_by_loc))
    self.assertIn(
        "eu-bucket",
        domains_by_loc["europe-west1"]["subdomains"][0]["pending_bindings"][0][
            "resource"
        ],
    )
    self.assertIn(
        "eu_orders",
        domains_by_loc["eu"]["subdomains"][0]["bindings"][0]["resource"],
    )
    scan = res.discovery["data_scans"][0]
    self.assertEqual("europe-west1", scan["location"])
    self.assertEqual("europe-west1", scan["publishing"]["location"])
    self.assertEqual("eu", scan["bucket_location"])
    tb_by_resource = {
        entry["resource"]: entry for entry in res.access["tag_bindings"]
    }
    self.assertEqual(
        "eu",
        tb_by_resource["//storage.googleapis.com/projects/_/buckets/eu-bucket"][
            "location"
        ],
    )
    self.assertEqual(
        "eu",
        tb_by_resource[
            "//bigquery.googleapis.com/projects/test-project/datasets/eu_orders"
        ]["location"],
    )

  def test_target_location_and_lake_location_align_domain_and_scan_location(
      self,
  ):
    raw = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/europe-west4/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        discovery={"enabled": True},
        assets=[
            _asset(
                "raw",
                "us-ds",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "us_orders",
                "us-central1",
            ),
            _asset(
                "raw",
                "eur4-bkt",
                config.KIND_STORAGE_BUCKET,
                "test-project",
                "eur4-bucket",
                "eur4",
            ),
        ],
    )
    res = planner.build_plans(
        _lake([raw], location="europe-west4"),
        _opts(target_location="us-central1"),
    )
    domain_locs = {
        domain["location"] for domain in res.taxonomy["data_domains"]
    }
    self.assertEqual({"us-central1", "europe-west4"}, domain_locs)
    scan = res.discovery["data_scans"][0]
    self.assertEqual("europe-west4", scan["location"])
    self.assertEqual("europe-west4", scan["publishing"]["location"])
    self.assertEqual("eur4", scan["bucket_location"])

  def test_display_name_and_owner_contact_whitespace_are_trimmed(self):
    zone_blank = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        zone_type="RAW",
        display_name="   \t  ",
        assets=[
            _asset(
                "raw",
                "ds1",
                config.KIND_BIGQUERY_DATASET,
                "test-project",
                "orders",
                "us-central1",
            )
        ],
    )
    lake_blank = planner.LakeInfo(
        name="projects/test-project/locations/us-central1/lakes/sales",
        project="test-project",
        location="us-central1",
        lake_id="sales",
        display_name="   ",
        zones=[zone_blank],
    )
    res_blank = planner.build_plans(
        lake_blank,
        _opts(owner_email="  owner@example.com  ", owner_name="  Ada  "),
    )
    self.assertEqual(
        "sales", res_blank.taxonomy["data_domains"][0]["display_name"]
    )
    self.assertEqual(
        "raw",
        res_blank.taxonomy["data_domains"][0]["subdomains"][0]["display_name"],
    )
    self.assertEqual(
        {"email": "owner@example.com", "name": "Ada"},
        res_blank.taxonomy["data_domains"][0]["owner"],
    )
    self.assertEqual(
        "owner@example.com", res_blank.taxonomy["target"]["owner_email"]
    )
    self.assertEqual("Ada", res_blank.taxonomy["target"]["owner_name"])

    long_prefix = ("a" * 199) + " tail"
    zone_long = planner.ZoneInfo(
        name=(
            "projects/test-project/locations/us-central1/lakes/sales/zones/raw"
        ),
        zone_id="raw",
        zone_type="RAW",
        display_name=long_prefix,
        assets=zone_blank.assets,
    )
    lake_long = planner.LakeInfo(
        name="projects/test-project/locations/us-central1/lakes/sales",
        project="test-project",
        location="us-central1",
        lake_id="sales",
        display_name=f"  {long_prefix}  ",
        zones=[zone_long],
    )
    res_long = planner.build_plans(lake_long, _opts(owner_email="   "))
    domain_display = res_long.taxonomy["data_domains"][0]["display_name"]
    sub_display = res_long.taxonomy["data_domains"][0]["subdomains"][0][
        "display_name"
    ]
    self.assertEqual("a" * 199, domain_display)
    self.assertEqual("a" * 199, sub_display)
    self.assertIsNone(res_long.taxonomy["data_domains"][0]["owner"])
    self.assertIsNone(res_long.taxonomy["target"]["owner_email"])


class PreviewIntegrationTest(unittest.TestCase):
  """Preview end-to-end through the fake backend and the CLI."""

  def setUp(self):
    super().setUp()
    self.ws = test_support.Workspace()
    self.addCleanup(self.ws.cleanup)

  def test_preview_is_read_only_and_writes_three_plans(self):
    env, lake = fake_gcp.hybrid_lake()
    result = test_support.preview(env, lake, self.ws)
    self.assertEqual(0, result.exit_code, result.output)
    self.assertEqual([], env.mutating_calls())
    taxonomy = self.ws.read_yaml(self.ws.taxonomy)
    self.assertEqual(config.KIND_TAXONOMY, taxonomy["kind"])
    self.assertEqual(
        {"sales-us", "sales-us-central1"},
        {domain["id"] for domain in taxonomy["data_domains"]},
    )
    state = self.ws.read_state()
    self.assertEqual(["preview"], state["completed_stages"])
    self.assertEqual("us-central1", state["lakes"]["sales"]["region"])
    self.assertEqual(0o600, self.ws.state_mode())
    self.assertIn("hybrid lake", result.stdout)

  def test_preview_fail_mode_exits_non_zero_with_message(self):
    env, lake = fake_gcp.hybrid_lake()
    result = test_support.preview(
        env, lake, self.ws, "--multi-region-handling=fail"
    )
    self.assertEqual(1, result.exit_code)
    self.assertIn("outside the primary location", result.stderr)
    self.assertNotIn("Traceback", result.stderr)

  def test_preview_rerun_after_mutating_stages_warns_and_keeps_resources(self):
    env, lake = fake_gcp.hybrid_lake()
    first = test_support.preview(env, lake, self.ws)
    self.assertEqual(0, first.exit_code, first.output)
    prior_state = state_manager.MigrationState.load(self.ws.state)
    prior_state.record(
        "data_domains",
        "sales-domain",
        {
            "name": (
                "projects/test-project/locations/us-central1/dataDomains/"
                "sales-domain"
            ),
            "action": "created",
        },
    )
    prior_state.mark_stage_complete("run-taxonomy", {"created": 1})
    recorded = self.ws.read_state()["resources"]["data_domains"]
    result = test_support.preview(env, lake, self.ws)
    self.assertEqual(0, result.exit_code, result.output)
    self.assertIn("already records completed stages", result.stderr)
    self.assertIn("run-taxonomy", result.stderr)
    state = self.ws.read_state()
    self.assertEqual(recorded, state["resources"]["data_domains"])
    self.assertEqual(["preview", "run-taxonomy"], state["completed_stages"])

  def test_preview_missing_lake_is_actionable(self):
    env = fake_gcp.FakeGcp()
    result = test_support.preview(
        env, "projects/test-project/locations/us-central1/lakes/nope", self.ws
    )
    self.assertEqual(1, result.exit_code)
    self.assertIn("was not found", result.stderr)
    self.assertIn("hint:", result.stderr)

  def test_preview_tolerates_unreadable_iam_policies(self):
    env, lake = fake_gcp.hybrid_lake()
    env.fail(
        r":getIamPolicy$",
        fake_gcp.permission_error("dataplex.lakes.getIamPolicy"),
        times=None,
    )
    result = test_support.preview(env, lake, self.ws)
    self.assertEqual(0, result.exit_code, result.output)
    self.assertIn("could not read the IAM policy", result.stdout)
    access = self.ws.read_yaml(self.ws.access)
    self.assertEqual([], access["iam_policy_updates"]["bindings"])

  def test_preview_handles_deleted_dataset(self):
    env, lake = fake_gcp.hybrid_lake()
    env.datasets.clear()
    result = test_support.preview(env, lake, self.ws)
    self.assertEqual(0, result.exit_code, result.output)
    taxonomy = self.ws.read_yaml(self.ws.taxonomy)
    self.assertEqual(1, len(taxonomy["skipped_assets"]))
    self.assertIn("no longer exists", taxonomy["skipped_assets"][0]["reason"])

  def test_project_id_trio_is_accepted(self):
    env, _ = fake_gcp.single_region_lake()
    result = test_support.run_cli(
        env,
        [
            "preview",
            "--project_id=test-project",
            "--location=us-central1",
            "--lake_id=finance",
            f"--output_dir={self.ws.dir}",
            "--owner_email=o@example.com",
        ],
    )
    self.assertEqual(0, result.exit_code, result.output)

  def test_lake_name_from_args_resolves_flags_and_rejects_missing(self):
    parser = migrate.build_parser()
    lake_args = parser.parse_args([
        "preview",
        "--lake=projects/src-proj/locations/us-central1/lakes/sales",
        "--owner-email=o@example.com",
    ])
    self.assertEqual(
        "projects/src-proj/locations/us-central1/lakes/sales",
        preview._lake_name_from_args(lake_args),
    )

    trio_args = parser.parse_args([
        "preview",
        "--project-id=src-proj",
        "--location=europe-west1",
        "--lake-id=eu-sales",
        "--owner-email=o@example.com",
    ])
    self.assertEqual(
        "projects/src-proj/locations/europe-west1/lakes/eu-sales",
        preview._lake_name_from_args(trio_args),
    )

    missing_args = parser.parse_args([
        "preview",
        "--project-id=src-proj",
        "--location=us-central1",
        "--owner-email=o@example.com",
    ])
    with self.assertRaisesRegex(errors.UsageError, "preview requires --lake"):
      preview._lake_name_from_args(missing_args)

  def test_default_clients_factory_resolves_preview_quota_project(self):
    parser = migrate.build_parser()
    cases = [
        (
            [
                "preview",
                "--lake=projects/lake-proj/locations/us-central1/lakes/sales",
                "--owner-email=o@example.com",
            ],
            "lake-proj",
            None,
        ),
        (
            [
                "preview",
                "--project-id=flag-proj",
                "--location=us-central1",
                "--lake-id=sales",
                "--owner-email=o@example.com",
            ],
            "flag-proj",
            None,
        ),
        (
            [
                "preview",
                "--lake=projects/lake-proj/locations/us-central1/lakes/sales",
                "--target-project=target-proj",
                "--owner-email=o@example.com",
            ],
            "target-proj",
            None,
        ),
        (
            [
                "preview",
                "--lake=projects/lake-proj/locations/us-central1/lakes/sales",
                "--target-project=target-proj",
                "--quota-project=quota-proj",
                "--impersonate-service-account=sa@p.iam.gserviceaccount.com",
                "--owner-email=o@example.com",
            ],
            "quota-proj",
            "sa@p.iam.gserviceaccount.com",
        ),
        (
            ["run-taxonomy", "--config=proposed_taxonomy.yaml"],
            None,
            None,
        ),
    ]
    for argv, expected_quota, expected_sa in cases:
      with self.subTest(argv=argv):
        args = parser.parse_args(argv)
        sentinel = object()
        with mock.patch.object(
            gcp_api, "default_clients", autospec=True, return_value=sentinel
        ) as mock_default_clients:
          clients = migrate._default_clients_factory(args)
        self.assertIs(sentinel, clients)
        mock_default_clients.assert_called_once_with(
            expected_quota, expected_sa
        )

  def test_foreign_project_bucket_resolved_via_project_number(self):
    env = fake_gcp.FakeGcp("test-project", "123456789012")
    env.add_project("foreign-bucket-proj", "999888777666")
    lake_name = env.add_lake(
        "test-project", "us-central1", "sales", display_name="Sales"
    )
    raw = env.add_zone(lake_name, "raw", "RAW")
    asset_name = f"{raw}/assets/foreign-bkt-asset"
    env.assets[asset_name] = {
        "name": asset_name,
        "resourceSpec": {
            "type": "STORAGE_BUCKET",
            "name": "projects/_/buckets/foreign-bkt",
        },
        "resourceStatus": {"state": "READY"},
        "discoverySpec": {"enabled": True, "schedule": "0 * * * *"},
    }
    env.buckets["foreign-bkt"] = {
        "name": "foreign-bkt",
        "location": "US-CENTRAL1",
        "locationType": "region",
        "projectNumber": "999888777666",
    }
    env.set_iam(
        raw,
        [{
            "role": "roles/dataplex.dataReader",
            "members": ["group:readers@example.com"],
        }],
    )

    warnings = []
    lake = preview.collect_lake(env.clients(), lake_name, warnings)
    self.assertEqual([], warnings)
    self.assertEqual(1, len(lake.assets))
    self.assertEqual("foreign-bucket-proj", lake.assets[0].resource.project)

    # Without --org-id, cross-project bucket ownership is caught in build_plans.
    with self.assertRaisesRegex(
        errors.ValidationError, "foreign-bucket-proj"
    ) as ctx:
      planner.build_plans(lake, _opts())
    self.assertIn("--org-id", ctx.exception.hint or "")

    # With --org-id, allowed_projects, IAM target and DataScan resource all use
    # foreign-bucket-proj.
    plan_res = planner.build_plans(lake, _opts(org_id="987654321"))
    self.assertEqual(
        ["foreign-bucket-proj", "test-project"],
        plan_res.access["allowed_projects"],
    )
    iam_bindings = plan_res.access["iam_policy_updates"]["bindings"]
    self.assertEqual(1, len(iam_bindings))
    self.assertEqual(
        "projects/foreign-bucket-proj", iam_bindings[0]["resource"]
    )
    self.assertEqual("roles/storage.objectViewer", iam_bindings[0]["role"])
    scan = plan_res.discovery["data_scans"][0]
    self.assertEqual(
        "//storage.googleapis.com/projects/foreign-bucket-proj/buckets/"
        "foreign-bkt",
        scan["resource"],
    )

  def test_collect_lake_extracts_custom_dual_region_buckets(self):
    env = fake_gcp.FakeGcp()
    lake_name = env.add_lake("test-project", "us-central1", "sales")
    raw = env.add_zone(lake_name, "raw", "RAW")
    env.add_bucket_asset(
        raw,
        "asia-dual",
        "asia-dual-bkt",
        location="ASIA",
        custom_locations=["ASIA-EAST1", "ASIA-NORTHEAST1"],
    )
    env.add_bucket_asset(
        raw,
        "eu-dual",
        "eu-dual-bkt",
        location="EU",
        custom_locations=["EUROPE-WEST2", "EUROPE-WEST6"],
    )
    env.add_bucket_asset(raw, "asia-mr", "asia-mr-bkt", location="ASIA")

    warnings = []
    lake = preview.collect_lake(env.clients(), lake_name, warnings)
    self.assertEqual([], warnings)
    by_id = {asset.asset_id: asset for asset in lake.assets}
    self.assertEqual("asia", by_id["asia-dual"].location)
    self.assertEqual(
        ("asia-east1", "asia-northeast1"), by_id["asia-dual"].dual_regions
    )
    self.assertEqual("eu", by_id["eu-dual"].location)
    self.assertEqual(
        ("europe-west2", "europe-west6"), by_id["eu-dual"].dual_regions
    )
    self.assertEqual("asia", by_id["asia-mr"].location)
    self.assertEqual((), by_id["asia-mr"].dual_regions)

    res = test_support.preview(env, lake_name, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    taxonomy = self.ws.read_yaml(self.ws.taxonomy)
    self.assertEqual(
        ["asia-mr-bkt"],
        [
            entry["resource"].split("/")[-1]
            for entry in taxonomy["skipped_assets"]
        ],
    )
    discovery = self.ws.read_yaml(self.ws.discovery)
    scans = {scan["bucket"]: scan for scan in discovery["data_scans"]}
    self.assertEqual({"asia-dual-bkt", "eu-dual-bkt"}, set(scans))
    self.assertEqual("asia-east1", scans["asia-dual-bkt"]["location"])
    self.assertEqual("europe-west2", scans["eu-dual-bkt"]["location"])

  def test_preview_fails_fast_on_vpc_sc_and_unauthenticated(self):
    url_patterns = (
        ("dataplex_iam", r"dataplex\.googleapis\.com/.*:getIamPolicy$"),
        ("storage_bucket", r"storage\.googleapis\.com/storage/v1/b/"),
        ("bigquery_dataset", r"bigquery\.googleapis\.com/bigquery/v2/"),
        (
            "crm_get_project",
            r"cloudresourcemanager\.googleapis\.com/v3/projects/",
        ),
        (
            "crm_policy_size",
            (
                r"cloudresourcemanager\.googleapis\.com/v1/projects/"
                r".*:getIamPolicy$"
            ),
        ),
    )
    failures = (
        ("vpc_sc", fake_gcp.vpc_sc_error(), "VPC Service Controls"),
        (
            "unauthenticated",
            fake_gcp.error_response(
                401, "missing credentials", "UNAUTHENTICATED"
            ),
            "missing credentials",
        ),
    )
    for err_name, response, expected_text in failures:
      for endpoint_name, pattern in url_patterns:
        with self.subTest(error=err_name, endpoint=endpoint_name):
          env, lake_name = fake_gcp.hybrid_lake()
          env.fail(pattern, response, times=None)
          with test_support.Workspace() as ws:
            res = test_support.preview(env, lake_name, ws)
          self.assertEqual(1, res.exit_code, res.output)
          self.assertIn(expected_text, res.stderr)

  def test_foreign_bucket_project_lookup_failure_is_cached(self):
    env = fake_gcp.FakeGcp("test-project", "123456789012")
    lake_name = env.add_lake("test-project", "us-central1", "sales")
    raw = env.add_zone(lake_name, "raw", "RAW")
    env.add_bucket_asset(raw, "b1", "foreign-bkt-1", "US-CENTRAL1")
    env.add_bucket_asset(raw, "b2", "foreign-bkt-2", "US-CENTRAL1")
    env.buckets["foreign-bkt-1"]["projectNumber"] = "999888777666"
    env.buckets["foreign-bkt-2"]["projectNumber"] = "999888777666"

    warnings = []
    preview.collect_lake(env.clients(), lake_name, warnings)
    self.assertEqual(1, len(warnings), msg=warnings)
    self.assertIn("999888777666", warnings[0])
    rpc_calls = env.calls_matching(
        r"cloudresourcemanager\.googleapis\.com/v3/projects/999888777666$"
    )
    self.assertEqual(1, len(rpc_calls))

  def test_numeric_bigquery_dataset_project_is_resolved_or_skipped(self):
    env = fake_gcp.FakeGcp("test-project", "123456789012")
    lake_name = env.add_lake("test-project", "us-central1", "sales")
    raw = env.add_zone(lake_name, "raw", "RAW")
    env.add_dataset_asset(
        raw, "ds-ref", "orders_ref", "US-CENTRAL1", project="123456789012"
    )
    env.datasets[("123456789012", "orders_ref")]["datasetReference"] = {
        "projectId": "test-project",
        "datasetId": "orders_ref",
    }
    env.add_dataset_asset(
        raw, "ds-crm", "orders_crm", "US-CENTRAL1", project="123456789012"
    )
    env.add_dataset_asset(
        raw, "ds-bad", "orders_bad", "US-CENTRAL1", project="999888777666"
    )
    env.add_dataset_asset(
        raw, "ds-bad-2", "orders_bad_2", "US-CENTRAL1", project="999888777666"
    )
    bk_bad_name = env.add_bucket_asset(raw, "bk-bad", "raw-bad", "US-CENTRAL1")
    env.assets[bk_bad_name]["resourceSpec"][
        "name"
    ] = "projects/999888777666/buckets/raw-bad"
    env.buckets["raw-bad"]["projectNumber"] = "0"

    res = test_support.preview(env, lake_name, self.ws)
    self.assertEqual(0, res.exit_code, res.output)
    taxonomy = self.ws.read_yaml(self.ws.taxonomy)
    skipped_ids = {
        s["source_asset"].split("/")[-1]: s for s in taxonomy["skipped_assets"]
    }
    for asset_id in ("ds-bad", "ds-bad-2", "bk-bad"):
      self.assertIn(asset_id, skipped_ids)
      self.assertIsNone(skipped_ids[asset_id]["location"])
      self.assertIn("999888777666", skipped_ids[asset_id]["reason"])
      self.assertTrue(
          any(
              f"/assets/{asset_id}:" in warning
              and "the asset will be skipped" in warning
              for warning in taxonomy["warnings"]
          ),
          msg=taxonomy["warnings"],
      )
    access = self.ws.read_yaml(self.ws.access)
    self.assertNotIn("999888777666", access["allowed_projects"])
    resources = [entry["resource"] for entry in access["tag_bindings"]]
    self.assertIn(
        "//bigquery.googleapis.com/projects/test-project/datasets/orders_ref",
        resources,
    )
    self.assertIn(
        "//bigquery.googleapis.com/projects/test-project/datasets/orders_crm",
        resources,
    )
    self.assertFalse(
        any("999888777666" in resource for resource in resources),
        msg=resources,
    )
    self.assertEqual(
        1,
        len(
            env.calls_matching(
                r"cloudresourcemanager\.googleapis\.com/v3/projects/999888777666$"
            )
        ),
    )

  def test_preview_mismatched_state_aborts_before_overwriting_plans(self):
    env, lake_a = fake_gcp.hybrid_lake()
    lake_b = env.add_lake("test-project", "us-central1", "other")
    first = test_support.preview(env, lake_a, self.ws)
    self.assertEqual(0, first.exit_code, first.output)
    with open(self.ws.taxonomy, encoding="utf-8") as handle:
      orig_taxonomy = handle.read()
    with open(self.ws.discovery, encoding="utf-8") as handle:
      orig_discovery = handle.read()
    with open(self.ws.access, encoding="utf-8") as handle:
      orig_access = handle.read()
    with open(self.ws.state, encoding="utf-8") as handle:
      orig_state = handle.read()
    os.chmod(self.ws.state, 0o644)

    calls_before = len(env.calls)
    mismatch_lake = test_support.preview(env, lake_b, self.ws)
    self.assertEqual(1, mismatch_lake.exit_code)
    self.assertIn("tracks lake", mismatch_lake.stderr)
    self.assertEqual(calls_before, len(env.calls))

    mismatch_proj = test_support.preview(
        env, lake_a, self.ws, "--target-project=other-project"
    )
    self.assertEqual(1, mismatch_proj.exit_code)
    self.assertIn("belongs to project", mismatch_proj.stderr)
    self.assertEqual(calls_before, len(env.calls))

    self.assertEqual(0o644, self.ws.state_mode())
    with open(self.ws.taxonomy, encoding="utf-8") as handle:
      self.assertEqual(orig_taxonomy, handle.read())
    with open(self.ws.discovery, encoding="utf-8") as handle:
      self.assertEqual(orig_discovery, handle.read())
    with open(self.ws.access, encoding="utf-8") as handle:
      self.assertEqual(orig_access, handle.read())
    with open(self.ws.state, encoding="utf-8") as handle:
      self.assertEqual(orig_state, handle.read())

  def test_preview_and_stage_cross_flag_validation(self):
    lake = "projects/test-project/locations/us-central1/lakes/sales"
    invalid_cases = (
        (
            "whitespace_owner_email",
            ["preview", f"--lake={lake}", "--owner-email=   "],
            "--owner-email",
        ),
        (
            "lake_with_project_id",
            [
                "preview",
                f"--lake={lake}",
                "--project-id=test-project",
                "--owner-email=o@example.com",
            ],
            "not both",
        ),
        (
            "lake_with_location",
            [
                "preview",
                f"--lake={lake}",
                "--location=us-central1",
                "--owner-email=o@example.com",
            ],
            "not both",
        ),
        (
            "lake_with_lake_id",
            [
                "preview",
                f"--lake={lake}",
                "--lake-id=sales",
                "--owner-email=o@example.com",
            ],
            "not both",
        ),
        (
            "zero_max_bindings",
            [
                "preview",
                f"--lake={lake}",
                "--owner-email=o@example.com",
                "--max-bindings-per-domain=0",
            ],
            "--max-bindings-per-domain",
        ),
        (
            "excessive_max_bindings",
            [
                "preview",
                f"--lake={lake}",
                "--owner-email=o@example.com",
                (
                    "--max-bindings-per-domain="
                    f"{config.MAX_BINDINGS_PER_DOMAIN + 1}"
                ),
            ],
            "--max-bindings-per-domain",
        ),
        (
            "taxonomy_zero_workers",
            ["run-taxonomy", "--config=x.yaml", "--max-workers=0"],
            "--max-workers",
        ),
        (
            "gcs_negative_workers",
            ["run-gcs-migration", "--config=x.yaml", "--max-workers=-1"],
            "--max-workers",
        ),
        (
            "access_zero_workers",
            ["run-access-control", "--config=x.yaml", "--max-workers=0"],
            "--max-workers",
        ),
    )
    for name, argv, expected_err in invalid_cases:
      with self.subTest(case=name):
        res = test_support.run_cli(None, argv)
        self.assertEqual(2, res.exit_code, res.output)
        self.assertIn(expected_err, res.stderr)


if __name__ == "__main__":
  unittest.main()
