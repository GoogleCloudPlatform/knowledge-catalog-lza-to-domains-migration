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
"""Unit tests for identifier derivation and resource name parsing."""

import types
from typing import Any
import unittest

import config
import errors
import naming


class ValidateResourceIdTest(unittest.TestCase):

  def test_accepts_one_char_and_63_char_ids(self):
    self.assertEqual("a", naming.validate_resource_id("a"))
    long_id = "a" * 63
    self.assertEqual(long_id, naming.validate_resource_id(long_id))

  def test_rejects_64_chars(self):
    with self.assertRaisesRegex(errors.ValidationError, "64 characters"):
      naming.validate_resource_id("a" * 64)

  def test_rejects_uppercase_unicode_and_bad_edges(self):
    for bad in ("UPPER", "zoné", "-lead", "trail-", "1num", "", "abc\n"):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(errors.ValidationError, "resource id"):
          naming.validate_resource_id(bad)

  def test_field_name_parameter_appears_in_error_messages(self):
    with self.assertRaisesRegex(errors.ValidationError, "custom domain id"):
      naming.validate_resource_id("BAD", field_name="custom domain id")
    with self.assertRaisesRegex(errors.ValidationError, "custom project"):
      naming.validate_project_id("BAD", field_name="custom project")
    with self.assertRaisesRegex(errors.ValidationError, "custom org"):
      naming.validate_org_id("BAD", field_name="custom org")
    with self.assertRaisesRegex(errors.ValidationError, "custom location"):
      naming.validate_location("BAD", field_name="custom location")


class MakeIdTest(unittest.TestCase):

  def test_short_ids_are_joined_verbatim(self):
    self.assertEqual(
        "sales-us-central1", naming.make_id("sales", "us-central1")
    )
    self.assertEqual("sales", naming.make_id("sales"))

  def test_long_ids_keep_suffix_and_add_digest(self):
    base = "x" * 70
    derived = naming.make_id(base, "us-central1")
    self.assertLessEqual(len(derived), config.MAX_RESOURCE_ID_LENGTH)
    self.assertTrue(derived.endswith("-us-central1"))
    self.assertNotIn("--", derived)
    naming.validate_resource_id(derived)

  def test_truncation_is_deterministic_and_collision_resistant(self):
    a = naming.make_id("a" * 80 + "1", "eu")
    b = naming.make_id("a" * 80 + "2", "eu")
    self.assertEqual(a, naming.make_id("a" * 80 + "1", "eu"))
    self.assertNotEqual(a, b)

  def test_sanitizes_uppercase_and_symbols(self):
    self.assertEqual("my-lake-2", naming.sanitize_id("My Lake_2"))
    self.assertEqual("m-123", naming.sanitize_id("123"))
    derived = naming.make_id("My Lake_2")
    self.assertTrue(derived.startswith("my-lake-2-"))
    naming.validate_resource_id(derived)
    numeric = naming.make_id("123")
    self.assertTrue(numeric.startswith("m-123-"))
    self.assertNotEqual(naming.make_id("m-123"), numeric)

  def test_lossy_sanitization_prevents_collisions(self):
    variants = (
        "total-legit-id-1",
        "total_legit_id_1",
        "Total_legit_id_1",
        "total--legit--id--1",
    )
    derived = [naming.make_id(item) for item in variants]
    self.assertEqual("total-legit-id-1", derived[0])
    self.assertEqual(len(variants), len(set(derived)))
    for item in derived:
      naming.validate_resource_id(item)

    long_variants = (
        "a" * 60 + "_bcde",
        "a" * 60 + "-bcde",
        "A" * 60 + "_bcde",
    )
    long_derived = [naming.make_id(item, "eu") for item in long_variants]
    self.assertEqual(len(long_variants), len(set(long_derived)))

    tag_variants = (
        naming.make_tag_short_name("proj-1", "lake-a"),
        naming.make_tag_short_name("proj_1", "lake-a"),
        naming.make_tag_short_name("Proj_1", "lake-a"),
    )
    self.assertEqual("proj-1__lake-a", tag_variants[0])
    self.assertEqual(3, len(set(tag_variants)))

  def test_make_tag_short_name_prevents_hyphen_collisions_and_cleans_edges(
      self,
  ):
    first = naming.make_tag_short_name("sales", "raw", "us-orders")
    second = naming.make_tag_short_name("sales", "raw-us", "orders")
    self.assertEqual("sales__raw__us-orders", first)
    self.assertEqual("sales__raw-us__orders", second)
    self.assertNotEqual(first, second)

    # Truncation landing on "_" or "__" strips trailing hyphens/underscores.
    split_one = naming.make_tag_short_name("a" * 55, "bbbbbbbbbb")
    split_two = naming.make_tag_short_name("a" * 54, "bbbbbbbbbb")
    for value in (split_one, split_two):
      self.assertLessEqual(len(value), config.MAX_TAG_SHORT_NAME_LENGTH)
      self.assertNotIn("_-", value)
      self.assertRegex(value, r"^[a-z0-9]+-[0-9a-f]{6}$")

    self.assertEqual("x-e3b0c4", naming.make_tag_short_name("", ""))
    with self.assertRaisesRegex(errors.ValidationError, "too long"):
      naming.make_tag_short_name("Too_Long", max_len=5)

  def test_shard_suffix_preserved_for_63_char_subdomain(self):
    sub = naming.make_id("z" * 63)
    sharded = naming.make_id(sub, "shard-2")
    self.assertTrue(sharded.endswith("-shard-2"))
    self.assertLessEqual(len(sharded), 63)


class ParsingTest(unittest.TestCase):

  def test_parse_lake_name(self):
    ref = naming.parse_lake_name(
        "projects/proj-1/locations/us-central1/lakes/l"
    )
    self.assertEqual(
        ("proj-1", "us-central1", "l"), (ref.project, ref.location, ref.lake_id)
    )
    self.assertEqual("projects/proj-1/locations/us-central1/lakes/l", ref.name)

  def test_parse_lake_name_rejects_garbage(self):
    cases = (
        ("lakes/l", "not a lake resource name"),
        ("projects/proj-1/locations/us/lakes/l/zones/z", "not a lake resource"),
        ("projects/proj-1/locations/us/lakes/l\n", "not a lake resource"),
        ("projects/p/locations/us/lakes/l", "lake project"),
        ("projects/123456789012/locations/us/lakes/l", "lake project"),
        ("projects/proj-1/locations/-us/lakes/l", "lake location"),
        ("projects/proj-1/locations/us/lakes/UP", "lake id"),
    )
    for bad, msg_re in cases:
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(errors.ValidationError, msg_re):
          naming.parse_lake_name(bad)

  def test_zone_and_asset_id_from_name(self):
    zone_name = "projects/proj-1/locations/us-central1/lakes/sales/zones/raw-1"
    self.assertEqual("raw-1", naming.zone_id_from_name(zone_name))
    asset_name = f"{zone_name}/assets/orders-1"
    self.assertEqual("orders-1", naming.asset_id_from_name(asset_name))

    for bad in (
        "projects/proj-1/locations/us/lakes/sales",
        f"{zone_name}\n",
    ):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(
            errors.ValidationError, "not a zone resource name"
        ):
          naming.zone_id_from_name(bad)

    for bad in (zone_name, f"{asset_name}\n"):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(
            errors.ValidationError, "not an asset resource name"
        ):
          naming.asset_id_from_name(bad)

    with self.assertRaisesRegex(errors.ValidationError, "zone id"):
      naming.zone_id_from_name(
          "projects/proj-1/locations/us-central1/lakes/sales/zones/BAD"
      )
    with self.assertRaisesRegex(errors.ValidationError, "asset id"):
      naming.asset_id_from_name(f"{zone_name}/assets/-bad")

  def test_data_domain_and_scan_names(self):
    self.assertEqual(
        "projects/proj-1/locations/us-central1/dataDomains/sales",
        naming.data_domain_name("proj-1", "us-central1", "sales"),
    )
    self.assertEqual(
        "projects/proj-1/locations/us-central1/dataScans/disc-b",
        naming.data_scan_name("proj-1", "us-central1", "disc-b"),
    )

  def test_bare_bucket_name_uses_default_project(self):
    # Real API behaviour: STORAGE_BUCKET assets expose only the bucket name.
    ref = naming.parse_asset_resource(
        config.KIND_STORAGE_BUCKET,
        "my-bucket",
        default_project="lake-project-1",
    )
    self.assertEqual(
        ("lake-project-1", "my-bucket"), (ref.project, ref.short_name)
    )
    with self.assertRaisesRegex(errors.ValidationError, "expected format"):
      naming.parse_asset_resource(config.KIND_STORAGE_BUCKET, "my-bucket")
    for bad in ("my-bucket\n", "my-bucket#frag", "my bucket"):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(errors.ValidationError, "expected format"):
          naming.parse_asset_resource(
              config.KIND_STORAGE_BUCKET, bad, default_project="lake-project-1"
          )

  def test_asset_resources(self):
    bucket = naming.parse_asset_resource(
        config.KIND_STORAGE_BUCKET, "projects/proj-1/buckets/bkt-1"
    )
    self.assertEqual(
        "//storage.googleapis.com/projects/_/buckets/bkt-1", bucket.full_name
    )
    self.assertEqual(
        "//storage.googleapis.com/projects/proj-1/buckets/bkt-1",
        bucket.scan_resource_name,
    )
    self.assertEqual("projects/proj-1/buckets/bkt-1", bucket.spec_name)

    wildcard_bucket = naming.parse_asset_resource(
        config.KIND_STORAGE_BUCKET, "projects/_/buckets/bkt-1"
    )
    self.assertEqual("_", wildcard_bucket.project)

    numbered_bucket = naming.parse_asset_resource(
        config.KIND_STORAGE_BUCKET, "projects/123456789012/buckets/bkt-1"
    )
    self.assertEqual("123456789012", numbered_bucket.project)

    dataset = naming.parse_asset_resource(
        config.KIND_BIGQUERY_DATASET, "projects/proj-1/datasets/d1"
    )
    self.assertEqual(
        "//bigquery.googleapis.com/projects/proj-1/datasets/d1",
        dataset.full_name,
    )
    self.assertEqual(dataset.full_name, dataset.scan_resource_name)
    self.assertEqual("projects/proj-1/datasets/d1", dataset.spec_name)
    self.assertEqual(
        dataset, naming.parse_full_resource_name(dataset.full_name)
    )
    self.assertIsNone(naming.parse_full_resource_name("//pubsub/topics/t"))

    for bad_bucket in (
        "projects/p/buckets/bkt-1",
        "projects/0/buckets/bkt-1",
        "projects/proj-1/buckets/b1",
        "projects/proj-1/buckets/bkt#1",
        "projects/proj-1/buckets/bkt?1",
        "projects/proj-1/buckets/bkt 1",
        "projects/proj-1/buckets/bkt-1\n",
    ):
      with self.subTest(bad_bucket=bad_bucket):
        with self.assertRaisesRegex(errors.ValidationError, "expected format"):
          naming.parse_asset_resource(config.KIND_STORAGE_BUCKET, bad_bucket)

    for bad_ds in (
        "projects/p/datasets/d1",
        "projects/_/datasets/d1",
        "projects/0/datasets/d1",
        "projects/proj-1/datasets/d#1",
        "projects/proj-1/datasets/d?1",
        "projects/proj-1/datasets/d 1",
        "projects/proj-1/datasets/d1\n",
    ):
      with self.subTest(bad_ds=bad_ds):
        with self.assertRaisesRegex(errors.ValidationError, "expected format"):
          naming.parse_asset_resource(config.KIND_BIGQUERY_DATASET, bad_ds)

    for bad_full in (
        "//storage.googleapis.com/projects/p/buckets/bkt-1",
        "//storage.googleapis.com/projects/_/buckets/b1",
        "//storage.googleapis.com/projects/_/buckets/bkt#1",
        "//storage.googleapis.com/projects/_/buckets/bkt-1\n",
        "//bigquery.googleapis.com/projects/p/datasets/d1",
        "//bigquery.googleapis.com/projects/_/datasets/d1",
        "//bigquery.googleapis.com/projects/proj-1/datasets/ds?x=1",
        "//bigquery.googleapis.com/projects/proj-1/datasets/d1\n",
    ):
      with self.subTest(bad_full=bad_full):
        self.assertIsNone(naming.parse_full_resource_name(bad_full))

    with self.assertRaisesRegex(errors.ValidationError, "unsupported asset"):
      naming.parse_asset_resource("SPANNER_DATABASE", "projects/proj-1/dbs/d")

  def test_locations(self):
    self.assertEqual("us-central1", naming.normalize_location("US-CENTRAL1"))
    self.assertIsNone(naming.normalize_location(None))
    self.assertTrue(naming.is_region("europe-west1"))
    self.assertFalse(naming.is_region("us"))
    self.assertFalse(naming.is_region("nam4"))
    for good in ("us", "us-central1", "nam4"):
      self.assertEqual(good, naming.validate_location(good))
    for bad in ("--", "-us", "us-", "a", "a" * 41, "us-central1\n", "US"):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(errors.ValidationError, "location id"):
          naming.validate_location(bad)

  def test_project_ids(self):
    self.assertEqual(
        "my-project-123", naming.validate_project_id("my-project-123")
    )
    for bad in (
        "123456789012",
        "projects/*",
        "*",
        "UP",
        "a",
        "short",
        "trail-",
        "evil project",
        "my-proj-1\n",
    ):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(errors.ValidationError, "project id"):
          naming.validate_project_id(bad)

  def test_project_id_validation(self):
    self.assertEqual("proj-1", naming.validate_project_id("proj-1"))
    with self.assertRaisesRegex(
        errors.ValidationError, "numeric project numbers are not accepted"
    ):
      naming.validate_project_id("123456789012")
    self.assertTrue(
        naming.same_resource(
            "projects/proj-1/locations/us/dataDomains/d",
            "projects/123456789012/locations/us/dataDomains/d",
        )
    )

  def test_regional_crm_api_validation(self):
    self.assertEqual(
        "https://us-central1-cloudresourcemanager.googleapis.com/v3",
        config.regional_crm_api("us-central1"),
    )
    self.assertEqual(
        "https://us-cloudresourcemanager.googleapis.com/v3",
        config.regional_crm_api("US"),
    )
    self.assertEqual(config.CRM_V3_API, config.regional_crm_api())
    self.assertEqual(config.CRM_V3_API, config.regional_crm_api(None))
    self.assertEqual(config.CRM_V3_API, config.regional_crm_api("global"))
    self.assertEqual(config.CRM_V3_API, config.regional_crm_api(" GLOBAL "))
    self.assertEqual(config.CRM_V3_API, config.regional_crm_api(""))
    for bad in (
        "--",
        "-us",
        "us-",
        "a",
        "attacker.example#",
        "attacker.example/v3#",
        "us_central1",
        "us central1",
        "https://evil.example",
    ):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(errors.ValidationError, "location id"):
          config.regional_crm_api(bad)

  def test_org_ids(self):
    self.assertEqual("123456789012", naming.validate_org_id("123456789012"))
    for bad in (
        "",
        "0",
        "000",
        "0123",
        "organizations/123",
        "abc",
        "123\n",
        "1" * 31,
    ):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(
            errors.ValidationError,
            "must be a positive 1-30 digit numeric ID",
        ):
          naming.validate_org_id(bad)


class SameResourceTest(unittest.TestCase):

  def test_project_number_form_is_equivalent(self):
    by_id = "projects/my-proj-123/locations/us/dataDomains/d"
    by_number = "projects/804147475684/locations/us/dataDomains/d"
    self.assertTrue(naming.same_resource(by_id, by_number))
    self.assertTrue(naming.same_resource(by_id, by_id))
    self.assertTrue(naming.same_resource(None, None))
    self.assertTrue(naming.same_resource("", None))
    self.assertTrue(naming.same_resource(None, ""))
    self.assertTrue(naming.same_resource("", ""))
    self.assertFalse(naming.same_resource(by_id, ""))
    self.assertFalse(
        naming.same_resource(by_id, by_number.replace("/d", "/other"))
    )
    self.assertFalse(
        naming.same_resource(by_id, "projects/x/locations/eu/dataDomains/d")
    )
    self.assertFalse(naming.same_resource(by_id, None))

  def test_project_numbers_disambiguates_cross_project_resources(self):
    nums = {"project-x": "111111111111", "project-y": "222222222222"}
    ds_x_num = "//bigquery.googleapis.com/projects/111111111111/datasets/ds"
    ds_x_id = "//bigquery.googleapis.com/projects/project-x/datasets/ds"
    ds_y_id = "//bigquery.googleapis.com/projects/project-y/datasets/ds"
    ds_z_id = "//bigquery.googleapis.com/projects/project-z/datasets/ds"
    ds_z_num = "//bigquery.googleapis.com/projects/333333333333/datasets/ds"

    self.assertTrue(
        naming.same_resource(ds_x_num, ds_x_id, project_numbers=nums)
    )
    self.assertFalse(
        naming.same_resource(ds_x_num, ds_y_id, project_numbers=nums)
    )
    # Reverse lookup rejects an unknown ID paired with a number owned elsewhere.
    self.assertFalse(
        naming.same_resource(ds_x_num, ds_z_id, project_numbers=nums)
    )
    # Unmapped IDs and numbers still fall back to structural compatibility.
    self.assertTrue(
        naming.same_resource(ds_z_num, ds_z_id, project_numbers=nums)
    )
    self.assertFalse(
        naming.same_resource(
            "projects/111111111111/locations/us/dataDomains/d",
            "projects/project-y/locations/us/dataDomains/d",
            project_numbers=nums,
        )
    )
    self.assertTrue(
        naming.same_resource(
            "//storage.googleapis.com/projects/_/buckets/raw-b",
            "//storage.googleapis.com/projects/project-y/buckets/raw-b",
            project_numbers=nums,
        )
    )

  def test_distinct_projects_or_non_project_prefixes_do_not_match(self):
    self.assertFalse(
        naming.same_resource(
            "projects/proj-a/locations/us/dataDomains/d",
            "projects/proj-b/locations/us/dataDomains/d",
        )
    )
    self.assertFalse(
        naming.same_resource(
            "projects/111111/locations/us/dataDomains/d",
            "projects/222222/locations/us/dataDomains/d",
        )
    )
    self.assertFalse(
        naming.same_resource(
            "organizations/804147475684/locations/us/dataDomains/d",
            "projects/my-proj-123/locations/us/dataDomains/d",
        )
    )
    self.assertFalse(
        naming.same_resource(
            "projects//locations/us/dataDomains/d",
            "projects/804147475684/locations/us/dataDomains/d",
        )
    )
    for bad_project in ("0", "²", "_"):
      with self.subTest(bad_project=bad_project):
        other = (
            "projects/804147475684/locations/us/dataDomains/d"
            if bad_project == "_"
            else "projects/my-proj-123/locations/us/dataDomains/d"
        )
        self.assertFalse(
            naming.same_resource(
                f"projects/{bad_project}/locations/us/dataDomains/d",
                other,
            )
        )
        self.assertFalse(
            naming.same_resource(
                other,
                f"projects/{bad_project}/locations/us/dataDomains/d",
            )
        )

  def test_full_bucket_and_dataset_uris_match_across_project_forms(self):
    self.assertTrue(
        naming.same_resource(
            "//storage.googleapis.com/projects/804147475684/buckets/raw-b",
            "//storage.googleapis.com/projects/my-proj-123/buckets/raw-b",
        )
    )
    self.assertTrue(
        naming.same_resource(
            "//storage.googleapis.com/projects/_/buckets/raw-b",
            "//storage.googleapis.com/projects/my-proj-123/buckets/raw-b",
        )
    )
    self.assertFalse(
        naming.same_resource(
            "//storage.googleapis.com/projects/my-proj-123/buckets/raw-b",
            "//storage.googleapis.com/projects/my-proj-123/buckets/other-b",
        )
    )
    self.assertTrue(
        naming.same_resource(
            "//bigquery.googleapis.com/projects/804147475684/datasets/ds",
            "//bigquery.googleapis.com/projects/my-proj-123/datasets/ds",
        )
    )
    self.assertFalse(
        naming.same_resource(
            "//bigquery.googleapis.com/projects/proj-a/datasets/ds",
            "//bigquery.googleapis.com/projects/proj-b/datasets/ds",
        )
    )


class ErrorsAndConfigTest(unittest.TestCase):

  def test_migration_and_usage_errors(self):
    err = errors.MigrationError("boom", hint="try again")
    self.assertEqual(1, err.exit_code)
    self.assertEqual("boom", err.message)
    self.assertEqual("try again", err.hint)
    self.assertEqual("boom", str(err))

    usage = errors.UsageError("bad flag")
    self.assertEqual(2, usage.exit_code)

  def test_api_error_formatting_and_details_copy(self):
    raw_details = [{"reason": "TEST"}]
    with_method = errors.ApiError(
        "not found",
        status=404,
        reason="NOT_FOUND",
        details=raw_details,
        method="GET",
        url="https://example.com/r",
    )
    self.assertEqual(
        "HTTP 404: not found [GET https://example.com/r]", str(with_method)
    )
    raw_details.append({"reason": "MUTATED"})
    self.assertEqual([{"reason": "TEST"}], with_method.details)

    lro_err = errors.ApiError(
        "failed", status=0, url="projects/p/operations/op-1"
    )
    self.assertEqual("failed [projects/p/operations/op-1]", str(lro_err))
    self.assertEqual([], lro_err.details)

    plain = errors.ApiError("server error", status=500)
    self.assertEqual("HTTP 500: server error", str(plain))

  def test_vpc_service_controls_error(self):
    default_err = errors.VpcServiceControlsError("blocked")
    self.assertIsInstance(default_err, errors.PermissionDeniedError)
    self.assertEqual(403, default_err.status)
    self.assertEqual("VPC_SERVICE_CONTROLS", default_err.reason)
    self.assertIsNone(default_err.perimeter_id)
    self.assertEqual([], default_err.details)

    lro_err = errors.VpcServiceControlsError(
        "perimeter rejected",
        status=None,
        reason="PERMISSION_DENIED",
        details=[{"metadata": {"uid": "perim-1"}}],
        url="projects/p/operations/op-2",
        hint="SEC-02",
        perimeter_id="perim-1",
    )
    self.assertEqual(0, lro_err.status)
    self.assertEqual("perim-1", lro_err.perimeter_id)
    self.assertEqual("SEC-02", lro_err.hint)
    self.assertEqual(
        "perimeter rejected [projects/p/operations/op-2]", str(lro_err)
    )

  def test_config_mappings_are_immutable(self):
    for mapping in (
        config.BIGQUERY_LEGACY_ROLE_ALIASES,
        config.DUAL_REGION_DISCOVERY_LOCATIONS,
        config.TAG_KEY_DESCRIPTIONS,
        config.ROLE_TRANSLATION,
    ):
      self.assertIsInstance(mapping, types.MappingProxyType)
      mutable_ref: Any = mapping
      with self.assertRaisesRegex(
          TypeError, "does not support item assignment"
      ):
        mutable_ref["extra"] = "bad"

    for _, (_, regions) in config.DUAL_REGION_DISCOVERY_LOCATIONS.items():
      self.assertIsInstance(regions, tuple)
    for roles in config.ROLE_TRANSLATION.values():
      self.assertIsInstance(roles, tuple)
    self.assertIsInstance(config.PERMISSION_ROLE_HINTS, tuple)


if __name__ == "__main__":
  unittest.main()
