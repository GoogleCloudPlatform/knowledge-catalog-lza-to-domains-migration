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
"""Tests for state_manager, plan_io and stage_common."""

from __future__ import annotations

import concurrent.futures
import contextlib
import io
import json
import os
import stat
import tempfile
import threading
from typing import Any
import unittest
from unittest import mock

import config
import errors
import plan_io
import stage_common
import state_manager


class StateManagerTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    temp_dir = tempfile.TemporaryDirectory(prefix="lza_state_")
    self.addCleanup(temp_dir.cleanup)
    self.dir = temp_dir.name
    self.path = os.path.join(self.dir, "migration_state.json")

  def _mode(self, path: str | None = None) -> int:
    return stat.S_IMODE(os.stat(path or self.path).st_mode)

  def test_create_writes_0600_regardless_of_umask(self):
    old = os.umask(0o000)
    try:
      state_manager.MigrationState.create(self.path, "p", "projects/p/lakes/l")
    finally:
      os.umask(old)
    self.assertEqual(0o600, self._mode())
    with open(self.path, encoding="utf-8") as handle:
      data = json.load(handle)
    self.assertEqual(config.STATE_VERSION, data["version"])
    self.assertEqual("p", data["project_id"])
    self.assertEqual([], data["completed_stages"])
    self.assertIn("resources", data)

  def test_create_refuses_to_overwrite_an_existing_file(self):
    state_manager.MigrationState.create(self.path, "p", "lake")
    with self.assertRaisesRegex(errors.StateError, "already exists"):
      state_manager.MigrationState.create(self.path, "p", "lake")

  def test_non_persistent_state_never_touches_the_file(self):
    # persist=False backs --dry-run: a missing file is not created ...
    state = state_manager.MigrationState.load_or_create(
        self.path, "p", "lake", persist=False
    )
    state.record("data_domains", "d1", {"name": "d1"})
    state.mark_stage_complete("run-taxonomy")
    self.assertFalse(state.persistent)
    self.assertFalse(os.path.exists(self.path))
    self.assertTrue(state.has("data_domains", "d1"))  # in-memory only
    # ... and an existing one is left byte-for-byte unchanged.
    state_manager.MigrationState.create(self.path, "p", "lake")
    with open(self.path, "rb") as handle:
      before = handle.read()
    state = state_manager.MigrationState.load(self.path, persist=False)
    state.record("data_domains", "d2", {"name": "d2"})
    state.set_extra("project_numbers", {"p": "1"})
    with open(self.path, "rb") as handle:
      self.assertEqual(before, handle.read())
    self.assertFalse(
        state_manager.MigrationState.load(self.path).has("data_domains", "d2")
    )

  def test_save_is_atomic_and_keeps_0600(self):
    state = state_manager.MigrationState.create(self.path, "p", "lake")
    state.record("data_domains", "d1", {"name": "d1"})
    state.mark_stage_complete("preview")
    self.assertEqual(0o600, self._mode())
    leftovers = [fname for fname in os.listdir(self.dir) if ".tmp." in fname]
    self.assertEqual([], leftovers)
    reloaded = state_manager.MigrationState.load(self.path)
    self.assertTrue(reloaded.has("data_domains", "d1"))
    self.assertEqual(["preview"], reloaded.completed_stages)

  def test_completed_stages_are_monotonic_and_deduplicated(self):
    state = state_manager.MigrationState.create(self.path, "p", "lake")
    state.mark_stage_complete("preview")
    state.mark_stage_complete("run-taxonomy")
    state.mark_stage_complete("preview")
    self.assertEqual(["preview", "run-taxonomy"], state.completed_stages)
    self.assertEqual(2, state.data["stages"]["preview"]["runs"])
    self.assertNotIn(config.STAGE_VERIFY, state.data["stages"])

    state.mark_stage_complete(config.STAGE_VERIFY, {"checks": 5})
    self.assertFalse(state.data["stages"][config.STAGE_VERIFY]["stale"])
    state.mark_stage_complete(config.STAGE_TAXONOMY)
    self.assertTrue(state.data["stages"][config.STAGE_VERIFY]["stale"])
    state.mark_stage_complete(config.STAGE_VERIFY, {"checks": 5})
    self.assertFalse(state.data["stages"][config.STAGE_VERIFY]["stale"])

  def test_forget_and_record_stage_progress(self):
    state = state_manager.MigrationState.create(self.path, "p", "lake")
    state.record("data_domains", "d1", {"name": "d1"})
    self.assertTrue(state.has("data_domains", "d1"))
    state.forget("data_domains", "d1")
    self.assertFalse(state.has("data_domains", "d1"))
    state.forget("data_domains", "missing-key")
    reloaded = state_manager.MigrationState.load(self.path)
    self.assertFalse(reloaded.has("data_domains", "d1"))

    state.record_stage_progress(
        "verify-migration", last_result={"failed": 2}, note="drifted"
    )
    self.assertFalse(state.is_stage_complete("verify-migration"))
    reloaded = state_manager.MigrationState.load(self.path)
    stage_entry = reloaded.data["stages"]["verify-migration"]
    self.assertEqual({"failed": 2}, stage_entry["last_result"])
    self.assertEqual("drifted", stage_entry["note"])
    self.assertIn("last_progress_at", stage_entry)

  def test_extras_snapshot_isolation_and_reserved_keys(self):
    state = state_manager.MigrationState.create(self.path, "p", "lake")
    default = {"nested": ["a"]}
    got_default = state.get_extra("missing", default)
    got_default["nested"].append("mutated")
    self.assertEqual({"nested": ["a"]}, default)

    state.set_extra("project_numbers", {"p": "123"})
    fetched = state.get_extra("project_numbers")
    fetched["p"] = "999"
    self.assertEqual({"p": "123"}, state.get_extra("project_numbers"))

    snapshot = state.data
    snapshot["project_id"] = "tampered"
    snapshot["completed_stages"].append("fake-stage")
    self.assertEqual("p", state.project_id)
    self.assertEqual([], state.completed_stages)

    for reserved in (
        "version",
        "tool_version",
        "project_id",
        "lake",
        "created_at",
        "updated_at",
        "completed_stages",
        "stages",
        "resources",
        "lakes",
        "iam_policy_updates",
        "source",
    ):
      with self.assertRaisesRegex(errors.StateError, "reserved state key"):
        state.set_extra(reserved, {})

  def test_load_repairs_insecure_permissions(self):
    state_manager.MigrationState.create(self.path, "p", "lake")
    os.chmod(self.path, 0o644)
    with self.assertLogs(state_manager.LOG, level="WARNING") as logs:
      state_manager.MigrationState.load(self.path)
    self.assertEqual(0o600, self._mode())
    self.assertTrue(any("insecure permissions" in msg for msg in logs.output))

  def test_load_non_persistent_leaves_permissions_untouched(self):
    state_manager.MigrationState.create(self.path, "p", "lake")
    os.chmod(self.path, 0o644)
    os.chmod(self.dir, 0o500)
    try:
      with self.assertLogs(state_manager.LOG, level="WARNING") as logs:
        state = state_manager.MigrationState.load(self.path, persist=False)
      self.assertFalse(state.persistent)
      self.assertEqual(0o644, self._mode())
      self.assertTrue(any("insecure permissions" in msg for msg in logs.output))
    finally:
      os.chmod(self.dir, 0o700)

  def test_load_rejects_malformed_and_empty_json(self):
    with open(self.path, "w", encoding="utf-8") as handle:
      handle.write('{"version": "1.0", "project_id": "p", ')
    os.chmod(self.path, 0o600)
    with self.assertRaisesRegex(errors.StateError, "corrupted"):
      state_manager.MigrationState.load(self.path)

    with open(self.path, "w", encoding="utf-8") as handle:
      handle.write("")
    os.chmod(self.path, 0o600)
    with self.assertRaisesRegex(errors.StateError, "corrupted") as ctx:
      state_manager.MigrationState.load(self.path)
    hint = ctx.exception.hint
    self.assertIsNotNone(hint)
    self.assertIn("backup", hint)

  def test_load_rejects_missing_required_fields(self):
    with open(self.path, "w", encoding="utf-8") as handle:
      json.dump({"version": "1.0", "completed_stages": []}, handle)
    os.chmod(self.path, 0o600)
    with self.assertRaisesRegex(errors.StateError, "project_id"):
      state_manager.MigrationState.load(self.path)

  def test_load_rejects_unsupported_version_and_bad_types(self):
    bad_payloads = [
        (
            {
                "version": "2.0",
                "project_id": "p",
                "completed_stages": [],
                "resources": {},
            },
            r"unsupported version.*\(expected 1\.x\)",
        ),
        (
            {
                "version": "1.0",
                "project_id": "   ",
                "completed_stages": [],
                "resources": {},
            },
            "project_id",
        ),
        (
            {
                "version": "1.0",
                "project_id": "p",
                "completed_stages": "preview",
                "resources": {},
            },
            "completed_stages",
        ),
        (
            {
                "version": "1.0",
                "project_id": "p",
                "completed_stages": ["preview", 42],
                "resources": {},
            },
            "completed_stages",
        ),
        (
            {
                "version": "1.0",
                "project_id": "p",
                "completed_stages": [],
                "resources": {},
                "stages": None,
            },
            "'stages' must be an object",
        ),
        (
            {
                "version": "1.0",
                "project_id": "p",
                "completed_stages": [],
                "resources": {},
                "lakes": [],
            },
            "'lakes' must be an object",
        ),
        (
            {
                "version": "1.0",
                "project_id": "p",
                "completed_stages": [],
                "resources": {},
                "iam_policy_updates": None,
            },
            "'iam_policy_updates' must be an object",
        ),
        (
            {
                "version": "1.0",
                "project_id": "p",
                "completed_stages": [],
                "resources": {},
                "lake": 123,
            },
            "'lake' must be a string",
        ),
        (
            {
                "version": "1.0",
                "project_id": "p",
                "completed_stages": [],
                "resources": {},
                "source": [],
            },
            "'source' must be an object",
        ),
        (
            {
                "version": "1.0",
                "project_id": "p",
                "completed_stages": [],
                "resources": {},
                "iam_policy_updates": {"bindings": "bad"},
            },
            "'iam_policy_updates.bindings' must be a list",
        ),
    ]
    for payload, pattern in bad_payloads:
      with open(self.path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
      os.chmod(self.path, 0o600)
      with self.assertRaisesRegex(errors.StateError, pattern):
        state_manager.MigrationState.load(self.path)

  def test_load_refuses_symlink(self):
    real = os.path.join(self.dir, "real.json")
    state_manager.MigrationState.create(real, "p", "lake")
    os.symlink(real, self.path)
    with self.assertRaisesRegex(errors.StateError, "symbolic link"):
      state_manager.MigrationState.load(self.path)

  def test_save_and_load_refuse_dangling_symlink(self):
    state = state_manager.MigrationState.create(self.path, "p", "lake")
    os.unlink(self.path)
    os.symlink(os.path.join(self.dir, "missing_target.json"), self.path)
    with self.assertRaisesRegex(errors.StateError, "symbolic link"):
      state.save()
    with self.assertRaisesRegex(errors.StateError, "symbolic link"):
      state_manager.MigrationState.load(self.path)

  def test_missing_file_has_actionable_hint(self):
    with self.assertRaises(errors.StateError) as ctx:
      state_manager.MigrationState.load(self.path)
    hint = ctx.exception.hint
    self.assertIsNotNone(hint)
    self.assertIn("preview", hint)

  def test_project_and_lake_are_immutable(self):
    state_manager.MigrationState.create(self.path, "p", "projects/p/lakes/a")
    with self.assertRaisesRegex(errors.StateError, "belongs to project"):
      state_manager.MigrationState.load_or_create(
          self.path, "other", "projects/p/lakes/a"
      )
    with self.assertRaisesRegex(errors.StateError, "tracks lake"):
      state_manager.MigrationState.load_or_create(
          self.path, "p", "projects/p/lakes/b"
      )

  def test_ensure_matches_rejects_empty_recorded_lake(self):
    state_manager.MigrationState.create(self.path, "p", "")
    state = state_manager.MigrationState.load(self.path)
    state.ensure_matches("p", None)
    with self.assertRaisesRegex(errors.StateError, "tracks lake"):
      state.ensure_matches("p", "projects/p/lakes/a")

  def test_read_only_target_reports_state_error(self):
    state = state_manager.MigrationState.create(self.path, "p", "lake")
    os.chmod(self.dir, 0o500)
    try:
      with self.assertRaisesRegex(errors.StateError, "cannot write state file"):
        state.record("data_domains", "d", {"name": "d"})
    finally:
      os.chmod(self.dir, 0o700)

  def test_record_unknown_kind_rejected(self):
    state = state_manager.MigrationState.create(self.path, "p", "lake")
    with self.assertRaises(errors.StateError):
      state.record("rockets", "r", {})

  def test_contract_views(self):
    state = state_manager.MigrationState.create(self.path, "p", "lake")
    state.set_lakes_view({"l": {"region": "us", "domains": {}}})
    state.set_iam_policy_updates(
        [{"role": "r", "members": [], "resource": "x"}]
    )
    with open(self.path, encoding="utf-8") as handle:
      data = json.load(handle)
    self.assertEqual("us", data["lakes"]["l"]["region"])
    self.assertEqual("x", data["iam_policy_updates"]["bindings"][0]["resource"])

  def test_concurrent_reads_and_writes_are_thread_safe(self):
    state = state_manager.MigrationState.load_or_create(
        self.path, "p", "lake", persist=False
    )

    def writer() -> None:
      for idx in range(100):
        state.record("data_domains", f"d-{idx}", {"name": f"d-{idx}"})
        state.mark_stage_complete(f"stage-{idx % 4}")

    def reader() -> None:
      for idx in range(100):
        _ = state.items("data_domains")
        _ = state.has("data_domains", f"d-{idx}")
        _ = state.get("data_domains", f"d-{idx}")
        _ = state.completed_stages
        _ = state.is_stage_complete("stage-0")

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
      futures = [
          pool.submit(writer),
          pool.submit(writer),
          pool.submit(reader),
          pool.submit(reader),
      ]
      for future in futures:
        future.result()
    self.assertEqual(100, len(state.items("data_domains")))

  def test_concurrent_persistent_writes_stay_atomic_and_0600(self):
    state = state_manager.MigrationState.create(self.path, "p", "lake")

    def writer(worker_id: int) -> None:
      for idx in range(25):
        state.record(
            "data_domains",
            f"d-{worker_id}-{idx}",
            {"name": f"d-{worker_id}-{idx}"},
        )
        state.set_extra(f"worker_{worker_id}", {"step": idx})

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
      futures = [pool.submit(writer, idx) for idx in range(4)]
      for future in futures:
        future.result()

    self.assertEqual(0o600, self._mode())
    leftovers = [fname for fname in os.listdir(self.dir) if ".tmp." in fname]
    self.assertEqual([], leftovers)
    reloaded = state_manager.MigrationState.load(self.path)
    self.assertEqual(100, len(reloaded.items("data_domains")))


def _base_plan(kind: str) -> dict[str, Any]:
  return {
      "kind": kind,
      "version": config.CONFIG_VERSION,
      "source": {
          "lake": "projects/src-proj/locations/us-central1/lakes/sales-lake",
          "project_id": "src-proj",
          "location": "us-central1",
          "lake_id": "sales-lake",
      },
      "target": {"project_id": "tgt-proj"},
      "warnings": ["review me"],
  }


class PlanIoTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    temp_dir = tempfile.TemporaryDirectory(prefix="lza_plan_io_")
    self.addCleanup(temp_dir.cleanup)
    self.dir = temp_dir.name

  def _write_raw(self, name: str, text: str) -> str:
    path = os.path.join(self.dir, name)
    with open(path, "w", encoding="utf-8") as handle:
      handle.write(text)
    return path

  def test_write_and_load_taxonomy_plan_round_trip(self):
    plan = _base_plan(config.KIND_TAXONOMY)
    plan["tags"] = {
        "parent": "projects/tgt-proj",
        "keys": [{"short_name": "lza-migrated-lake", "values": []}],
    }
    plan["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": [{
            "id": "raw-zone",
            "name": (
                "projects/tgt-proj/locations/us-central1/dataDomains/raw-zone"
            ),
            "location": "us-central1",
            "parent": (
                "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
            ),
            "owner": {"email": "owner@example.com"},
            "bindings": [{
                "id": "raw-bucket",
                "resource": (
                    "//storage.googleapis.com/projects/src-proj/buckets/b1"
                ),
            }],
        }],
    }]
    path = os.path.join(self.dir, config.DEFAULT_TAXONOMY_FILE)
    plan_io.write_yaml(path, plan)
    loaded = plan_io.load_plan(path, config.KIND_TAXONOMY)
    self.assertEqual("tgt-proj", plan_io.plan_target_project(loaded))
    self.assertIsNone(plan_io.plan_target_project({}))
    self.assertEqual("src-proj", plan_io.plan_source(loaded)["project_id"])
    self.assertEqual(["review me"], plan_io.list_warnings(loaded))
    self.assertEqual(
        "raw-zone", loaded["data_domains"][0]["subdomains"][0]["id"]
    )

  def test_write_and_load_discovery_and_access_plans(self):
    disc = _base_plan(config.KIND_DISCOVERY)
    disc["data_scans"] = [{
        "id": "scan-raw",
        "name": "projects/tgt-proj/locations/us-central1/dataScans/scan-raw",
        "location": "us-central1",
        "resource": "//storage.googleapis.com/projects/src-proj/buckets/b1",
    }]
    disc_path = os.path.join(self.dir, config.DEFAULT_DISCOVERY_FILE)
    plan_io.write_yaml(disc_path, disc)
    self.assertEqual(
        1,
        len(plan_io.load_plan(disc_path, config.KIND_DISCOVERY)["data_scans"]),
    )

    access = _base_plan(config.KIND_ACCESS)
    access["allowed_projects"] = ["src-proj", "tgt-proj"]
    access["tag_bindings"] = [{
        "resource": "//storage.googleapis.com/projects/src-proj/buckets/b1",
        "project_id": "src-proj",
        "tags": [{"key": "lza-migrated-lake", "value": "sales-lake"}],
    }]
    access["iam_policy_updates"] = [{
        "resource": "projects/src-proj",
        "role": "roles/storage.objectViewer",
        "members": ["user:analyst@example.com"],
        "condition": {
            "title": "lza",
            "expression": "resource.matchTag('tgt-proj/k', 'v')",
        },
    }]
    access_path = os.path.join(self.dir, config.DEFAULT_ACCESS_FILE)
    plan_io.write_yaml(access_path, access)
    loaded_access = plan_io.load_plan(access_path, config.KIND_ACCESS)
    self.assertIn("bindings", loaded_access["iam_policy_updates"])

  def test_load_plan_validation_failures(self):
    with self.assertRaisesRegex(errors.ValidationError, "does not exist"):
      plan_io.load_plan(
          os.path.join(self.dir, "missing.yaml"), config.KIND_ACCESS
      )

    bad_yaml = self._write_raw("bad.yaml", "kind: [unclosed\n")
    with self.assertRaisesRegex(errors.ValidationError, "cannot be parsed"):
      plan_io.load_plan(bad_yaml, config.KIND_TAXONOMY)

    empty_yaml = self._write_raw("empty.yaml", "")
    with self.assertRaisesRegex(
        errors.ValidationError, "must contain a mapping"
    ):
      plan_io.load_plan(empty_yaml, config.KIND_TAXONOMY)

    list_yaml = self._write_raw("list.yaml", "- item1\n- item2\n")
    with self.assertRaisesRegex(
        errors.ValidationError, "must contain a mapping"
    ):
      plan_io.load_plan(list_yaml, config.KIND_TAXONOMY)

    wrong_kind = _base_plan(config.KIND_DISCOVERY)
    wrong_kind["data_scans"] = []
    wk_path = os.path.join(self.dir, "wk.yaml")
    plan_io.write_yaml(wk_path, wrong_kind)
    with self.assertRaisesRegex(errors.ValidationError, "expected"):
      plan_io.load_plan(wk_path, config.KIND_TAXONOMY)

    bad_ver = _base_plan(config.KIND_DISCOVERY)
    bad_ver["version"] = "9.0"
    bad_ver["data_scans"] = []
    bv_path = os.path.join(self.dir, "bv.yaml")
    plan_io.write_yaml(bv_path, bad_ver)
    with self.assertRaisesRegex(errors.ValidationError, "unsupported version"):
      plan_io.load_plan(bv_path, config.KIND_DISCOVERY)

    wildcard = _base_plan(config.KIND_ACCESS)
    wildcard["allowed_projects"] = ["src-*"]
    wildcard["tag_bindings"] = []
    wildcard["iam_policy_updates"] = {"bindings": []}
    wc_path = os.path.join(self.dir, "wc.yaml")
    plan_io.write_yaml(wc_path, wildcard)
    with self.assertRaisesRegex(errors.ValidationError, "wildcards"):
      plan_io.load_plan(wc_path, config.KIND_ACCESS)

    uncond = _base_plan(config.KIND_ACCESS)
    uncond["allowed_projects"] = ["src-proj"]
    uncond["tag_bindings"] = []
    uncond["iam_policy_updates"] = {
        "bindings": [{
            "resource": "projects/src-proj",
            "role": "roles/bigquery.dataViewer",
            "members": ["user:a@example.com"],
            "condition": {"title": "empty", "expression": ""},
        }]
    }
    uc_path = os.path.join(self.dir, "uc.yaml")
    plan_io.write_yaml(uc_path, uncond)
    with self.assertRaisesRegex(errors.ValidationError, "unconditional"):
      plan_io.load_plan(uc_path, config.KIND_ACCESS)

    bad_source = _base_plan(config.KIND_DISCOVERY)
    bad_source["source"] = "not-a-mapping"
    bad_source["data_scans"] = []
    bs_path = os.path.join(self.dir, "bs.yaml")
    plan_io.write_yaml(bs_path, bad_source)
    with self.assertRaisesRegex(errors.ValidationError, "mapping 'source'"):
      plan_io.load_plan(bs_path, config.KIND_DISCOVERY)

    bad_target = _base_plan(config.KIND_DISCOVERY)
    bad_target["target"] = ["not-a-mapping"]
    bad_target["data_scans"] = []
    bt_path = os.path.join(self.dir, "bt.yaml")
    plan_io.write_yaml(bt_path, bad_target)
    with self.assertRaisesRegex(errors.ValidationError, "target.project_id"):
      plan_io.load_plan(bt_path, config.KIND_DISCOVERY)

  def test_load_plan_rejects_unquoted_yaml_11_scalars(self):
    numeric_scalar_path = self._write_raw(
        "numeric_tag.yaml",
        (
            "kind: lza-migration-taxonomy\n"
            "version: '1.0'\n"
            "source:\n"
            "  lake: projects/src-proj/locations/us-central1/lakes/sales\n"
            "  project_id: src-proj\n"
            "  location: us-central1\n"
            "  lake_id: sales\n"
            "target:\n"
            "  project_id: tgt-proj\n"
            "data_domains: []\n"
            "tags:\n"
            "  parent: projects/tgt-proj\n"
            "  keys:\n"
            "    - short_name: year\n"
            "      values:\n"
            "        - short_name: 2026\n"
        ),
    )
    with self.assertRaisesRegex(
        errors.ValidationError, "must be a string, got int"
    ) as int_ctx:
      plan_io.load_plan(numeric_scalar_path, config.KIND_TAXONOMY)
    int_hint = int_ctx.exception.hint
    self.assertIsNotNone(int_hint)
    self.assertIn("quote", int_hint)

    bucket = "//storage.googleapis.com/projects/src-proj/buckets/b"
    bool_scalar_path = self._write_raw(
        "bool_tag.yaml",
        (
            "kind: lza-migration-access-control\n"
            "version: '1.0'\n"
            "source:\n"
            "  lake: projects/src-proj/locations/us-central1/lakes/sales\n"
            "  project_id: src-proj\n"
            "  location: us-central1\n"
            "  lake_id: sales\n"
            "target:\n"
            "  project_id: tgt-proj\n"
            "allowed_projects:\n"
            "  - src-proj\n"
            "tag_bindings:\n"
            f"  - resource: {bucket}\n"
            "    project_id: src-proj\n"
            "    tags:\n"
            "      - key: opt-in\n"
            "        value: no\n"
            "iam_policy_updates:\n"
            "  bindings: []\n"
        ),
    )
    with self.assertRaisesRegex(
        errors.ValidationError, "must be a string, got bool"
    ) as bool_ctx:
      plan_io.load_plan(bool_scalar_path, config.KIND_ACCESS)
    bool_hint = bool_ctx.exception.hint
    self.assertIsNotNone(bool_hint)
    self.assertIn("quote", bool_hint)

  def test_load_plan_rejects_malformed_nested_blocks(self):
    for bad_tags in ("not-a-dict", ["not-a-dict"]):
      bad_tax = _base_plan(config.KIND_TAXONOMY)
      bad_tax["tags"] = bad_tags
      bad_tax["data_domains"] = []
      tax_path = os.path.join(self.dir, "bad_tags.yaml")
      plan_io.write_yaml(tax_path, bad_tax)
      with self.assertRaisesRegex(
          errors.ValidationError, "tags.parent and tags.keys are required"
      ):
        plan_io.load_plan(tax_path, config.KIND_TAXONOMY)

    bad_subs = _base_plan(config.KIND_TAXONOMY)
    bad_subs["tags"] = {"parent": "projects/tgt-proj", "keys": []}
    bad_subs["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": "not-a-list",
    }]
    subs_path = os.path.join(self.dir, "bad_subs.yaml")
    plan_io.write_yaml(subs_path, bad_subs)
    with self.assertRaisesRegex(
        errors.ValidationError, "subdomains must be a list"
    ):
      plan_io.load_plan(subs_path, config.KIND_TAXONOMY)

    bad_vals = _base_plan(config.KIND_TAXONOMY)
    bad_vals["tags"] = {
        "parent": "projects/tgt-proj",
        "keys": [{"short_name": "lza-migrated-lake", "values": "not-a-list"}],
    }
    bad_vals["data_domains"] = []
    vals_path = os.path.join(self.dir, "bad_vals.yaml")
    plan_io.write_yaml(vals_path, bad_vals)
    with self.assertRaisesRegex(
        errors.ValidationError, "tag key values must be a list"
    ):
      plan_io.load_plan(vals_path, config.KIND_TAXONOMY)

    bad_warn = _base_plan(config.KIND_DISCOVERY)
    bad_warn["warnings"] = "not-a-list"
    bad_warn["data_scans"] = []
    warn_path = os.path.join(self.dir, "bad_warn.yaml")
    plan_io.write_yaml(warn_path, bad_warn)
    with self.assertRaisesRegex(
        errors.ValidationError, "list 'warnings' field"
    ):
      plan_io.load_plan(warn_path, config.KIND_DISCOVERY)

    bad_binding_tag = _base_plan(config.KIND_ACCESS)
    bad_binding_tag["allowed_projects"] = ["src-proj"]
    bad_binding_tag["tag_bindings"] = []
    bad_binding_tag["iam_policy_updates"] = {
        "bindings": [{
            "resource": "projects/src-proj",
            "role": "roles/bigquery.dataViewer",
            "members": ["user:a@example.com"],
            "tag": "not-a-dict",
            "condition": {
                "title": "lza",
                "expression": "resource.matchTag('tgt-proj/k', 'v')",
            },
        }]
    }
    bt_path = os.path.join(self.dir, "bad_binding_tag.yaml")
    plan_io.write_yaml(bt_path, bad_binding_tag)
    with self.assertRaisesRegex(
        errors.ValidationError, "IAM binding tag must be a mapping"
    ):
      plan_io.load_plan(bt_path, config.KIND_ACCESS)

    numeric_binding_tag = self._write_raw(
        "numeric_binding_tag.yaml",
        (
            "kind: lza-migration-access-control\n"
            "version: '1.0'\n"
            "source:\n"
            "  lake: projects/src-proj/locations/us-central1/lakes/sales\n"
            "  project_id: src-proj\n"
            "  location: us-central1\n"
            "  lake_id: sales\n"
            "target:\n"
            "  project_id: tgt-proj\n"
            "allowed_projects:\n"
            "  - src-proj\n"
            "tag_bindings: []\n"
            "iam_policy_updates:\n"
            "  bindings:\n"
            "    - resource: projects/src-proj\n"
            "      role: roles/bigquery.dataViewer\n"
            "      members:\n"
            "        - user:a@example.com\n"
            "      tag:\n"
            "        key: dataplex-asset\n"
            "        value: 2026\n"
            "      condition:\n"
            "        title: lza\n"
            "        expression: \"resource.matchTag('tgt-proj/k', 'v')\"\n"
        ),
    )
    with self.assertRaisesRegex(
        errors.ValidationError,
        "IAM binding tag entry 'value' must be a string, got int",
    ):
      plan_io.load_plan(numeric_binding_tag, config.KIND_ACCESS)

    missing_tag_key = _base_plan(config.KIND_ACCESS)
    missing_tag_key["allowed_projects"] = ["src-proj"]
    missing_tag_key["tag_bindings"] = []
    missing_tag_key["iam_policy_updates"] = {
        "bindings": [{
            "resource": "projects/src-proj",
            "role": "roles/bigquery.dataViewer",
            "members": ["user:a@example.com"],
            "tag": {"key": "dataplex-asset"},
            "condition": {
                "title": "lza",
                "expression": "resource.matchTag('tgt-proj/k', 'v')",
            },
        }]
    }
    mtk_path = os.path.join(self.dir, "missing_tag_key.yaml")
    plan_io.write_yaml(mtk_path, missing_tag_key)
    with self.assertRaisesRegex(
        errors.ValidationError, "IAM binding tag entry is missing value"
    ):
      plan_io.load_plan(mtk_path, config.KIND_ACCESS)

  def test_load_plan_validates_hierarchy_projects_locations_and_tag_locations(
      self,
  ):
    bad_domain_name = _base_plan(config.KIND_TAXONOMY)
    bad_domain_name["tags"] = {"parent": "projects/tgt-proj", "keys": []}
    bad_domain_name["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/other-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": [],
    }]
    bdn_path = os.path.join(self.dir, "bad_domain_name.yaml")
    plan_io.write_yaml(bdn_path, bad_domain_name)
    with self.assertRaisesRegex(
        errors.ValidationError, "matching target.project_id 'tgt-proj'"
    ):
      plan_io.load_plan(bdn_path, config.KIND_TAXONOMY)

    bad_sub_loc = _base_plan(config.KIND_TAXONOMY)
    bad_sub_loc["tags"] = {"parent": "projects/tgt-proj", "keys": []}
    bad_sub_loc["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": [{
            "id": "raw-zone",
            "name": (
                "projects/tgt-proj/locations/us-central1/dataDomains/raw-zone"
            ),
            "location": "us-east1",
            "parent": (
                "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
            ),
            "owner": {"email": "owner@example.com"},
        }],
    }]
    bsl_path = os.path.join(self.dir, "bad_sub_loc.yaml")
    plan_io.write_yaml(bsl_path, bad_sub_loc)
    with self.assertRaisesRegex(
        errors.ValidationError, "differs from its parent domain location"
    ):
      plan_io.load_plan(bsl_path, config.KIND_TAXONOMY)

    bad_sub_parent = _base_plan(config.KIND_TAXONOMY)
    bad_sub_parent["tags"] = {"parent": "projects/tgt-proj", "keys": []}
    bad_sub_parent["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": [{
            "id": "raw-zone",
            "name": (
                "projects/tgt-proj/locations/us-central1/dataDomains/raw-zone"
            ),
            "location": "us-central1",
            "parent": (
                "projects/tgt-proj/locations/us-central1/dataDomains/other"
            ),
            "owner": {"email": "owner@example.com"},
        }],
    }]
    bsp_path = os.path.join(self.dir, "bad_sub_parent.yaml")
    plan_io.write_yaml(bsp_path, bad_sub_parent)
    with self.assertRaisesRegex(errors.ValidationError, "declares parent"):
      plan_io.load_plan(bsp_path, config.KIND_TAXONOMY)

    bad_sub_name = _base_plan(config.KIND_TAXONOMY)
    bad_sub_name["tags"] = {"parent": "projects/tgt-proj", "keys": []}
    bad_sub_name["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": [{
            "id": "raw-zone",
            "name": (
                "projects/other-proj/locations/us-central1/dataDomains/raw-zone"
            ),
            "location": "us-central1",
            "parent": (
                "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
            ),
            "owner": {"email": "owner@example.com"},
        }],
    }]
    bsn_path = os.path.join(self.dir, "bad_sub_name.yaml")
    plan_io.write_yaml(bsn_path, bad_sub_name)
    with self.assertRaisesRegex(
        errors.ValidationError, "matching parent domain project 'tgt-proj'"
    ):
      plan_io.load_plan(bsn_path, config.KIND_TAXONOMY)

    bad_tb_loc = _base_plan(config.KIND_ACCESS)
    bad_tb_loc["allowed_projects"] = ["src-proj"]
    bad_tb_loc["tag_bindings"] = [{
        "resource": "//storage.googleapis.com/projects/src-proj/buckets/b1",
        "project_id": "src-proj",
        "location": "attacker.example#",
        "tags": [{"key": "lza-migrated-lake", "value": "sales-lake"}],
    }]
    bad_tb_loc["iam_policy_updates"] = {"bindings": []}
    btl_path = os.path.join(self.dir, "bad_tb_loc.yaml")
    plan_io.write_yaml(btl_path, bad_tb_loc)
    with self.assertRaisesRegex(
        errors.ValidationError, "tag_binding.location.*is not a valid location"
    ):
      plan_io.load_plan(btl_path, config.KIND_ACCESS)

  def test_load_plan_validates_taxonomy_owners_uniqueness_caps_and_tag_parent(
      self,
  ):
    for bad_owner in (None, "alice@example.com", {"email": "  "}):
      bad_dom = _base_plan(config.KIND_TAXONOMY)
      bad_dom["tags"] = {"parent": "organizations/123456789", "keys": []}
      bad_dom["data_domains"] = [{
          "id": "sales-lake",
          "name": (
              "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
          ),
          "location": "us-central1",
          "owner": bad_owner,
          "subdomains": [],
      }]
      path = os.path.join(self.dir, "bad_owner.yaml")
      plan_io.write_yaml(path, bad_dom)
      with self.assertRaisesRegex(errors.ValidationError, "'owner' mapping"):
        plan_io.load_plan(path, config.KIND_TAXONOMY)

    bad_sub_owner = _base_plan(config.KIND_TAXONOMY)
    bad_sub_owner["tags"] = {"parent": "organizations/123456789", "keys": []}
    bad_sub_owner["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": [{
            "id": "raw-zone",
            "name": (
                "projects/tgt-proj/locations/us-central1/dataDomains/raw-zone"
            ),
            "location": "us-central1",
            "parent": (
                "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
            ),
            "owner": "alice@example.com",
        }],
    }]
    sub_owner_path = os.path.join(self.dir, "bad_sub_owner.yaml")
    plan_io.write_yaml(sub_owner_path, bad_sub_owner)
    with self.assertRaisesRegex(errors.ValidationError, "'owner' mapping"):
      plan_io.load_plan(sub_owner_path, config.KIND_TAXONOMY)

    dup_name = _base_plan(config.KIND_TAXONOMY)
    dup_name["tags"] = {"parent": "organizations/123456789", "keys": []}
    dup_name["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": [{
            "id": "sales-lake",
            "name": (
                "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
            ),
            "location": "us-central1",
            "parent": (
                "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
            ),
            "owner": {"email": "owner@example.com"},
        }],
    }]
    dup_path = os.path.join(self.dir, "dup_domain.yaml")
    plan_io.write_yaml(dup_path, dup_name)
    with self.assertRaisesRegex(
        errors.ValidationError, "duplicate data domain name"
    ):
      plan_io.load_plan(dup_path, config.KIND_TAXONOMY)

    too_many_subs = _base_plan(config.KIND_TAXONOMY)
    too_many_subs["tags"] = {"parent": "organizations/123456789", "keys": []}
    too_many_subs["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": [
            {
                "id": f"sub-{idx}",
                "name": (
                    "projects/tgt-proj/locations/us-central1/dataDomains/"
                    f"sub-{idx}"
                ),
                "location": "us-central1",
                "parent": (
                    "projects/tgt-proj/locations/us-central1/dataDomains/"
                    "sales-lake"
                ),
                "owner": {"email": "owner@example.com"},
            }
            for idx in range(config.MAX_SUBDOMAINS_PER_DOMAIN + 1)
        ],
    }]
    subs_cap_path = os.path.join(self.dir, "too_many_subs.yaml")
    plan_io.write_yaml(subs_cap_path, too_many_subs)
    with self.assertRaisesRegex(errors.ValidationError, "subdomains"):
      plan_io.load_plan(subs_cap_path, config.KIND_TAXONOMY)

    too_many_bindings = _base_plan(config.KIND_TAXONOMY)
    too_many_bindings["tags"] = {
        "parent": "organizations/123456789",
        "keys": [],
    }
    too_many_bindings["data_domains"] = [{
        "id": "sales-lake",
        "name": (
            "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
        ),
        "location": "us-central1",
        "owner": {"email": "owner@example.com"},
        "subdomains": [{
            "id": "raw-zone",
            "name": (
                "projects/tgt-proj/locations/us-central1/dataDomains/raw-zone"
            ),
            "location": "us-central1",
            "parent": (
                "projects/tgt-proj/locations/us-central1/dataDomains/sales-lake"
            ),
            "owner": {"email": "owner@example.com"},
            "bindings": [
                {
                    "id": f"ds-{idx}",
                    "resource": (
                        "//bigquery.googleapis.com/projects/tgt-proj/datasets/"
                        f"d_{idx}"
                    ),
                }
                for idx in range(config.MAX_BINDINGS_PER_DOMAIN + 1)
            ],
        }],
    }]
    bind_cap_path = os.path.join(self.dir, "too_many_bindings.yaml")
    plan_io.write_yaml(bind_cap_path, too_many_bindings)
    with self.assertRaisesRegex(errors.ValidationError, "bindings"):
      plan_io.load_plan(bind_cap_path, config.KIND_TAXONOMY)

    valid_org_parent = _base_plan(config.KIND_TAXONOMY)
    valid_org_parent["tags"] = {
        "parent": "organizations/123456789",
        "keys": [],
    }
    valid_org_parent["data_domains"] = []
    org_path = os.path.join(self.dir, "valid_org.yaml")
    plan_io.write_yaml(org_path, valid_org_parent)
    self.assertEqual(
        "organizations/123456789",
        plan_io.load_plan(org_path, config.KIND_TAXONOMY)["tags"]["parent"],
    )

    for bad_parent in ("my-proj", "organizations/abc", "folders/123"):
      bad_tag_parent = _base_plan(config.KIND_TAXONOMY)
      bad_tag_parent["tags"] = {"parent": bad_parent, "keys": []}
      bad_tag_parent["data_domains"] = []
      tp_path = os.path.join(self.dir, "bad_tag_parent.yaml")
      plan_io.write_yaml(tp_path, bad_tag_parent)
      with self.assertRaises(errors.ValidationError):
        plan_io.load_plan(tp_path, config.KIND_TAXONOMY)

  def test_load_plan_validates_discovery_and_access_details(self):
    bad_scan_loc = _base_plan(config.KIND_DISCOVERY)
    bad_scan_loc["data_scans"] = [{
        "id": "scan-raw",
        "name": "projects/tgt-proj/locations/us-central1/dataScans/scan-raw",
        "location": "INVALID_LOC",
        "resource": "//storage.googleapis.com/projects/src-proj/buckets/b1",
    }]
    bsl_path = os.path.join(self.dir, "bad_scan_loc.yaml")
    plan_io.write_yaml(bsl_path, bad_scan_loc)
    with self.assertRaisesRegex(errors.ValidationError, "valid location id"):
      plan_io.load_plan(bsl_path, config.KIND_DISCOVERY)

    bad_scan_name = _base_plan(config.KIND_DISCOVERY)
    bad_scan_name["data_scans"] = [{
        "id": "scan-raw",
        "name": "projects/other-proj/locations/us-central1/dataScans/scan-raw",
        "location": "us-central1",
        "resource": "//storage.googleapis.com/projects/src-proj/buckets/b1",
    }]
    bsn_path = os.path.join(self.dir, "bad_scan_name.yaml")
    plan_io.write_yaml(bsn_path, bad_scan_name)
    with self.assertRaisesRegex(
        errors.ValidationError, "matching target.project_id 'tgt-proj'"
    ):
      plan_io.load_plan(bsn_path, config.KIND_DISCOVERY)

    dup_scan = _base_plan(config.KIND_DISCOVERY)
    scan_entry = {
        "id": "scan-raw",
        "name": "projects/tgt-proj/locations/us-central1/dataScans/scan-raw",
        "location": "us-central1",
        "resource": "//storage.googleapis.com/projects/src-proj/buckets/b1",
    }
    dup_scan["data_scans"] = [scan_entry, dict(scan_entry)]
    ds_path = os.path.join(self.dir, "dup_scan.yaml")
    plan_io.write_yaml(ds_path, dup_scan)
    with self.assertRaisesRegex(
        errors.ValidationError, "duplicate data scan name"
    ):
      plan_io.load_plan(ds_path, config.KIND_DISCOVERY)

    bad_tb_proj = _base_plan(config.KIND_ACCESS)
    bad_tb_proj["allowed_projects"] = ["src-proj"]
    bad_tb_proj["tag_bindings"] = [{
        "resource": "//storage.googleapis.com/projects/src-proj/buckets/b1",
        "project_id": "123456",
        "tags": [{"key": "k", "value": "v"}],
    }]
    bad_tb_proj["iam_policy_updates"] = {"bindings": []}
    btp_path = os.path.join(self.dir, "bad_tb_proj.yaml")
    plan_io.write_yaml(btp_path, bad_tb_proj)
    with self.assertRaisesRegex(
        errors.ValidationError, "valid Google Cloud project id"
    ):
      plan_io.load_plan(btp_path, config.KIND_ACCESS)

    bucket = "//storage.googleapis.com/projects/src-proj/buckets/b"
    bad_tb_bool_loc = self._write_raw(
        "bad_tb_bool_loc.yaml",
        (
            "kind: lza-migration-access-control\n"
            "version: '1.0'\n"
            "source:\n"
            "  lake: projects/src-proj/locations/us-central1/lakes/sales\n"
            "  project_id: src-proj\n"
            "  location: us-central1\n"
            "  lake_id: sales\n"
            "target:\n"
            "  project_id: tgt-proj\n"
            "allowed_projects:\n"
            "  - src-proj\n"
            "tag_bindings:\n"
            f"  - resource: {bucket}\n"
            "    project_id: src-proj\n"
            "    location: no\n"
            "    tags:\n"
            "      - key: k\n"
            "        value: v\n"
            "iam_policy_updates:\n"
            "  bindings: []\n"
        ),
    )
    with self.assertRaisesRegex(errors.ValidationError, "valid location id"):
      plan_io.load_plan(bad_tb_bool_loc, config.KIND_ACCESS)

    for bad_members in ([], [123], ["  "]):
      bad_members_plan = _base_plan(config.KIND_ACCESS)
      bad_members_plan["allowed_projects"] = ["src-proj"]
      bad_members_plan["tag_bindings"] = []
      bad_members_plan["iam_policy_updates"] = {
          "bindings": [{
              "resource": "projects/src-proj",
              "role": "roles/bigquery.dataViewer",
              "members": bad_members,
              "condition": {
                  "title": "lza",
                  "expression": "resource.matchTag('tgt-proj/k', 'v')",
              },
          }]
      }
      bm_path = os.path.join(self.dir, "bad_members.yaml")
      plan_io.write_yaml(bm_path, bad_members_plan)
      with self.assertRaisesRegex(
          errors.ValidationError, "IAM binding members"
      ):
        plan_io.load_plan(bm_path, config.KIND_ACCESS)

  def test_plan_helpers_tolerate_malformed_dicts(self):
    self.assertEqual({}, plan_io.plan_source({}))
    self.assertEqual({}, plan_io.plan_source({"source": "not-a-dict"}))
    self.assertIsNone(plan_io.plan_target_project({}))
    self.assertIsNone(plan_io.plan_target_project({"target": "not-a-dict"}))
    self.assertIsNone(
        plan_io.plan_target_project({"target": {"project_id": 1}})
    )
    self.assertEqual([], plan_io.list_warnings({}))
    self.assertEqual([], plan_io.list_warnings({"warnings": "not-a-list"}))

  def test_concurrent_write_yaml_leaves_no_temp_files(self):
    path = os.path.join(self.dir, "concurrent_plan.yaml")

    def writer(worker_id: int) -> None:
      for step in range(20):
        plan = _base_plan(config.KIND_DISCOVERY)
        plan["data_scans"] = [{
            "id": f"scan-{worker_id}-{step}",
            "name": (
                "projects/tgt-proj/locations/us-central1/dataScans/"
                f"scan-{worker_id}-{step}"
            ),
            "location": "us-central1",
            "resource": "//storage.googleapis.com/projects/src-proj/buckets/b",
        }]
        plan_io.write_yaml(path, plan)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
      futures = [pool.submit(writer, idx) for idx in range(4)]
      for future in futures:
        future.result()
    leftovers = [fname for fname in os.listdir(self.dir) if ".tmp." in fname]
    self.assertEqual([], leftovers)
    loaded = plan_io.load_plan(path, config.KIND_DISCOVERY)
    self.assertEqual(1, len(loaded["data_scans"]))

  def test_write_yaml_rejects_symlinks_and_wraps_os_errors(self):
    plan = _base_plan(config.KIND_DISCOVERY)
    plan["data_scans"] = []
    target = os.path.join(self.dir, "real_plan.yaml")
    with open(target, "w", encoding="utf-8") as handle:
      handle.write("original\n")
    link_path = os.path.join(self.dir, "link_plan.yaml")
    os.symlink(target, link_path)
    with self.assertRaisesRegex(
        errors.MigrationError, "refusing to overwrite symlink plan file"
    ):
      plan_io.write_yaml(link_path, plan)
    with open(target, encoding="utf-8") as handle:
      self.assertEqual("original\n", handle.read())

    dangling = os.path.join(self.dir, "dangling_plan.yaml")
    os.symlink(os.path.join(self.dir, "missing.yaml"), dangling)
    with self.assertRaisesRegex(
        errors.MigrationError, "refusing to overwrite symlink plan file"
    ):
      plan_io.write_yaml(dangling, plan)

    ro_dir = os.path.join(self.dir, "readonly")
    os.mkdir(ro_dir)
    os.chmod(ro_dir, 0o500)
    try:
      ro_path = os.path.join(ro_dir, "plan.yaml")
      with self.assertRaisesRegex(
          errors.MigrationError, "cannot write plan file"
      ):
        plan_io.write_yaml(ro_path, plan)
      self.assertEqual([], os.listdir(ro_dir))
    finally:
      os.chmod(ro_dir, 0o700)

    replace_fail_path = os.path.join(self.dir, "replace_fail.yaml")
    with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
      with self.assertRaisesRegex(
          errors.MigrationError, "cannot write plan file"
      ):
        plan_io.write_yaml(replace_fail_path, plan)
    leftovers = [fname for fname in os.listdir(self.dir) if ".tmp." in fname]
    self.assertEqual([], leftovers)

  def test_resolve_state_path(self):
    self.assertEqual(
        "/tmp/custom.json",
        plan_io.resolve_state_path("/tmp/custom.json", "/out"),
    )
    self.assertEqual(
        os.path.join("/out", config.DEFAULT_STATE_FILE),
        plan_io.resolve_state_path(None, "/out"),
    )


class StageCommonTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    temp_dir = tempfile.TemporaryDirectory(prefix="lza_stage_common_")
    self.addCleanup(temp_dir.cleanup)
    self.dir = temp_dir.name

  def test_stage_report_counters_notes_and_equality(self):
    first = stage_common.StageReport(stage="run-taxonomy")
    second = stage_common.StageReport(stage="run-taxonomy")
    self.assertEqual(first, second)
    first.bump("created", 2)
    first.bump("adopted")
    first.bump("skipped")
    first.bump("planned")
    first.bump("failed")
    first.note("adopted existing domain")
    self.assertEqual(
        {
            "created": 2,
            "adopted": 1,
            "skipped": 1,
            "planned": 1,
            "failed": 1,
        },
        first.as_dict(),
    )
    self.assertEqual(["adopted existing domain"], first.notes)
    with self.assertRaisesRegex(ValueError, "unknown stage counter"):
      first.bump("bogus")

  def test_stage_report_print_summary_and_concurrency(self):
    report = stage_common.StageReport(stage="run-taxonomy")
    for idx in range(25):
      report.note(f"note-{idx}")
    report.bump("created", 3)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
      report.print_summary(dry_run=True)
    rendered = buf.getvalue()
    self.assertIn(
        "run-taxonomy complete (dry run - nothing was changed): created=3 ",
        rendered,
    )
    self.assertNotIn("  - note-4\n", rendered)
    self.assertIn("  - note-5\n", rendered)
    self.assertIn("  - note-24\n", rendered)

    concurrent_report = stage_common.StageReport(stage="run-gcs-migration")

    def mutator() -> None:
      for idx in range(50):
        concurrent_report.bump("created")
        concurrent_report.note(f"item-{idx}")

    def observer() -> None:
      sink = io.StringIO()
      with contextlib.redirect_stdout(sink):
        for _ in range(50):
          _ = concurrent_report.as_dict()
          concurrent_report.print_summary(dry_run=False)

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
      futures = [
          pool.submit(mutator),
          pool.submit(mutator),
          pool.submit(observer),
      ]
      for future in futures:
        future.result()
    self.assertEqual(100, concurrent_report.as_dict()["created"])
    self.assertEqual(100, len(concurrent_report.notes))

  def test_load_state_require_stage_and_warn(self):
    plan = _base_plan(config.KIND_TAXONOMY)
    dry_state = stage_common.load_state(plan, output_dir=self.dir, dry_run=True)
    self.assertFalse(dry_state.persistent)
    self.assertFalse(
        os.path.exists(os.path.join(self.dir, config.DEFAULT_STATE_FILE))
    )

    state = stage_common.load_state(
        plan,
        state_file=os.path.join(self.dir, "state.json"),
        output_dir=self.dir,
        dry_run=False,
    )
    self.assertTrue(state.persistent)
    with self.assertRaisesRegex(errors.MigrationError, "requires stage"):
      stage_common.require_stage(state, "run-taxonomy", "run-access-control")
    with self.assertLogs(stage_common.LOG, level="WARNING") as logs:
      stage_common.warn_if_stage_missing(state, "preview", "run-taxonomy")
    self.assertTrue(any("preview" in msg for msg in logs.output))
    state.mark_stage_complete("run-taxonomy")
    stage_common.require_stage(state, "run-taxonomy", "run-access-control")

  def test_run_parallel_preserves_order_and_prioritizes_vpc_sc(self):
    self.assertEqual([], stage_common.run_parallel([], lambda x: x))
    self.assertEqual(
        [0, 2, 4, 6],
        stage_common.run_parallel([0, 1, 2, 3], lambda x: x * 2, max_workers=3),
    )

    barrier = threading.Barrier(2)

    def fail_with_vpc_sc(item: int) -> int:
      if item in (0, 1):
        barrier.wait(timeout=5.0)
      if item == 0:
        raise RuntimeError("other failure")
      if item == 1:
        raise errors.VpcServiceControlsError(
            "perimeter blocked", perimeter_id="p-1"
        )
      return item

    with self.assertRaises(errors.VpcServiceControlsError):
      stage_common.run_parallel(
          [0, 1, 2, 3], fail_with_vpc_sc, max_workers=2, item_label="widgets"
      )

    first_barrier = threading.Barrier(2)
    waiter = threading.Event()

    def fail_two_vpc_sc(item: int) -> int:
      first_barrier.wait(timeout=5.0)
      if item == 0:
        raise errors.VpcServiceControlsError(
            "first perimeter", perimeter_id="p-first"
        )
      waiter.wait(timeout=5.0)
      raise errors.VpcServiceControlsError(
          "second perimeter", perimeter_id="p-second"
      )

    with (
        mock.patch.object(
            stage_common.LOG,
            "error",
            side_effect=lambda *_, **__: waiter.set(),
        ),
        self.assertRaises(errors.VpcServiceControlsError) as vpc_ctx,
    ):
      stage_common.run_parallel(
          [0, 1], fail_two_vpc_sc, max_workers=2, item_label="widgets"
      )
    self.assertTrue(waiter.is_set())
    self.assertEqual("p-first", vpc_ctx.exception.perimeter_id)


if __name__ == "__main__":
  unittest.main()
