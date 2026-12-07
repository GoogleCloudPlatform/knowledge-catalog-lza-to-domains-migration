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
"""Tests for the standalone CLI entry point (flags, exit codes, messages)."""

from __future__ import annotations

import argparse
import contextlib
import io
import re
from typing import NoReturn
import unittest

import config
import fake_gcp
import migrate
import test_support


def _exploding_factory(args: argparse.Namespace) -> NoReturn:
  del args
  raise RuntimeError("kaboom")


class CliParsingTest(unittest.TestCase):

  def test_help_lists_exactly_the_five_forward_stages(self):
    res = test_support.run_cli(None, ["--help"])
    self.assertEqual(0, res.exit_code)
    for stage in config.STAGES:
      self.assertIn(stage, res.stdout)
    self.assertNotIn("rollback", res.stdout)
    self.assertNotIn("decommission", res.stdout)
    help_text = migrate.build_parser().format_help()
    listed_commands = re.findall(
        r"^ {4}([a-z][a-z-]+)\s+", help_text, flags=re.MULTILINE
    )
    self.assertEqual(list(config.STAGES), listed_commands)
    invalid_res = test_support.run_cli(None, ["unknown-command"])
    self.assertEqual(2, invalid_res.exit_code)
    choices_match = re.search(r"\(choose from ([^)]+)\)", invalid_res.stderr)
    if choices_match is None:
      self.fail(f"missing choices list in stderr: {invalid_res.stderr}")
    assert choices_match is not None
    choices = [item.strip(" '\"") for item in choices_match.group(1).split(",")]
    self.assertEqual(list(config.STAGES), choices)

  def test_version_flag(self):
    res = test_support.run_cli(None, ["--version"])
    self.assertEqual(0, res.exit_code)
    self.assertIn(config.TOOL_VERSION, res.stdout + res.stderr)

  def test_missing_command_is_usage_error(self):
    res = test_support.run_cli(None, [])
    self.assertEqual(2, res.exit_code)
    self.assertIn("error", res.stderr)
    self.assertNotIn("Traceback", res.stderr)

  def test_unknown_command_is_usage_error(self):
    res = test_support.run_cli(None, ["destroy", "--lake=x"])
    self.assertEqual(2, res.exit_code)
    self.assertIn("invalid choice", res.stderr)
    self.assertNotIn("Traceback", res.stderr)

  def test_invalid_region_mode_is_usage_error(self):
    res = test_support.run_cli(
        None,
        [
            "preview",
            "--lake=projects/p/locations/l/lakes/x",
            "--multi-region-handling=explode",
        ],
    )
    self.assertEqual(2, res.exit_code)
    self.assertIn("invalid choice: 'explode'", res.stderr)

  def test_preview_without_lake_is_usage_error(self):
    res = test_support.run_cli(None, ["preview"])
    self.assertEqual(2, res.exit_code)
    self.assertIn("--lake", res.stderr)

  def test_run_stage_without_config_is_usage_error(self):
    for stage in config.STAGES[1:]:
      with self.subTest(stage=stage):
        res = test_support.run_cli(None, [stage])
        self.assertEqual(2, res.exit_code)
        self.assertIn("--config", res.stderr)

  def test_invalid_lake_name_is_reported_without_traceback(self):
    env = fake_gcp.FakeGcp()
    res = test_support.run_cli(
        env, ["preview", "--lake=lakes/UPPER", "--owner-email=o@example.com"]
    )
    self.assertEqual(1, res.exit_code)
    self.assertIn("not a lake resource name", res.stderr)
    self.assertNotIn("Traceback", res.stderr)

  def test_preview_without_owner_email_is_usage_error(self):
    res = test_support.run_cli(
        None,
        [
            "preview",
            "--lake=projects/proj-123456/locations/us-central1/lakes/l",
        ],
    )
    self.assertEqual(2, res.exit_code)
    self.assertIn("--owner-email", res.stderr)

  def test_missing_config_file_is_actionable(self):
    env = fake_gcp.FakeGcp()
    res = test_support.run_cli(env, ["run-taxonomy", "--config=/nope.yaml"])
    self.assertEqual(1, res.exit_code)
    self.assertIn("does not exist", res.stderr)
    self.assertIn("hint:", res.stderr)

  def test_underscore_flag_aliases_are_accepted(self):
    ws = test_support.Workspace()
    self.addCleanup(ws.cleanup)
    env, lake = fake_gcp.single_region_lake()
    res = test_support.run_cli(
        env,
        [
            "preview",
            f"--lake={lake}",
            f"--output_dir={ws.dir}",
            f"--state_file={ws.state}",
            "--multi_region_handling=split",
            "--owner_email=o@example.com",
        ],
    )
    self.assertEqual(0, res.exit_code, res.output)
    res = test_support.run_cli(
        env,
        [
            "run-taxonomy",
            f"--config={ws.taxonomy}",
            f"--state_file={ws.state}",
            "--dry_run",
        ],
    )
    self.assertEqual(0, res.exit_code, res.output)

  def test_argv_with_program_name_is_tolerated(self):
    res = test_support.run_cli(None, ["migrate.py", "--help"])
    self.assertEqual(0, res.exit_code)

  def test_unexpected_exception_is_reported_concisely(self):
    err = io.StringIO()
    with (
        contextlib.redirect_stderr(err),
        contextlib.redirect_stdout(io.StringIO()),
    ):
      code = migrate.main(
          ["run-taxonomy", "--config=x.yaml"],
          clients_factory=_exploding_factory,
      )
    self.assertEqual(1, code)
    self.assertIn("unexpected error: RuntimeError: kaboom", err.getvalue())
    self.assertIn("--verbose", err.getvalue())
    self.assertNotIn("Traceback", err.getvalue())


if __name__ == "__main__":
  unittest.main()
