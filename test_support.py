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
"""Shared helpers for the unit / integration tests (CLI harness, fixtures)."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
import contextlib
import dataclasses
import functools
import io
import json
import os
import stat
import tempfile
from typing import Any, NoReturn
import unittest

import yaml

import fake_gcp
import gcp_api
import migrate


@dataclasses.dataclass(frozen=True)
class CliResult:
  """Exit code and captured output of one in-process CLI invocation.

  Attributes:
    exit_code: Integer exit code returned by ``migrate.main``.
    stdout: Captured standard output text.
    stderr: Captured standard error text.
  """

  exit_code: int
  stdout: str
  stderr: str

  @property
  def output(self) -> str:
    """Concatenated stdout and stderr."""
    return self.stdout + self.stderr


class Workspace:
  """Temporary output directory with the standard plan/state file paths.

  Attributes:
    dir: Path to the temporary workspace directory.
    state: Path to ``migration_state.json`` inside ``dir``.
    taxonomy: Path to ``proposed_taxonomy.yaml`` inside ``dir``.
    discovery: Path to ``proposed_discovery.yaml`` inside ``dir``.
    access: Path to ``proposed_access_control.yaml`` inside ``dir``.
  """

  def __init__(self):
    """Initializes the instance."""
    self._tmp_dir = tempfile.TemporaryDirectory(prefix="lza_test_")
    self.dir = self._tmp_dir.name
    self.state = os.path.join(self.dir, "migration_state.json")
    self.taxonomy = os.path.join(self.dir, "proposed_taxonomy.yaml")
    self.discovery = os.path.join(self.dir, "proposed_discovery.yaml")
    self.access = os.path.join(self.dir, "proposed_access_control.yaml")

  def cleanup(self) -> None:
    """Deletes the temporary workspace directory."""
    self._tmp_dir.cleanup()

  def __enter__(self) -> Workspace:
    """Enters the context manager and returns this workspace."""
    return self

  def __exit__(self, *unused_args: Any) -> None:
    """Exits the context manager and deletes the temporary directory."""
    self.cleanup()

  def read_state(self) -> dict[str, Any]:
    """Reads and decodes ``migration_state.json``."""
    with open(self.state, "r", encoding="utf-8") as handle:
      return json.load(handle)

  def state_mode(self) -> int:
    """Returns the POSIX permission mode of ``migration_state.json``."""
    return stat.S_IMODE(os.stat(self.state).st_mode)

  def read_yaml(self, path: str) -> dict[str, Any]:
    """Reads and decodes a YAML file."""
    with open(path, "r", encoding="utf-8") as handle:
      return yaml.safe_load(handle)

  def write_yaml(self, path: str, data: Mapping[str, Any]) -> None:
    """Serializes ``data`` to ``path`` as YAML."""
    with open(path, "w", encoding="utf-8") as handle:
      yaml.safe_dump(dict(data), handle, sort_keys=False)


def _unexpected_clients_factory(unused_args: argparse.Namespace) -> NoReturn:
  raise AssertionError("clients requested")


def _env_clients_factory(
    env: fake_gcp.FakeGcp, unused_args: argparse.Namespace
) -> gcp_api.GcpClients:
  return env.clients()


def run_cli(env: fake_gcp.FakeGcp | None, argv: Sequence[str]) -> CliResult:
  """Runs migrate.main with a fake backend, capturing output and exit code.

  Args:
    env: In-memory ``FakeGcp`` backend, or ``None`` to assert that the CLI never
      requests GCP clients (e.g., ``--help`` or usage error tests).
    argv: Command-line arguments passed to ``migrate.main``.

  Returns:
    Captured exit code, stdout, and stderr wrapped in ``CliResult``.
  """
  stdout, stderr = io.StringIO(), io.StringIO()
  factory: Callable[[argparse.Namespace], gcp_api.GcpClients]
  if env is not None:
    factory = functools.partial(_env_clients_factory, env)
  else:
    factory = _unexpected_clients_factory

  with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
    try:
      code = migrate.main(list(argv), clients_factory=factory)
    except SystemExit as exc:  # argparse errors
      code = exc.code if isinstance(exc.code, int) else 1
  return CliResult(code, stdout.getvalue(), stderr.getvalue())


def preview(
    env: fake_gcp.FakeGcp | None, lake: str, ws: Workspace, *extra: str
) -> CliResult:
  """Runs ``preview`` for ``lake`` against the fake environment.

  Args:
    env: In-memory ``FakeGcp`` backend, or ``None`` if clients must not be
      created.
    lake: Full Dataplex lake resource name.
    ws: Temporary test workspace holding generated plan and state files.
    *extra: Additional CLI flags forwarded to ``preview``.

  Returns:
    Captured CLI execution result.
  """
  return run_cli(
      env,
      [
          "preview",
          f"--lake={lake}",
          f"--output-dir={ws.dir}",
          "--owner-email=owner@example.com",
          *extra,
      ],
  )


def run_taxonomy(
    env: fake_gcp.FakeGcp | None, ws: Workspace, *extra: str
) -> CliResult:
  """Runs ``run-taxonomy`` against the fake environment.

  Args:
    env: In-memory ``FakeGcp`` backend, or ``None`` if clients must not be
      created.
    ws: Temporary test workspace holding taxonomy plan and state files.
    *extra: Additional CLI flags forwarded to ``run-taxonomy``.

  Returns:
    Captured CLI execution result.
  """
  return run_cli(
      env,
      [
          "run-taxonomy",
          f"--config={ws.taxonomy}",
          f"--state-file={ws.state}",
          *extra,
      ],
  )


def run_gcs(
    env: fake_gcp.FakeGcp | None, ws: Workspace, *extra: str
) -> CliResult:
  """Runs ``run-gcs-migration`` against the fake environment.

  Args:
    env: In-memory ``FakeGcp`` backend, or ``None`` if clients must not be
      created.
    ws: Temporary test workspace holding discovery plan and state files.
    *extra: Additional CLI flags forwarded to ``run-gcs-migration``.

  Returns:
    Captured CLI execution result.
  """
  return run_cli(
      env,
      [
          "run-gcs-migration",
          f"--config={ws.discovery}",
          f"--state-file={ws.state}",
          *extra,
      ],
  )


def run_access(
    env: fake_gcp.FakeGcp | None, ws: Workspace, *extra: str
) -> CliResult:
  """Runs ``run-access-control`` against the fake environment.

  Args:
    env: In-memory ``FakeGcp`` backend, or ``None`` if clients must not be
      created.
    ws: Temporary test workspace holding access plan and state files.
    *extra: Additional CLI flags forwarded to ``run-access-control``.

  Returns:
    Captured CLI execution result.
  """
  return run_cli(
      env,
      [
          "run-access-control",
          f"--config={ws.access}",
          f"--state-file={ws.state}",
          *extra,
      ],
  )


def run_verify(
    env: fake_gcp.FakeGcp | None, ws: Workspace, *extra: str
) -> CliResult:
  """Runs ``verify-migration`` against the fake environment.

  Args:
    env: In-memory ``FakeGcp`` backend, or ``None`` if clients must not be
      created.
    ws: Temporary test workspace holding plan and state files.
    *extra: Additional CLI flags forwarded to ``verify-migration``.

  Returns:
    Captured CLI execution result.
  """
  return run_cli(
      env,
      [
          "verify-migration",
          f"--config={ws.taxonomy}",
          f"--discovery-config={ws.discovery}",
          f"--access-config={ws.access}",
          f"--state-file={ws.state}",
          *extra,
      ],
  )


def full_pipeline(
    env: fake_gcp.FakeGcp | None,
    lake: str,
    ws: Workspace,
    preview_extra: Sequence[str] = (),
) -> list[CliResult]:
  """Runs all five stages in order and returns their results.

  Args:
    env: In-memory ``FakeGcp`` backend, or ``None`` if clients must not be
      created.
    lake: Full Dataplex lake resource name.
    ws: Temporary test workspace holding plan and state files.
    preview_extra: Additional CLI flags passed to ``preview``.

  Returns:
    Ordered list of ``CliResult`` entries, stopping on the first failure.
  """
  results = [preview(env, lake, ws, *preview_extra)]
  if results[-1].exit_code == 0:
    results.append(run_taxonomy(env, ws))
  if results[-1].exit_code == 0:
    results.append(run_gcs(env, ws))
  if results[-1].exit_code == 0:
    results.append(run_access(env, ws))
  if results[-1].exit_code == 0:
    results.append(run_verify(env, ws))
  return results


def assert_all_ok(
    testcase: unittest.TestCase, results: Sequence[CliResult]
) -> None:
  """Asserts that every CLI result exited with code 0."""
  for idx, result in enumerate(results):
    testcase.assertEqual(
        0,
        result.exit_code,
        f"stage #{idx} failed with {result.exit_code}:\n{result.output}",
    )
