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
"""Helpers shared by the mutating stages (taxonomy, gcs, access control)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import concurrent.futures
import dataclasses
import logging
import threading
from typing import Any, TypeVar

import config
import errors
import plan_io
import state_manager

LOG = logging.getLogger(__name__)
_T = TypeVar("_T")
_R = TypeVar("_R")


@dataclasses.dataclass
class StageReport:
  """Counters printed at the end of a stage and persisted into the state.

  Attributes:
    stage: CLI stage identifier (for example ``run-taxonomy``).
    created: Count of cloud resources newly created during this stage run.
    adopted: Count of pre-existing cloud resources adopted into state.
    skipped: Count of resources skipped because state already recorded them.
    planned: Count of mutations simulated without changes during ``--dry-run``.
    failed: Count of operations that failed during this stage run.
    notes: Ordered human-readable annotations logged during execution.
  """

  stage: str
  created: int = 0
  adopted: int = 0
  skipped: int = 0
  planned: int = 0
  failed: int = 0
  notes: list[str] = dataclasses.field(default_factory=list)
  _lock: threading.Lock = dataclasses.field(
      default_factory=threading.Lock, init=False, repr=False, compare=False
  )

  def bump(self, field: str, amount: int = 1) -> None:
    """Thread-safely increments a named counter on the report.

    Args:
      field: Counter name (``created``, ``adopted``, ``skipped``, ``planned``,
        or ``failed``).
      amount: Increment to add to the counter.

    Raises:
      ValueError: If ``field`` is not one of the known counter names.
    """
    with self._lock:
      if field == "created":
        self.created += amount
      elif field == "adopted":
        self.adopted += amount
      elif field == "skipped":
        self.skipped += amount
      elif field == "planned":
        self.planned += amount
      elif field == "failed":
        self.failed += amount
      else:
        raise ValueError(f"unknown stage counter {field!r}")

  def note(self, text: str) -> None:
    """Records (and logs) a free-form note about this run."""
    with self._lock:
      self.notes.append(text)
    LOG.info("%s", text)

  def as_dict(self) -> dict[str, int]:
    """Returns the counters as a plain dict (stored in the state file)."""
    with self._lock:
      return {
          "created": self.created,
          "adopted": self.adopted,
          "skipped": self.skipped,
          "planned": self.planned,
          "failed": self.failed,
      }

  def print_summary(self, dry_run: bool) -> None:
    """Prints the one-line stage summary shown to the operator."""
    mode = " (dry run - nothing was changed)" if dry_run else ""
    with self._lock:
      summary = (
          f"{self.stage} complete{mode}: created={self.created} "
          f"adopted={self.adopted} skipped={self.skipped} "
          f"planned={self.planned} failed={self.failed}"
      )
      notes = list(self.notes[-20:])
    print(summary)
    for note in notes:
      print(f"  - {note}")


def load_state(
    plan: Mapping[str, Any],
    *,
    state_file: str | None = None,
    output_dir: str | None = None,
    dry_run: bool = False,
) -> state_manager.MigrationState:
  """Loads (or initialises) the state file matching the plan's source lake.

  With ``dry_run=True`` the state is loaded read-only (or kept in memory when
  the file does not exist yet), so a dry run never creates or modifies it.

  Args:
    plan: Loaded plan mapping (its ``source`` and target project are checked
      against the state).
    state_file: Explicit ``--state-file`` path, or ``None`` to derive a default
      inside ``output_dir``.
    output_dir: Directory containing plan outputs, or ``None`` for ``"."`` when
      ``state_file`` is omitted.
    dry_run: When ``True``, opens existing state read-only and keeps new
      in-memory state non-persistent.

  Returns:
    The migration state for this lake.
  """
  source = plan_io.plan_source(plan)
  project = plan_io.plan_target_project(plan) or ""
  lake = str(source.get("lake") or "")
  state_path = plan_io.resolve_state_path(state_file, output_dir)
  return state_manager.MigrationState.load_or_create(
      state_path, project, lake, source=source, persist=not dry_run
  )


def require_stage(
    state: state_manager.MigrationState, stage: str, current: str
) -> None:
  """Fails unless ``stage`` has completed (stage ordering guard)."""
  if not state.is_stage_complete(stage):
    raise errors.MigrationError(
        f"{current} requires stage '{stage}' to be completed first "
        f"(completed so far: {', '.join(state.completed_stages) or 'none'})",
        hint=f"run 'migrate.py {stage}' with the same --state-file",
    )


def warn_if_stage_missing(
    state: state_manager.MigrationState, stage: str, current: str
) -> None:
  """Logs a warning when a recommended earlier stage has not run."""
  if not state.is_stage_complete(stage):
    LOG.warning(
        "%s is running although stage '%s' has not completed yet",
        current,
        stage,
    )


def run_parallel(
    items: Sequence[_T],
    fn: Callable[[_T], _R],
    max_workers: int = config.DEFAULT_MAX_WORKERS,
    item_label: str = "items",
) -> list[_R]:
  """Runs ``fn`` over ``items`` with a bounded pool; fails fast on errors.

  The first exception cancels the remaining (not yet started) work and is
  re-raised once the in-flight calls have finished, so the state file always
  reflects what actually happened. When several calls fail, a VPC-SC
  violation takes precedence over the other errors (SEC-02).

  Args:
    items: Work items, processed in order of submission.
    fn: Callable applied to each item.
    max_workers: Maximum number of concurrent calls.
    item_label: Human-readable plural noun used in log messages.

  Returns:
    The results of ``fn`` for each item in ``items``, in input order.

  Raises:
    Exception: The first exception raised by ``fn`` (preferring the first
      ``errors.VpcServiceControlsError`` when multiple calls fail).
  """
  if not items:
    return []
  workers = max(1, min(max_workers, len(items)))
  if workers == 1:
    return [fn(item) for item in items]
  results_by_index: dict[int, _R] = {}
  first_error: BaseException | None = None
  pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
  try:
    futures = {pool.submit(fn, item): idx for idx, item in enumerate(items)}
    for future in concurrent.futures.as_completed(futures):
      if future.cancelled():
        continue
      idx = futures[future]
      exc = future.exception()
      if exc is None:
        results_by_index[idx] = future.result()
      else:
        if first_error is None:
          first_error = exc
          LOG.error("Aborting remaining %s after failure: %s", item_label, exc)
          for pending in futures:
            pending.cancel()
        elif isinstance(exc, errors.VpcServiceControlsError) and not isinstance(
            first_error, errors.VpcServiceControlsError
        ):
          first_error = exc
  except BaseException:
    pool.shutdown(wait=True, cancel_futures=True)
    raise
  else:
    pool.shutdown(wait=True)
  if first_error is not None:
    raise first_error
  return [results_by_index[idx] for idx in range(len(items))]
