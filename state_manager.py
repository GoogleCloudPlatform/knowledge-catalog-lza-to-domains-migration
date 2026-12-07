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
"""Forward-only migration state persisted as a ``0600`` JSON file.

The state file is the idempotency ledger of the tool: every created (or
adopted) cloud resource is recorded under ``resources/<kind>/<key>`` and every
finished stage is appended to ``completed_stages``. Writes are atomic
(temporary file + ``os.replace``) and always end up with POSIX mode ``0600``
regardless of the process umask, because the file can contain principal
e-mail addresses from legacy IAM policies.
"""

from __future__ import annotations

from collections.abc import Iterable
import copy
import datetime
import json
import logging
import os
import stat
import tempfile
import threading
from typing import Any

import config
import errors

LOG = logging.getLogger(__name__)

_SECURE_MODE = 0o600
_RESOURCE_KINDS = (
    "tag_keys",
    "tag_values",
    "data_domains",
    "subdomains",
    "domain_bindings",
    "identity_grants",
    "data_scans",
    "tag_bindings",
    "iam_policy_updates",
)
_REQUIRED_TOP_LEVEL_KEYS = (
    "version",
    "project_id",
    "completed_stages",
    "resources",
)
_RESERVED_KEYS = frozenset({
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
})


def utc_now_iso() -> str:
  """Returns the current UTC time as an ISO-8601 string."""
  return datetime.datetime.now(datetime.timezone.utc).isoformat(
      timespec="seconds"
  )


class MigrationState:
  """In-memory view of ``migration_state.json`` with safe persistence.

  With ``persist=False`` (used by ``--dry-run``) the object behaves exactly
  like a persisted one, but ``save`` is a no-op: dry runs exercise the stage
  logic without creating or modifying the state file.

  Attributes:
    path: File-system path to the ``migration_state.json`` file.
  """

  def __init__(self, path: str, data: dict[str, Any], persist: bool = True):
    """Initializes the instance.

    Args:
      path: File-system path to the state file.
      data: Validated state dictionary backing this instance.
      persist: When ``True``, ``save`` atomically writes ``data`` to ``path``;
        when ``False``, mutations remain in memory only.
    """
    self.path = path
    self._data = data
    self._persist = persist
    self._lock = threading.RLock()

  # ------------------------------------------------------------------ create
  @classmethod
  def create(
      cls,
      path: str,
      project_id: str,
      lake: str,
      source: dict[str, Any] | None = None,
      persist: bool = True,
  ) -> MigrationState:
    """Creates a new state file for ``lake``; refuses to overwrite one.

    Args:
      path: File-system path where the new state file should be written.
      project_id: Target GCP project ID recorded in the state.
      lake: Legacy Dataplex lake resource name tracked by this state.
      source: Optional source-lake metadata dictionary, or ``None`` to store an
        empty mapping.
      persist: When ``True``, immediately writes the new state atomically to
        ``path``; when ``False``, keeps the state in memory only.

    Returns:
      The newly initialized ``MigrationState`` instance.

    Raises:
      errors.StateError: If ``path`` already exists or writing it fails.
    """
    if os.path.lexists(path):
      raise errors.StateError(
          f"state file '{path}' already exists; refusing to overwrite it",
          hint="load it instead, or pass a fresh --state-file / --output-dir",
      )
    now = utc_now_iso()
    data = {
        "version": config.STATE_VERSION,
        "tool_version": config.TOOL_VERSION,
        "project_id": project_id,
        "lake": lake,
        "created_at": now,
        "updated_at": now,
        "completed_stages": [],
        "stages": {},
        "resources": {kind: {} for kind in _RESOURCE_KINDS},
        "lakes": {},
        "iam_policy_updates": {"bindings": []},
        "source": source or {},
    }
    state = cls(path, data, persist=persist)
    state.save()
    return state

  @classmethod
  def load(cls, path: str, persist: bool = True) -> MigrationState:
    """Loads and validates an existing state file.

    Args:
      path: File-system path to the existing state file.
      persist: When ``True``, insecure file permissions are repaired to ``0600``
        and subsequent saves update ``path``. When ``False``, the file on disk
        is left completely untouched (used by ``--dry-run``).

    Returns:
      The loaded and schema-validated ``MigrationState`` instance.

    Raises:
      errors.StateError: If ``path`` is missing, fails security checks, is
        unreadable or malformed JSON, or fails schema validation.
    """
    if not os.path.lexists(path):
      raise errors.StateError(
          f"state file '{path}' does not exist",
          hint="run 'migrate.py preview' first or pass --state-file",
      )
    _check_file_security(path, fix_permissions=persist)
    try:
      with open(path, "r", encoding="utf-8") as handle:
        raw_data = json.load(handle)
    except (OSError, ValueError) as exc:
      raise errors.StateError(
          f"state file '{path}' is corrupted or unreadable: {exc}",
          hint=(
              "restore the file from a backup or re-run 'preview' into a "
              "fresh --output-dir; the tool never overwrites corrupted state"
          ),
      ) from exc
    validated = _validate_schema(raw_data, path)
    return cls(path, validated, persist=persist)

  @classmethod
  def load_or_create(
      cls,
      path: str,
      project_id: str,
      lake: str,
      source: dict[str, Any] | None = None,
      persist: bool = True,
  ) -> MigrationState:
    """Loads the state file if present, otherwise creates it.

    Args:
      path: Location of the state file.
      project_id: Target project recorded in (and checked against) the state.
      lake: Legacy lake recorded in (and checked against) the state.
      source: Optional description of the source lake stored on creation, or
        ``None`` to store an empty mapping.
      persist: When False the file is neither created nor modified (dry run).

    Returns:
      The loaded or freshly initialised state.
    """
    if os.path.lexists(path):
      state = cls.load(path, persist=persist)
      state.ensure_matches(project_id, lake)
      return state
    if persist:
      LOG.warning("State file %s not found; initialising a new one", path)
    else:
      LOG.warning(
          "State file %s not found; dry run continues with an empty "
          "in-memory state (nothing is written)",
          path,
      )
    return cls.create(path, project_id, lake, source, persist=persist)

  # ---------------------------------------------------------------- persist
  @property
  def persistent(self) -> bool:
    """False when the state is in-memory only (dry run)."""
    return self._persist

  def save(self) -> None:
    """Writes the state atomically with mode 0600 (no-op when not persisted)."""
    with self._lock:
      if not self._persist:
        return
      self._data["updated_at"] = utc_now_iso()
      payload = json.dumps(self._data, indent=2, sort_keys=True)
      _atomic_write_secure(self.path, payload)

  # ---------------------------------------------------------------- access
  @property
  def data(self) -> dict[str, Any]:
    """Deep-copied snapshot of the state dictionary backing this instance."""
    with self._lock:
      return copy.deepcopy(self._data)

  @property
  def project_id(self) -> str:
    """The target GCP project ID tracked by this state."""
    with self._lock:
      return self._data["project_id"]

  @property
  def lake(self) -> str | None:
    """The legacy lake resource name, or ``None`` if unset."""
    with self._lock:
      return self._data.get("lake")

  @property
  def completed_stages(self) -> list[str]:
    """Copy of the ordered list of completed stage names."""
    with self._lock:
      return list(self._data.get("completed_stages", []))

  def ensure_matches(self, project_id: str, lake: str | None) -> None:
    """Fails if the state file belongs to a different project or lake.

    Args:
      project_id: Expected target GCP project ID.
      lake: Expected legacy lake resource name, or ``None`` to skip lake
        comparison.

    Raises:
      errors.StateError: If the state's ``project_id`` or ``lake`` differs from
        the expected values.
    """
    recorded_project = self.project_id
    if recorded_project != project_id:
      raise errors.StateError(
          f"state file '{self.path}' belongs to project '{recorded_project}' "
          f"but the configuration targets '{project_id}'",
          hint="use one state file per migrated lake (see --state-file)",
      )
    recorded_lake = self.lake
    if lake and recorded_lake != lake:
      raise errors.StateError(
          f"state file '{self.path}' tracks lake '{recorded_lake}' but the "
          f"configuration describes '{lake}'",
          hint="use one state file per migrated lake (see --state-file)",
      )

  def is_stage_complete(self, stage: str) -> bool:
    """Returns ``True`` if ``stage`` has already been marked complete."""
    with self._lock:
      return stage in self._data.get("completed_stages", [])

  def mark_stage_complete(
      self, stage: str, summary: dict[str, Any] | None = None
  ) -> None:
    """Records a completed stage together with its summary.

    Completing ``verify-migration`` clears its ``stale`` marker; completing any
    other stage marks an existing ``verify-migration`` entry as ``stale`` so
    downstream checks can detect re-runs after verification.

    Args:
      stage: Stage identifier to record as completed.
      summary: Optional counter mapping merged into the stage's status entry, or
        ``None`` when no counters apply.
    """
    with self._lock:
      stages = self._data.setdefault("completed_stages", [])
      if stage not in stages:
        stages.append(stage)
      stage_entries = self._data.setdefault("stages", {})
      entry = stage_entries.setdefault(stage, {})
      entry["completed_at"] = utc_now_iso()
      entry["runs"] = int(entry.get("runs", 0)) + 1
      if summary:
        entry.update(summary)
      if stage == config.STAGE_VERIFY:
        entry["stale"] = False
      elif config.STAGE_VERIFY in stage_entries:
        stage_entries[config.STAGE_VERIFY]["stale"] = True
      self.save()

  def record_stage_progress(self, stage: str, **fields: Any) -> None:
    """Records that a stage has started (for resumability diagnostics)."""
    with self._lock:
      entry = self._data.setdefault("stages", {}).setdefault(stage, {})
      entry.update(fields)
      entry["last_progress_at"] = utc_now_iso()
      self.save()

  # resources ---------------------------------------------------------------
  def has(self, kind: str, key: str) -> bool:
    """Returns ``True`` if a resource is recorded under ``kind``/``key``."""
    with self._lock:
      return key in self._data.get("resources", {}).get(kind, {})

  def get(self, kind: str, key: str, default: Any = None) -> Any:
    """Returns the recorded entry for ``kind``/``key``, or ``default``."""
    with self._lock:
      return self._data.get("resources", {}).get(kind, {}).get(key, default)

  def items(self, kind: str) -> dict[str, Any]:
    """Returns a shallow copy of all recorded entries for ``kind``."""
    with self._lock:
      return dict(self._data.get("resources", {}).get(kind, {}))

  def record(
      self, kind: str, key: str, value: dict[str, Any], save: bool = True
  ) -> None:
    """Stores a created/adopted resource under ``kind``/``key``.

    Args:
      kind: Resource category name (for example ``data_domains``).
      key: Unique resource ledger key within ``kind``.
      value: Metadata dictionary describing the created or adopted resource.
      save: When ``True``, immediately persists the updated state to disk.

    Raises:
      errors.StateError: If ``kind`` is not a recognized resource kind or
        saving to disk fails.
    """
    if kind not in _RESOURCE_KINDS:
      raise errors.StateError(f"unknown state resource kind '{kind}'")
    with self._lock:
      entry = dict(value)
      entry.setdefault("recorded_at", utc_now_iso())
      self._data.setdefault("resources", {}).setdefault(kind, {})[key] = entry
      if save:
        self.save()

  def forget(self, kind: str, key: str, save: bool = True) -> None:
    """Removes a recorded resource (used by the internal rollback)."""
    with self._lock:
      self._data.get("resources", {}).get(kind, {}).pop(key, None)
      if save:
        self.save()

  # contract views ----------------------------------------------------------
  def set_lakes_view(self, lakes: dict[str, Any]) -> None:
    """Stores the lake inventory captured by preview."""
    with self._lock:
      self._data["lakes"] = copy.deepcopy(lakes)
      self.save()

  def set_iam_policy_updates(self, bindings: Iterable[dict[str, Any]]) -> None:
    """Stores the conditional IAM bindings written by access control."""
    with self._lock:
      self._data["iam_policy_updates"] = {"bindings": list(bindings)}
      self.save()

  def get_extra(self, key: str, default: Any = None) -> Any:
    """Thread-safely returns a deep copy of an extra metadata entry.

    Args:
      key: Top-level extra key to read.
      default: Fallback value returned when ``key`` is absent.

    Returns:
      A deep copy of the value stored at ``key``, or a deep copy of
      ``default`` when ``key`` is not present.
    """
    with self._lock:
      return copy.deepcopy(self._data.get(key, default))

  def set_extra(self, key: str, value: Any) -> None:
    """Stores an arbitrary extra value (e.g. planner options).

    Args:
      key: Top-level key to set; must not be a reserved structural state key.
      value: JSON-serializable value to deep-copy and store under ``key``.

    Raises:
      errors.StateError: If ``key`` is a reserved structural state key.
    """
    if key in _RESERVED_KEYS:
      raise errors.StateError(
          f"cannot overwrite reserved state key '{key}' via set_extra"
      )
    with self._lock:
      self._data[key] = copy.deepcopy(value)
      self.save()


# --------------------------------------------------------------------------- #
# helpers                                                                      #
# --------------------------------------------------------------------------- #
def _validate_schema(data: Any, path: str) -> dict[str, Any]:
  """Validates the structure of a loaded state file."""
  if not isinstance(data, dict):
    raise errors.StateError(
        f"state file '{path}' is corrupted: expected a JSON object"
    )
  missing = [
      req_key for req_key in _REQUIRED_TOP_LEVEL_KEYS if req_key not in data
  ]
  if missing:
    raise errors.StateError(
        f"state file '{path}' is missing required fields: {', '.join(missing)}",
        hint="the file was not produced by this tool or is truncated",
    )
  expected_major = config.STATE_VERSION.split(".")[0]
  version = str(data.get("version"))
  if version.split(".")[0] != expected_major:
    raise errors.StateError(
        f"state file '{path}' has unsupported version '{version}' "
        f"(expected {expected_major}.x)"
    )
  project_id = data.get("project_id")
  if not isinstance(project_id, str) or not project_id.strip():
    raise errors.StateError(
        f"state file '{path}' is corrupted: 'project_id' must be a non-empty"
        " string"
    )
  completed_stages = data.get("completed_stages")
  if not isinstance(completed_stages, list) or not all(
      isinstance(stage, str) for stage in completed_stages
  ):
    raise errors.StateError(
        f"state file '{path}' is corrupted: 'completed_stages' must be a list"
        " of strings"
    )
  resources = data.get("resources")
  if not isinstance(resources, dict):
    raise errors.StateError(
        f"state file '{path}' is corrupted: 'resources' must be an object"
    )
  for kind in _RESOURCE_KINDS:
    resources.setdefault(kind, {})
    if not isinstance(resources[kind], dict):
      raise errors.StateError(
          f"state file '{path}' is corrupted: resources.{kind} must be an"
          " object"
      )
  lake = data.get("lake")
  if lake is not None and not isinstance(lake, str):
    raise errors.StateError(
        f"state file '{path}' is corrupted: 'lake' must be a string"
    )
  for dict_key in ("stages", "lakes", "iam_policy_updates", "source"):
    if dict_key in data and not isinstance(data[dict_key], dict):
      raise errors.StateError(
          f"state file '{path}' is corrupted: '{dict_key}' must be an object"
      )
  if "iam_policy_updates" in data and not isinstance(
      data["iam_policy_updates"].get("bindings"), list
  ):
    raise errors.StateError(
        f"state file '{path}' is corrupted: 'iam_policy_updates.bindings'"
        " must be a list"
    )
  data.setdefault("stages", {})
  data.setdefault("lakes", {})
  data.setdefault("iam_policy_updates", {"bindings": []})
  return data


def _check_file_security(path: str, *, fix_permissions: bool = True) -> None:
  """Refuses symlinks / foreign files and enforces 0600 when requested."""
  st = os.lstat(path)
  if stat.S_ISLNK(st.st_mode):
    raise errors.StateError(
        f"state file '{path}' is a symbolic link; refusing to use it"
    )
  if not stat.S_ISREG(st.st_mode):
    raise errors.StateError(f"state file '{path}' is not a regular file")
  if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
    raise errors.StateError(
        f"state file '{path}' is owned by another user (uid {st.st_uid}); "
        "refusing to use it"
    )
  mode = stat.S_IMODE(st.st_mode)
  if mode & 0o077:
    if not fix_permissions:
      LOG.warning(
          "State file %s has insecure permissions %s; leaving untouched in"
          " read-only mode",
          path,
          oct(mode),
      )
      return
    LOG.warning(
        "State file %s had insecure permissions %s; re-enforcing 0600",
        path,
        oct(mode),
    )
    try:
      os.chmod(path, _SECURE_MODE)
    except OSError as exc:
      raise errors.StateError(
          f"state file '{path}' has insecure permissions {oct(mode)} and they "
          f"could not be corrected: {exc}"
      ) from exc


def _atomic_write_secure(path: str, payload: str) -> None:
  """Writes ``payload`` to ``path`` atomically with mode 0600."""
  directory = os.path.dirname(os.path.abspath(path)) or "."
  try:
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(path)}.tmp.",
        dir=directory,
    )
  except OSError as exc:
    raise errors.StateError(f"cannot write state file '{path}': {exc}") from exc
  replaced = False
  handle = None
  try:
    os.fchmod(fd, _SECURE_MODE)  # umask-proof
    handle = os.fdopen(fd, "w", encoding="utf-8")
    with handle:
      handle.write(payload)
      handle.flush()
      os.fsync(handle.fileno())
    if os.path.islink(path):
      raise errors.StateError(
          f"state file '{path}' is a symbolic link; refusing to overwrite it"
      )
    os.replace(tmp_path, path)
    replaced = True
  except OSError as exc:
    raise errors.StateError(f"cannot write state file '{path}': {exc}") from exc
  finally:
    if handle is None:
      try:
        os.close(fd)
      except OSError:
        pass  # Best-effort cleanup; original error takes precedence.
    if not replaced:
      try:
        os.unlink(tmp_path)
      except OSError:
        pass  # Best-effort cleanup; original error takes precedence.
