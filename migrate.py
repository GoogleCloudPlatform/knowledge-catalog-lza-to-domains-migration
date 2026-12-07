#!/usr/bin/env python3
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
r"""Dataplex Lakes/Zones/Assets (LZA) to Data Domains migration tool.

Forward-only, idempotent migration in five sequential stages::

    python3 migrate.py preview --lake=projects/P/locations/L/lakes/LAKE
    python3 migrate.py run-taxonomy --config=proposed_taxonomy.yaml
    python3 migrate.py run-gcs-migration --config=proposed_discovery.yaml
    python3 migrate.py run-access-control \
        --config=proposed_access_control.yaml
    python3 migrate.py verify-migration --config=proposed_taxonomy.yaml \
        --discovery-config=proposed_discovery.yaml \
        --access-config=proposed_access_control.yaml

Authentication uses Application Default Credentials
(``gcloud auth application-default login``). Exit codes: 0 success, 1 failure,
2 invalid usage.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import logging
import os
import sys
import traceback
from typing import NoReturn

import config
import errors
import naming

# Stage modules and gcp_api pull in runtime PyPI packages (PyYAML / requests).
# Import them lazily guarded at module load so `--help` and CLI usage errors
# work cleanly without those packages installed.
# pylint: disable=g-import-not-at-top
try:
  import access_control
  import gcp_api
  import gcs_migration
  import preview
  import taxonomy
  import verify_migration
except ModuleNotFoundError as _exc:
  _IMPORT_ERROR: ModuleNotFoundError | None = _exc
else:
  _IMPORT_ERROR = None
# pylint: enable=g-import-not-at-top


class _Parser(argparse.ArgumentParser):
  """ArgumentParser that reports usage errors concisely with exit code 2."""

  def error(self, message: str) -> NoReturn:
    """Reports a usage error without the argparse exit/traceback noise."""
    self.print_usage(sys.stderr)
    sys.stderr.write(f"{self.prog}: error: {message}\n")
    sys.exit(2)


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
  """Adds the flags shared by every stage sub-command."""
  parser.add_argument(
      "--state-file",
      "--state_file",
      dest="state_file",
      default=None,
      help=(
          "Path of migration_state.json (default: <output-dir>/"
          f"{config.DEFAULT_STATE_FILE}); always written with mode 0600."
      ),
  )
  parser.add_argument(
      "--quota-project",
      "--quota_project",
      dest="quota_project",
      default=None,
      help="Project used for API quota/billing (x-goog-user-project).",
  )
  parser.add_argument(
      "--impersonate-service-account",
      "--impersonate_service_account",
      dest="impersonate_service_account",
      default=None,
      help=(
          "Service account to impersonate (also honours "
          "$GOOGLE_IMPERSONATE_SERVICE_ACCOUNT)."
      ),
  )
  parser.add_argument(
      "--verbose",
      "-v",
      action="store_true",
      help="Debug logging, including API request traces.",
  )


def _add_mutation_flags(parser: argparse.ArgumentParser) -> None:
  """Adds dry-run and concurrency flags shared by mutating stage commands."""
  parser.add_argument(
      "--dry-run",
      "--dry_run",
      dest="dry_run",
      action="store_true",
      help=(
          "Only report what would be created: no cloud mutations, and the "
          "state file is neither created nor modified."
      ),
  )
  parser.add_argument(
      "--max-workers",
      "--max_workers",
      dest="max_workers",
      type=int,
      default=config.DEFAULT_MAX_WORKERS,
      help=(
          "Parallel API calls per batch (default"
          f" {config.DEFAULT_MAX_WORKERS})."
      ),
  )


def build_parser() -> argparse.ArgumentParser:
  """Builds the argument parser with one sub-command per stage."""
  parser = _Parser(
      prog="migrate.py",
      description=(
          "Migrate a Dataplex lake (zones, assets, IAM) to Data "
          "Domains, Discovery DataScans and Resource Manager IAM tags."
      ),
      epilog=(
          "Stages are forward-only and idempotent; re-run a failed stage "
          "after fixing the cause and it resumes where it stopped."
      ),
  )
  parser.add_argument(
      "--version",
      action="version",
      version=f"{config.TOOL_NAME} {config.TOOL_VERSION}",
  )
  sub = parser.add_subparsers(dest="command", metavar="COMMAND")
  sub.required = True

  # ---------------------------------------------------------------- preview
  preview_parser = sub.add_parser(
      config.STAGE_PREVIEW,
      help="Read-only assessment; writes the three proposed_*.yaml plans.",
      description="Inspect a lake and generate reviewable migration plans.",
  )
  preview_parser.add_argument(
      "--lake", help="Source lake: projects/P/locations/L/lakes/LAKE"
  )
  preview_parser.add_argument(
      "--project-id",
      "--project_id",
      dest="project_id",
      help="Source project (alternative to --lake).",
  )
  preview_parser.add_argument(
      "--location", help="Source lake location (with --project-id)."
  )
  preview_parser.add_argument(
      "--lake-id",
      "--lake_id",
      dest="lake_id",
      help="Source lake id (with --project-id).",
  )
  preview_parser.add_argument(
      "--target-project",
      "--target_project",
      dest="target_project",
      help="Project hosting the Data Domains (default: lake project).",
  )
  preview_parser.add_argument(
      "--target-location",
      "--target_location",
      dest="target_location",
      help=(
          "Primary location for the Data Domain (default: lake "
          "location); assets elsewhere follow "
          "--multi-region-handling."
      ),
  )
  preview_parser.add_argument(
      "--multi-region-handling",
      "--multi_region_handling",
      dest="multi_region_handling",
      choices=[mode.value for mode in config.MultiRegionHandling],
      default=config.MultiRegionHandling.SPLIT.value,
      help=(
          "split: partition hybrid lakes into <lake>-<location> "
          "domains (default); fail: abort on location mismatch; "
          "skip: exclude mismatched assets."
      ),
  )
  preview_parser.add_argument(
      "--org-id",
      "--org_id",
      dest="org_id",
      help=(
          "Organization id for organization-scoped tag keys "
          "(required when assets span several projects)."
      ),
  )
  preview_parser.add_argument(
      "--owner-email",
      "--owner_email",
      dest="owner_email",
      help="Owner contact e-mail recorded on created domains (required).",
  )
  preview_parser.add_argument(
      "--owner-name",
      "--owner_name",
      dest="owner_name",
      help="Owner contact display name recorded on created domains.",
  )
  preview_parser.add_argument(
      "--include-asset-tags",
      "--include_asset_tags",
      dest="include_asset_tags",
      action="store_true",
      help=(
          "Bind a third 'dataplex-asset' tag to every asset (by "
          "default only assets with asset-level IAM get one)."
      ),
  )
  preview_parser.add_argument(
      "--biglake-connection",
      "--biglake_connection",
      dest="biglake_connection",
      help=(
          "BigLake connection (projects/P/locations/L/connections/C)"
          " used by Discovery DataScans to publish BIGLAKE tables."
      ),
  )
  preview_parser.add_argument(
      "--max-bindings-per-domain",
      "--max_bindings_per_domain",
      dest="max_bindings_per_domain",
      type=int,
      default=config.MAX_BINDINGS_PER_DOMAIN,
      help=argparse.SUPPRESS,
  )
  preview_parser.add_argument(
      "--output-dir",
      "--output_dir",
      dest="output_dir",
      default=config.DEFAULT_OUTPUT_DIR,
      help=f"Directory for plan files (default ./{config.DEFAULT_OUTPUT_DIR}).",
  )
  preview_parser.add_argument(
      "--out-taxonomy-config",
      "--out_taxonomy_config",
      dest="out_taxonomy_config",
      help=argparse.SUPPRESS,
  )
  preview_parser.add_argument(
      "--out-discovery-config",
      "--out_discovery_config",
      dest="out_discovery_config",
      help=argparse.SUPPRESS,
  )
  preview_parser.add_argument(
      "--out-access-config",
      "--out_access_config",
      "--out-bindings-config",
      "--out_bindings_config",
      dest="out_access_config",
      help=argparse.SUPPRESS,
  )
  _add_common_flags(preview_parser)

  # ----------------------------------------------------------- run-taxonomy
  taxonomy_parser = sub.add_parser(
      config.STAGE_TAXONOMY,
      help="Create tag keys/values, Data Domains, subdomains and bindings.",
  )
  taxonomy_parser.add_argument(
      "--config", required=True, help=f"Path of {config.DEFAULT_TAXONOMY_FILE}."
  )
  _add_mutation_flags(taxonomy_parser)
  _add_common_flags(taxonomy_parser)

  # ------------------------------------------------------ run-gcs-migration
  gcs_parser = sub.add_parser(
      config.STAGE_GCS,
      help="Create standalone Discovery DataScans for Cloud Storage assets.",
  )
  gcs_parser.add_argument(
      "--config",
      required=True,
      help=f"Path of {config.DEFAULT_DISCOVERY_FILE}.",
  )
  gcs_parser.add_argument(
      "--include-disabled",
      "--include_disabled",
      dest="include_disabled",
      action="store_true",
      help="Also create scans for assets whose discovery was off.",
  )
  _add_mutation_flags(gcs_parser)
  _add_common_flags(gcs_parser)

  # ----------------------------------------------------- run-access-control
  access_parser = sub.add_parser(
      config.STAGE_ACCESS,
      help="Attach tag bindings and apply conditional project IAM policies.",
  )
  access_parser.add_argument(
      "--config", required=True, help=f"Path of {config.DEFAULT_ACCESS_FILE}."
  )
  _add_mutation_flags(access_parser)
  _add_common_flags(access_parser)

  # ------------------------------------------------------- verify-migration
  verify_parser = sub.add_parser(
      config.STAGE_VERIFY,
      help="Read-only audit of domains, scans, tags and IAM against the plans.",
  )
  verify_parser.add_argument(
      "--config", required=True, help=f"Path of {config.DEFAULT_TAXONOMY_FILE}."
  )
  verify_parser.add_argument(
      "--discovery-config",
      "--discovery_config",
      dest="discovery_config",
      help=f"Path of {config.DEFAULT_DISCOVERY_FILE}.",
  )
  verify_parser.add_argument(
      "--access-config",
      "--access_config",
      dest="access_config",
      help=f"Path of {config.DEFAULT_ACCESS_FILE}.",
  )
  verify_parser.add_argument(
      "--report", help="Write a JSON verification report here."
  )
  _add_common_flags(verify_parser)
  return parser


def _configure_logging(verbose: bool) -> None:
  level = logging.DEBUG if verbose else logging.INFO
  logging.basicConfig(
      level=level,
      stream=sys.stderr,
      format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
      datefmt="%H:%M:%S",
      force=True,
  )
  logging.getLogger("urllib3").setLevel(logging.WARNING)
  logging.getLogger("google").setLevel(logging.WARNING)


def _dispatch(args: argparse.Namespace, clients: gcp_api.GcpClients) -> int:
  """Runs the stage selected on the command line and returns its exit code."""
  if args.command == config.STAGE_PREVIEW:
    return preview.run_preview(args, clients)
  if args.command == config.STAGE_TAXONOMY:
    return taxonomy.run_taxonomy(args, clients)
  if args.command == config.STAGE_GCS:
    return gcs_migration.run_gcs_migration(args, clients)
  if args.command == config.STAGE_ACCESS:
    return access_control.run_access_control(args, clients)
  if args.command == config.STAGE_VERIFY:
    return verify_migration.run_verify(args, clients)
  raise errors.UsageError(f"unknown command '{args.command}'")


def _default_clients_factory(args: argparse.Namespace) -> gcp_api.GcpClients:
  """Builds the live Google Cloud REST clients configured by CLI flags."""
  quota = args.quota_project
  if not quota and args.command == config.STAGE_PREVIEW:
    quota = args.target_project or args.project_id
    if not quota and args.lake:
      quota = naming.parse_lake_name(args.lake).project
  return gcp_api.default_clients(quota, args.impersonate_service_account)


def _validate_args(args: argparse.Namespace) -> None:
  """Validates cross-flag invariants after argparse parsing."""
  if args.command == config.STAGE_PREVIEW:
    if args.lake and any((args.project_id, args.location, args.lake_id)):
      raise errors.UsageError(
          "preview accepts either --lake or the "
          "--project-id/--location/--lake-id trio, not both"
      )
    if not (args.lake or (args.project_id and args.location and args.lake_id)):
      raise errors.UsageError(
          "preview requires --lake=projects/P/locations/L/lakes/LAKE or the "
          "--project-id/--location/--lake-id trio"
      )
    if not (args.owner_email or "").strip():
      raise errors.UsageError(
          "preview requires --owner-email: every created Data Domain must "
          "record an owner contact"
      )
    if not 1 <= args.max_bindings_per_domain <= config.MAX_BINDINGS_PER_DOMAIN:
      raise errors.UsageError(
          "--max-bindings-per-domain must be between 1 and "
          f"{config.MAX_BINDINGS_PER_DOMAIN} "
          f"(got {args.max_bindings_per_domain})"
      )
  elif args.command in (
      config.STAGE_TAXONOMY,
      config.STAGE_GCS,
      config.STAGE_ACCESS,
  ):
    if args.max_workers < 1:
      raise errors.UsageError(
          f"--max-workers must be >= 1 (got {args.max_workers})"
      )


def _run_stage(
    args: argparse.Namespace,
    prog: str,
    factory: Callable[[argparse.Namespace], gcp_api.GcpClients],
) -> int:
  """Executes the selected stage and formats expected CLI exceptions."""
  try:
    _validate_args(args)
    if _IMPORT_ERROR is not None:
      raise errors.MigrationError(
          f"missing required Python dependency ({_IMPORT_ERROR.name})",
          hint="run: pip install -r requirements.txt",
      ) from _IMPORT_ERROR
    with factory(args) as clients:
      return int(_dispatch(args, clients) or 0)
  except errors.UsageError as exc:
    sys.stderr.write(f"{prog}: error: {exc.message}\n")
    if exc.hint:
      sys.stderr.write(f"hint: {exc.hint}\n")
    return exc.exit_code
  except errors.MigrationError as exc:
    sys.stderr.write(f"error: {exc}\n")
    if exc.hint:
      sys.stderr.write(f"hint: {exc.hint}\n")
    if args.verbose:
      traceback.print_exc()
    return exc.exit_code
  except KeyboardInterrupt:
    sys.stderr.write("interrupted; re-run the same command to resume\n")
    return 130
  except Exception as exc:  # pylint: disable=broad-except
    sys.stderr.write(f"unexpected error: {type(exc).__name__}: {exc}\n")
    if args.verbose:
      traceback.print_exc()
    else:
      sys.stderr.write("re-run with --verbose for the full traceback\n")
    return 1


def main(
    argv: Sequence[str] | None = None,
    clients_factory: (
        Callable[[argparse.Namespace], gcp_api.GcpClients] | None
    ) = None,
) -> int:
  """Runs the CLI and returns its process exit code.

  Args:
    argv: Command-line arguments, or ``None`` to read ``sys.argv[1:]``.
    clients_factory: Factory building ``GcpClients`` from parsed arguments, or
      ``None`` to use Application Default Credentials.

  Returns:
    Exit code (``0`` on success, ``1`` on failure, ``2`` on usage error).
  """
  arg_list = list(sys.argv[1:] if argv is None else argv)
  if arg_list and os.path.basename(str(arg_list[0])) == "migrate.py":
    arg_list = arg_list[1:]
  parser = build_parser()
  args = parser.parse_args(arg_list)
  _configure_logging(args.verbose)
  factory = (
      clients_factory
      if clients_factory is not None
      else _default_clients_factory
  )
  return _run_stage(args, parser.prog, factory)


if __name__ == "__main__":
  sys.exit(main())
