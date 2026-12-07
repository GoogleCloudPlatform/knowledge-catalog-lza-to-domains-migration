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
"""Exception hierarchy shared by every module of the LZA migration tool.

All expected failure modes derive from ``MigrationError`` so that the CLI can
render a concise, actionable message (plus optional remediation hint) and exit
with a stable exit code instead of dumping a raw Python stack trace.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any


class MigrationError(Exception):
  """Base class for all expected tool failures (exit code 1).

  Attributes:
    exit_code: Process exit code returned by the CLI for this failure kind.
    message: Concise, user-facing description of the failure.
    hint: Optional remediation guidance printed alongside the error, or None.
  """

  exit_code = 1

  def __init__(self, message: str, hint: str | None = None):
    """Initializes the instance.

    Args:
      message: Concise, user-facing description of the failure.
      hint: Optional remediation guidance to display to the operator, or None
        when no extra hint applies.
    """
    super().__init__(message)
    self.message = message
    self.hint = hint

  def __str__(self) -> str:
    return self.message


class UsageError(MigrationError):
  """Invalid command line usage (exit code 2, mirrors argparse)."""

  exit_code = 2


class ValidationError(MigrationError):
  """Configuration, identifier or topology validation failure."""


class SecurityViolationError(MigrationError):
  """SEC-01 project boundary violation detected before any mutation."""


class StateError(MigrationError):
  """State file is missing, corrupted, insecure or inconsistent."""


class ApiError(MigrationError):
  """A Google Cloud API call failed.

  Attributes:
    status: HTTP status code returned by the service, or 0 when unavailable.
    reason: Canonical gRPC / HTTP error reason string, or None when absent.
    details: Structured ``error.details`` entries returned by the API.
    method: HTTP verb of the failed request (e.g. ``GET``, ``POST``).
    url: Request URL of the failed call.
  """

  def __init__(
      self,
      message: str,
      *,
      status: int = 0,
      reason: str | None = None,
      details: Sequence[Any] | None = None,
      method: str = "",
      url: str = "",
      hint: str | None = None,
  ):
    """Initializes the instance.

    Args:
      message: Human-readable error message extracted from the response.
      status: HTTP status code returned by the API (0 if not HTTP-backed).
      reason: Canonical status string from the JSON error payload, or None.
      details: Decoded ``error.details`` entries from the response, or None for
        an empty list.
      method: HTTP method used for the request.
      url: Target URL of the failed request.
      hint: Optional remediation hint for the operator, or None.
    """
    super().__init__(message, hint=hint)
    self.status = status
    self.reason = reason
    self.details: list[Any] = list(details) if details else []
    self.method = method
    self.url = url

  def __str__(self) -> str:
    target = f"{self.method} {self.url}".strip()
    where = f" [{target}]" if target else ""
    code = f"HTTP {self.status}: " if self.status else ""
    return f"{code}{self.message}{where}"


class InvalidArgumentError(ApiError):
  """HTTP 400 / INVALID_ARGUMENT."""


class UnauthenticatedError(ApiError):
  """HTTP 401 / UNAUTHENTICATED (missing or expired credentials)."""


class PermissionDeniedError(ApiError):
  """HTTP 403 / PERMISSION_DENIED that is *not* a VPC-SC violation."""


class VpcServiceControlsError(PermissionDeniedError):
  """HTTP 403 raised by a VPC Service Controls perimeter (SEC-02).

  This error is never retried: the perimeter will keep rejecting the call, so
  the tool fails fast with a perimeter diagnostic instead of backing off.

  Attributes:
    perimeter_id: Unique VPC-SC violation identifier extracted from the error
      payload, or None when the service omitted it.
  """

  def __init__(
      self,
      message: str,
      *,
      status: int | None = 403,
      reason: str | None = "VPC_SERVICE_CONTROLS",
      details: Sequence[Any] | None = None,
      method: str = "",
      url: str = "",
      hint: str | None = None,
      perimeter_id: str | None = None,
  ):
    """Initializes the instance.

    Args:
      message: Human-readable VPC-SC rejection message.
      status: HTTP status code returned by the API (403 by default, or None / 0
        when not HTTP-backed).
      reason: Canonical status string from the JSON error payload, or None.
      details: Decoded ``error.details`` entries from the response, or None for
        an empty list.
      method: HTTP method used for the request.
      url: Target URL of the failed request.
      hint: Optional remediation hint for the operator, or None.
      perimeter_id: Unique VPC-SC identifier from the error details, or None if
        not reported by the API.
    """
    super().__init__(
        message,
        status=0 if status is None else status,
        reason=reason,
        details=details,
        method=method,
        url=url,
        hint=hint,
    )
    self.perimeter_id = perimeter_id


class NotFoundError(ApiError):
  """HTTP 404 / NOT_FOUND."""


class AlreadyExistsError(ApiError):
  """HTTP 409 / ALREADY_EXISTS (safe to adopt the existing resource)."""


class ConflictError(ApiError):
  """HTTP 409 / ABORTED or 412 etag mismatch (optimistic concurrency)."""


class ResourceExhaustedError(ApiError):
  """HTTP 429 that persisted beyond the retry budget."""


class OperationError(ApiError):
  """A long-running operation finished with an error or timed out."""


class TransportError(MigrationError):
  """A network-level failure (connection reset, DNS, timeout)."""
