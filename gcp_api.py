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
"""Thin REST layer over the public Google Cloud JSON APIs.

Design goals:

* **Standalone**: only ``google-auth`` (Application Default Credentials) and
  ``requests`` are needed at runtime; no service-specific client libraries.
* **Testable**: every call goes through a tiny ``Transport`` interface so unit
  tests can plug an in-memory fake without network access or credentials.
* **Resilient but safe**: transient failures (429/5xx/connection errors) are
  retried with exponential backoff; permission failures are never retried and
  VPC Service Controls violations fail fast with a perimeter diagnostic.
"""

from __future__ import annotations

import abc
from collections.abc import Callable, Iterable, Mapping, Sequence
import dataclasses
import functools
import json
import logging
import os
import random
import re
import threading
import time
import types
from typing import Any, TypeVar
import urllib.parse

import google.auth
from google.auth import credentials as auth_credentials
from google.auth import exceptions as auth_exceptions
from google.auth import impersonated_credentials
from google.auth.transport import requests as google_requests
import requests
from requests import adapters as requests_adapters
from requests import exceptions as requests_exceptions

import config
import errors

LOG = logging.getLogger(__name__)

_DEFAULT_POOL_CONNECTIONS = max(10, config.DEFAULT_MAX_WORKERS * 2)
_TransportT = TypeVar("_TransportT", bound="Transport")

_VPC_SC_REASONS = frozenset({
    "VPC_SERVICE_CONTROLS",
    "SECURITY_POLICY_VIOLATED",
    "VPCSERVICECONTROLS",
})
_VPC_SC_MESSAGE_MARKERS = (
    "vpc service controls",
    "vpcservicecontrolsuniqueidentifier",
    "prohibited by organization's policy",
    "prohibited by organization's security policy",
)
_VPC_SC_HINT = (
    "SEC-02: the request was blocked by a VPC-SC perimeter. "
    "Add the API (dataplex, cloudresourcemanager, storage, "
    "bigquery) to the perimeter's accessible services or run the "
    "tool from inside the perimeter; no retries were attempted."
)
_VPC_SC_METADATA_KEYS = (
    "uid",
    "vpcServiceControlsUniqueId",
    "vpcServiceControlsUniqueIdentifier",
    "securityPolicyName",
)
_ALREADY_EXISTS_REASONS = frozenset({
    "ALREADY_EXISTS",
    "alreadyExists",
    "duplicate",
})
_RATE_LIMIT_REASONS = frozenset({
    "rateLimitExceeded",
    "userRateLimitExceeded",
})
_AUTH_403_RE = re.compile(
    r"\b(?:http|status(?:\s+code)?)\s*[:=]?\s*403\b", re.IGNORECASE
)
_GRPC_CODE_TO_ERROR: Mapping[int, type[errors.ApiError]] = (
    types.MappingProxyType({
        3: errors.InvalidArgumentError,
        5: errors.NotFoundError,
        6: errors.AlreadyExistsError,
        7: errors.PermissionDeniedError,
        8: errors.ResourceExhaustedError,
        9: errors.ApiError,
        10: errors.ConflictError,
        16: errors.UnauthenticatedError,
    })
)


@dataclasses.dataclass(frozen=True)
class HttpResponse:
  """Status, decoded JSON body and raw text of one HTTP response.

  Attributes:
    status: Numeric HTTP status code (for example 200 or 404).
    body: Decoded JSON response payload, or None when empty or non-JSON.
    text: Raw response body decoded as text.
  """

  status: int
  body: Any = None
  text: str = ""


class Transport(abc.ABC):
  """Minimal HTTP transport abstraction (implemented by requests and fakes)."""

  @abc.abstractmethod
  def request(
      self,
      method: str,
      url: str,
      *,
      params: Mapping[str, Any] | None = None,
      json_body: Any = None,
      timeout: float = config.HTTP_TIMEOUT_SECONDS,
      headers: Mapping[str, str] | None = None,
  ) -> HttpResponse:
    """Performs one HTTP request.

    Args:
      method: HTTP verb (for example ``GET``, ``POST``, ``PATCH``, ``DELETE``).
      url: Target REST URL.
      params: Optional URL query parameters, or None when none are needed.
      json_body: Optional JSON-serializable payload, or None to omit the body.
      timeout: Request timeout in seconds.
      headers: Optional per-request HTTP headers, or None when none are needed.

    Returns:
      The decoded ``HttpResponse`` returned by the endpoint.

    Raises:
      errors.TransportError: On network, DNS, or timeout failures.
      errors.UnauthenticatedError: When access tokens cannot be obtained.
      errors.PermissionDeniedError: When token minting fails with HTTP 403.
      errors.VpcServiceControlsError: When token minting is blocked by VPC-SC.
      errors.ValidationError: When the request URL or headers are invalid.
    """

  def close(self) -> None:
    """Closes any underlying transport connections."""

  def __enter__(self: _TransportT) -> _TransportT:
    """Enters the context manager and returns this transport."""
    return self

  def __exit__(self, *unused_args: Any) -> None:
    """Exits the context manager and closes underlying connections."""
    self.close()


class RequestsTransport(Transport):
  """Thread-safe transport backed by ``requests.Session`` and ``google-auth``.

  Serializes credential token checks and refreshes across threads with an
  ``RLock``, while giving each worker thread its own ``requests.Session`` via
  ``threading.local()`` so connection pools and cookie jars are never mutated
  concurrently.
  """

  def __init__(
      self,
      session: Any = None,
      extra_headers: Mapping[str, str] | None = None,
      *,
      credentials: auth_credentials.Credentials | None = None,
      max_pool_connections: int = _DEFAULT_POOL_CONNECTIONS,
      session_factory: Callable[[], Any] | None = None,
  ):
    """Initializes the instance.

    Args:
      session: Optional ``requests``-compatible session (primarily for unit
        tests), or None to allocate one ``requests.Session`` per thread.
      extra_headers: Default headers merged into every request, or None when no
        extra headers (beyond ``User-Agent``) are needed.
      credentials: Optional ``google-auth`` credentials refreshed under a lock
        before sending requests, or None when ``session`` handles auth.
      max_pool_connections: Pool connections and max size configured on each
        thread-local ``HTTPAdapter``.
      session_factory: Optional zero-arg callable returning a session when
        ``session`` is None, or None to create standard ``requests.Session``
        instances.
    """
    self._injected_session = session
    self._credentials = credentials
    self._max_pool_connections = max(1, max_pool_connections)
    self._session_factory = session_factory
    self._headers: dict[str, str] = dict(extra_headers or {})
    self._headers.setdefault(
        "User-Agent", f"{config.TOOL_NAME}/{config.TOOL_VERSION}"
    )
    self._auth_lock = threading.RLock()
    self._sessions_lock = threading.Lock()
    self._thread_local = threading.local()
    self._sessions: list[Any] = []
    self._generation = 0
    self._auth_request: google_requests.Request | None = None

  def _build_session(self) -> Any:
    if self._session_factory is not None:
      return self._session_factory()
    session = requests.Session()
    adapter = requests_adapters.HTTPAdapter(
        pool_connections=self._max_pool_connections,
        pool_maxsize=self._max_pool_connections,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session

  def _get_session(self) -> Any:
    """Returns the injected or thread-local ``requests.Session``."""
    if self._injected_session is not None:
      return self._injected_session
    with self._sessions_lock:
      generation = self._generation
    cached = getattr(self._thread_local, "session_entry", None)
    if cached is not None and cached[0] == generation:
      return cached[1]
    session = self._build_session()
    with self._sessions_lock:
      generation = self._generation
      self._sessions.append(session)
    self._thread_local.session_entry = (generation, session)
    return session

  def _get_auth_request(self) -> google_requests.Request:
    if self._auth_request is None:
      if self._session_factory is not None:
        auth_session = self._session_factory()
      else:
        auth_session = requests.Session()
        retry_adapter = requests_adapters.HTTPAdapter(max_retries=3)
        auth_session.mount("https://", retry_adapter)
      self._auth_request = google_requests.Request(auth_session)
      with self._sessions_lock:
        self._sessions.append(auth_session)
    return self._auth_request

  def _send_with_auth(
      self,
      session: Any,
      method: str,
      url: str,
      *,
      params: Mapping[str, Any] | None,
      json_body: Any,
      timeout: float,
      headers: Mapping[str, str] | None,
  ) -> Any:
    """Sends one request with locked token refresh and a single 401 retry."""
    for refresh_attempt in range(2):
      used_token: Any = None
      if self._credentials is not None:
        auth_headers: dict[str, str] = {}
        with self._auth_lock:
          auth_request = functools.partial(
              self._get_auth_request(), timeout=timeout
          )
          if not self._credentials.valid or not self._credentials.token:
            self._credentials.refresh(auth_request)
          self._credentials.before_request(
              auth_request, method, url, auth_headers
          )
          used_token = self._credentials.token
        merged_headers = {**auth_headers, **self._headers, **(headers or {})}
      else:
        merged_headers = {**self._headers, **(headers or {})}

      http_response = session.request(
          method,
          url,
          params=params,
          json=json_body,
          headers=merged_headers,
          timeout=timeout,
      )
      if (
          http_response.status_code == 401
          and self._credentials is not None
          and refresh_attempt == 0
      ):
        with self._auth_lock:
          auth_request = functools.partial(
              self._get_auth_request(), timeout=timeout
          )
          if (
              self._credentials.token == used_token
              or not self._credentials.valid
          ):
            self._credentials.refresh(auth_request)
        continue
      return http_response
    raise AssertionError("unreachable")

  def request(
      self,
      method: str,
      url: str,
      *,
      params: Mapping[str, Any] | None = None,
      json_body: Any = None,
      timeout: float = config.HTTP_TIMEOUT_SECONDS,
      headers: Mapping[str, str] | None = None,
  ) -> HttpResponse:
    """Performs one HTTP request through the thread-local requests session.

    Args:
      method: HTTP verb (for example ``GET``, ``POST``, ``PATCH``, ``DELETE``).
      url: Target REST URL.
      params: Optional URL query parameters, or None when none are needed.
      json_body: Optional JSON-serializable payload, or None to omit the body.
      timeout: Request timeout in seconds.
      headers: Optional per-request HTTP headers, or None when none are needed.

    Returns:
      The decoded ``HttpResponse`` returned by ``requests``.

    Raises:
      errors.TransportError: On retryable network or timeout errors.
      errors.UnauthenticatedError: When ADC or OAuth token refresh fails.
      errors.PermissionDeniedError: When impersonated token minting gets 403.
      errors.VpcServiceControlsError: When impersonation is blocked by VPC-SC.
      errors.ValidationError: When ``requests`` rejects the URL or headers.
    """
    session = self._get_session()
    try:
      http_response = self._send_with_auth(
          session,
          method,
          url,
          params=params,
          json_body=json_body,
          timeout=timeout,
          headers=headers,
      )
    except (
        auth_exceptions.TransportError,
        auth_exceptions.TimeoutError,
    ) as exc:
      raise errors.TransportError(f"{method} {url} failed: {exc}") from exc
    except auth_exceptions.GoogleAuthError as exc:
      raise _map_auth_error(exc, method, url) from exc
    except requests.RequestException as exc:
      if isinstance(
          exc,
          (
              ValueError,
              requests_exceptions.InvalidJSONError,
              requests_exceptions.URLRequired,
          ),
      ):
        raise errors.ValidationError(
            f"invalid HTTP request {method} {url}: {exc}"
        ) from exc
      raise errors.TransportError(f"{method} {url} failed: {exc}") from exc
    text = http_response.text or ""
    body: Any = None
    if text:
      try:
        body = http_response.json()
      except ValueError:
        body = None
    return HttpResponse(status=http_response.status_code, body=body, text=text)

  def close(self) -> None:
    """Closes all underlying HTTP sessions created or wrapped by this object."""
    with self._auth_lock:
      self._auth_request = None
    with self._sessions_lock:
      self._generation += 1
      sessions = list(self._sessions)
      self._sessions.clear()
      if self._injected_session is not None:
        sessions.append(self._injected_session)
    for session in sessions:
      close_fn = getattr(session, "close", None)
      if callable(close_fn):
        close_fn()


def build_authorized_transport(
    quota_project: str | None = None,
    impersonate_service_account: str | None = None,
) -> Transport:
  """Creates a transport authenticated with Application Default Credentials.

  Args:
    quota_project: Project billed for API quota (``x-goog-user-project``), or
      None to fall back to the credential / ADC default project (when
      impersonating, ``x-goog-user-project`` is omitted unless ``quota_project``
      is explicitly set).
    impersonate_service_account: Service account email to impersonate, or None
      to use ``GOOGLE_IMPERSONATE_SERVICE_ACCOUNT`` if set or direct ADC.

  Returns:
    An authenticated ``RequestsTransport`` instance.

  Raises:
    errors.UnauthenticatedError: If Application Default Credentials are missing
      or invalid.
  """
  scopes = [config.CLOUD_PLATFORM_SCOPE]
  try:
    credentials, adc_project = google.auth.default(scopes=scopes)
  except auth_exceptions.GoogleAuthError as exc:
    raise errors.UnauthenticatedError(
        f"Application Default Credentials not found: {exc}",
        hint="run: gcloud auth application-default login",
    ) from exc

  impersonate = impersonate_service_account or os.environ.get(
      "GOOGLE_IMPERSONATE_SERVICE_ACCOUNT"
  )
  if impersonate:
    credentials = impersonated_credentials.Credentials(
        source_credentials=credentials,
        target_principal=impersonate,
        target_scopes=scopes,
        quota_project_id=quota_project,
    )
    LOG.info("Impersonating service account %s", impersonate)
    effective_quota_project = quota_project
  else:
    effective_quota_project = (
        quota_project
        or getattr(credentials, "quota_project_id", None)
        or adc_project
    )

  headers: dict[str, str] = {}
  if effective_quota_project:
    headers["x-goog-user-project"] = effective_quota_project
  return RequestsTransport(
      extra_headers=headers,
      credentials=credentials,
      max_pool_connections=_DEFAULT_POOL_CONNECTIONS,
  )


# --------------------------------------------------------------------------- #
# Error mapping                                                                #
# --------------------------------------------------------------------------- #
def _iter_detail_dicts(details: Sequence[Any]) -> Iterable[Mapping[str, Any]]:
  for detail in details:
    if isinstance(detail, Mapping):
      yield detail


def _extract_error(
    body: Any, text: str, status: int
) -> tuple[str, str | None, list[Any], set[str]]:
  """Extracts message, primary reason, details/errors and all reason strings."""
  err = body.get("error", {}) if isinstance(body, Mapping) else {}
  if not isinstance(err, Mapping):
    err = {"message": str(err)}
  raw_details = err.get("details") or []
  details = (
      list(raw_details) if isinstance(raw_details, list) else [raw_details]
  )
  raw_errors = err.get("errors") or []
  discovery_errors = (
      list(raw_errors) if isinstance(raw_errors, list) else [raw_errors]
  )
  all_details = [*details, *discovery_errors]
  first_disc_msg = next(
      (
          str(item["message"])
          for item in _iter_detail_dicts(discovery_errors)
          if item.get("message")
      ),
      "",
  )
  message = (
      err.get("message") or first_disc_msg or text.strip() or f"HTTP {status}"
  )
  first_disc_reason = next(
      (
          str(item["reason"])
          for item in _iter_detail_dicts(discovery_errors)
          if item.get("reason")
      ),
      None,
  )
  raw_reason = err.get("status") or first_disc_reason
  reason = str(raw_reason) if raw_reason is not None else None
  reasons: set[str] = set()
  if reason:
    reasons.add(reason)
  for entry in _iter_detail_dicts(all_details):
    if entry.get("reason"):
      reasons.add(str(entry["reason"]))
  return str(message), reason, all_details, reasons


def _extract_auth_payload(
    exc: auth_exceptions.GoogleAuthError,
) -> tuple[str, str | None, list[Any], int, str]:
  """Extracts structured error fields and raw text from a google-auth error."""
  raw_parts = [str(arg) for arg in exc.args if arg is not None]
  combined_text = " ".join(raw_parts) or str(exc)
  for arg in exc.args:
    candidate: Any = arg
    if isinstance(arg, bytes):
      candidate = arg.decode("utf-8", errors="replace")
    if isinstance(candidate, str) and candidate.lstrip().startswith("{"):
      try:
        candidate = json.loads(candidate)
      except ValueError:
        continue
    if isinstance(candidate, Mapping):
      err = candidate.get("error")
      status_code = 0
      if isinstance(err, Mapping):
        try:
          status_code = int(err.get("code") or 0)
        except (TypeError, ValueError):
          status_code = 0
      message, reason, details, _ = _extract_error(
          candidate, combined_text, status_code
      )
      return message, reason, details, status_code, combined_text
  return combined_text, None, [], 0, combined_text


def _map_auth_error(
    exc: auth_exceptions.GoogleAuthError, method: str, url: str
) -> errors.ApiError:
  """Maps a google-auth credential/impersonation failure to ApiError."""
  if isinstance(exc, auth_exceptions.RefreshError):
    message, reason, details, err_code, combined_text = _extract_auth_payload(
        exc
    )
    if is_vpc_sc_violation(message, details) or is_vpc_sc_violation(
        combined_text, details
    ):
      return _vpc_sc_error(
          message,
          details,
          status=403,
          reason=reason or "PERMISSION_DENIED",
          method=method,
          url=url,
      )
    lowered = combined_text.lower()
    if (
        err_code == 403
        or reason == "PERMISSION_DENIED"
        or "permission_denied" in lowered
        or "iam.serviceaccounts.getaccesstoken" in lowered
        or bool(_AUTH_403_RE.search(combined_text))
    ):
      hint = permission_hint(message)
      if (
          "iam.serviceaccounts.getaccesstoken" in lowered
          and "serviceAccountTokenCreator" not in hint
      ):
        hint = permission_hint(
            "Permission 'iam.serviceAccounts.getAccessToken' denied"
        )
      return errors.PermissionDeniedError(
          f"could not obtain an access token: {message}",
          status=403,
          reason=reason or "PERMISSION_DENIED",
          details=details,
          method=method,
          url=url,
          hint=hint,
      )
  return errors.UnauthenticatedError(
      f"could not obtain an access token: {exc}",
      method=method,
      url=url,
      hint=(
          "run: gcloud auth application-default login (or pass "
          "--impersonate-service-account)"
      ),
  )


def is_vpc_sc_violation(message: str, details: Sequence[Any]) -> bool:
  """Returns True if an error message/details describe a VPC-SC rejection.

  Args:
    message: Human-readable error message from the response.
    details: Structured ``error.details`` or ``error.errors`` entries.

  Returns:
    ``True`` if the payload indicates a VPC Service Controls or security policy
    rejection, otherwise ``False``.
  """
  lowered = (message or "").lower()
  if any(marker in lowered for marker in _VPC_SC_MESSAGE_MARKERS):
    return True
  for detail in _iter_detail_dicts(details):
    if str(detail.get("reason", "")).upper() in _VPC_SC_REASONS:
      return True
    detail_message = str(detail.get("message", "") or "").lower()
    if any(marker in detail_message for marker in _VPC_SC_MESSAGE_MARKERS):
      return True
    metadata = detail.get("metadata") or {}
    if isinstance(metadata, Mapping) and any(
        "vpc" in str(meta_key).lower()
        or "securitypolicy" in str(meta_key).lower()
        for meta_key in metadata
    ):
      return True
    for violation in detail.get("violations", []) or []:
      if (
          isinstance(violation, Mapping)
          and "VPC" in str(violation.get("type", "")).upper()
      ):
        return True
  return False


def _vpc_sc_perimeter_id(message: str, details: Sequence[Any]) -> str | None:
  """Extracts the VPC-SC unique identifier from an error payload.

  Args:
    message: Human-readable error message from the response.
    details: Structured ``error.details`` or ``error.errors`` entries.

  Returns:
    The VPC-SC unique identifier or security policy name when present in the
    message or error details, or None if no identifier was reported.
  """
  candidates = [message or ""]
  for detail in _iter_detail_dicts(details):
    if detail.get("message"):
      candidates.append(str(detail["message"]))
  for text in candidates:
    match = re.search(
        r"vpcServiceControlsUniqueIdentifier:\s*([A-Za-z0-9_-]+)", text
    )
    if match:
      return match.group(1)
  for detail in _iter_detail_dicts(details):
    metadata = detail.get("metadata") or {}
    if isinstance(metadata, Mapping):
      for key in _VPC_SC_METADATA_KEYS:
        if metadata.get(key):
          return str(metadata[key])
    for key in _VPC_SC_METADATA_KEYS:
      if detail.get(key):
        return str(detail[key])
  return None


def permission_hint(message: str) -> str:
  """Builds an actionable remediation hint for a PERMISSION_DENIED error."""
  match = re.search(r"[Pp]ermission '?([a-zA-Z0-9_.]+)'? denied", message or "")
  permission = match.group(1) if match else None
  role = None
  if permission:
    for prefix, candidate in config.PERMISSION_ROLE_HINTS:
      if permission.startswith(prefix):
        role = candidate
        break
  if permission and role:
    return (
        f"the caller lacks '{permission}'. Grant for example {role}: "
        "gcloud projects add-iam-policy-binding PROJECT_ID "
        f"--member=user:YOU@example.com --role={role}"
    )
  return (
      "verify the caller holds roles/dataplex.admin, "
      "roles/resourcemanager.tagAdmin, roles/resourcemanager.tagUser, "
      "roles/storage.admin and roles/bigquery.admin on the project"
  )


def _vpc_sc_error(
    message: str,
    details: Sequence[Any],
    *,
    status: int = 0,
    reason: str | None = None,
    method: str = "",
    url: str = "",
) -> errors.VpcServiceControlsError:
  """Builds a VpcServiceControlsError with perimeter diagnostic and hint."""
  perimeter = _vpc_sc_perimeter_id(message, details)
  diag = (
      f" (vpcServiceControlsUniqueIdentifier={perimeter})" if perimeter else ""
  )
  return errors.VpcServiceControlsError(
      f"VPC Service Controls perimeter rejected the request{diag}: {message}",
      perimeter_id=perimeter,
      status=status,
      reason=reason,
      details=list(details),
      method=method,
      url=url,
      hint=_VPC_SC_HINT,
  )


def _is_rate_limit_403(response: HttpResponse) -> bool:
  """Returns True when HTTP 403 carries a BigQuery/Discovery rate-limit code."""
  if response.status != 403 or not isinstance(response.body, Mapping):
    return False
  err = response.body.get("error")
  if not isinstance(err, Mapping):
    return False
  if str(err.get("status") or "") in _RATE_LIMIT_REASONS:
    return True
  for key in ("errors", "details"):
    entries = err.get(key)
    if not isinstance(entries, list):
      continue
    for entry in _iter_detail_dicts(entries):
      if str(entry.get("reason") or "") in _RATE_LIMIT_REASONS:
        return True
  return False


def map_http_error(
    response: HttpResponse, method: str, url: str
) -> errors.ApiError:
  """Translates a non-2xx HTTP response into the matching errors.ApiError."""
  message, reason, details, reasons = _extract_error(
      response.body, response.text, response.status
  )
  status = response.status
  if status == 400:
    return errors.InvalidArgumentError(
        message,
        status=status,
        reason=reason,
        details=details,
        method=method,
        url=url,
    )
  if status == 401:
    return errors.UnauthenticatedError(
        message,
        hint="run: gcloud auth application-default login",
        status=status,
        reason=reason,
        details=details,
        method=method,
        url=url,
    )
  if status == 403:
    if _is_rate_limit_403(response):
      return errors.ResourceExhaustedError(
          message,
          hint="quota exhausted; retry later or request more quota",
          status=status,
          reason=reason,
          details=details,
          method=method,
          url=url,
      )
    if is_vpc_sc_violation(message, details):
      return _vpc_sc_error(
          message,
          details,
          status=status,
          reason=reason,
          method=method,
          url=url,
      )
    return errors.PermissionDeniedError(
        message,
        hint=permission_hint(message),
        status=status,
        reason=reason,
        details=details,
        method=method,
        url=url,
    )
  if status == 404:
    return errors.NotFoundError(
        message,
        status=status,
        reason=reason,
        details=details,
        method=method,
        url=url,
    )
  if status == 409:
    if reasons & _ALREADY_EXISTS_REASONS:
      return errors.AlreadyExistsError(
          message,
          status=status,
          reason=reason,
          details=details,
          method=method,
          url=url,
      )
    return errors.ConflictError(
        message,
        status=status,
        reason=reason,
        details=details,
        method=method,
        url=url,
    )
  if status == 412:
    return errors.ConflictError(
        message,
        status=status,
        reason=reason,
        details=details,
        method=method,
        url=url,
    )
  if status == 429:
    return errors.ResourceExhaustedError(
        message,
        hint="quota exhausted; retry later or request more quota",
        status=status,
        reason=reason,
        details=details,
        method=method,
        url=url,
    )
  return errors.ApiError(
      message,
      status=status,
      reason=reason,
      details=details,
      method=method,
      url=url,
  )


def map_operation_error(
    error: Mapping[str, Any], op_name: str
) -> errors.ApiError:
  """Maps a failed long-running operation to the matching ApiError."""
  if not isinstance(error, Mapping):
    return errors.OperationError(str(error), url=op_name)
  raw_code = error.get("code", 0)
  reason_str = "0"
  try:
    code = int(raw_code or 0)
    reason_str = str(code)
  except (TypeError, ValueError):
    code = 0
    reason_str = str(raw_code)
  message = str(error.get("message") or f"operation {op_name} failed")
  raw_details = error.get("details") or []
  details = (
      list(raw_details) if isinstance(raw_details, list) else [raw_details]
  )
  if code == 7 and is_vpc_sc_violation(message, details):
    return _vpc_sc_error(
        message,
        details,
        reason="PERMISSION_DENIED",
        url=op_name,
    )
  klass = _GRPC_CODE_TO_ERROR.get(code, errors.OperationError)
  err = klass(message, reason=reason_str, details=details, url=op_name)
  if isinstance(err, errors.PermissionDeniedError):
    err.hint = permission_hint(message)
  return err


# --------------------------------------------------------------------------- #
# API client with retries, pagination and LRO polling                          #
# --------------------------------------------------------------------------- #
def _finish_operation(op: Mapping[str, Any], op_name: str) -> dict[str, Any]:
  """Returns the response payload of a finished operation (raises on error)."""
  if op.get("error"):
    raise map_operation_error(op["error"], op_name)
  response = op.get("response")
  if isinstance(response, Mapping):
    return {key: val for key, val in response.items() if key != "@type"}
  if "done" in op:
    return {}
  return {
      key: val for key, val in op.items() if key not in ("done", "metadata")
  }


class ApiClient:
  """JSON API client adding retries, error mapping and LRO helpers.

  Attributes:
    RETRYABLE_STATUSES: HTTP status codes that trigger automatic retries.
    sleep: Injectable sleep function taking seconds, used for retries and waits.
    retry_count: Number of retry attempts performed by this client.
  """

  RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})

  def __init__(
      self,
      transport: Transport,
      *,
      max_attempts: int = config.DEFAULT_RETRY_ATTEMPTS,
      base_delay: float = config.DEFAULT_RETRY_BASE_DELAY_SECONDS,
      max_delay: float = config.DEFAULT_RETRY_MAX_DELAY_SECONDS,
      sleep: Callable[[float], None] = time.sleep,
      clock: Callable[[], float] = time.monotonic,
      lro_timeout: float = config.LRO_TIMEOUT_SECONDS,
      lro_poll_interval: float = config.LRO_POLL_INTERVAL_SECONDS,
      jitter: Callable[[], float] = random.random,
  ):
    """Initializes the instance.

    Args:
      transport: Underlying HTTP ``Transport`` implementation.
      max_attempts: Maximum attempts per call (including the initial attempt).
      base_delay: Initial exponential-backoff delay in seconds.
      max_delay: Upper bound on a single backoff sleep in seconds.
      sleep: Injectable sleep function taking seconds (used in retries/LROs).
      clock: Injectable monotonic clock returning elapsed seconds.
      lro_timeout: Maximum seconds to wait for a long-running operation.
      lro_poll_interval: Initial LRO polling interval in seconds.
      jitter: Callable returning a float in ``[0.0, 1.0)`` for backoff jitter.
    """
    self._transport = transport
    self._max_attempts = max(1, max_attempts)
    self._base_delay = base_delay
    self._max_delay = max_delay
    self.sleep = sleep  # public, injectable (used for IAM propagation waits)
    self._clock = clock
    self._lro_timeout = lro_timeout
    self._lro_poll_interval = lro_poll_interval
    self._jitter = jitter
    self._metrics_lock = threading.Lock()
    self.retry_count = 0

  def close(self) -> None:
    """Closes the underlying transport."""
    self._transport.close()

  def __enter__(self) -> ApiClient:
    """Enters the context manager and returns this client."""
    return self

  def __exit__(self, *unused_args: Any) -> None:
    """Exits the context manager and closes the underlying transport."""
    self.close()

  # -- core ------------------------------------------------------------------
  def request(
      self,
      method: str,
      url: str,
      *,
      params: Mapping[str, Any] | None = None,
      body: Any = None,
      timeout: float = config.HTTP_TIMEOUT_SECONDS,
      headers: Mapping[str, str] | None = None,
  ) -> Any:
    """Performs a JSON request with retries and maps HTTP errors.

    Args:
      method: HTTP verb (for example ``GET``, ``POST``, ``PATCH``, ``DELETE``).
      url: Target REST URL.
      params: Optional URL query parameters, or None when none are needed.
      body: Optional JSON-serializable payload, or None to omit the body.
      timeout: Per-attempt HTTP timeout in seconds.
      headers: Optional per-request HTTP headers, or None when none are needed.

    Returns:
      The decoded JSON response body, or ``{}`` when the response body is empty.

    Raises:
      errors.TransportError: If network retries exhaust.
      errors.ApiError: On non-2xx HTTP responses after any retry budget is
        exhausted, or when a 2xx response has a non-empty, non-JSON payload.
      errors.ValidationError: If the transport rejects an invalid URL/request.
    """
    attempt = 0
    while True:
      attempt += 1
      try:
        response = self._transport.request(
            method,
            url,
            params=params,
            json_body=body,
            timeout=timeout,
            headers=headers,
        )
      except errors.TransportError as exc:
        if attempt >= self._max_attempts:
          raise
        self._backoff(attempt, f"{method} {url}: {exc}")
        continue
      if 200 <= response.status < 300:
        if response.body is not None:
          return response.body
        stripped = response.text.strip()
        if not stripped or stripped == "null":
          return {}
        raise errors.ApiError(
            "expected JSON response body, got non-JSON payload: "
            f"{stripped[:200]!r}",
            status=response.status,
            method=method,
            url=url,
        )
      if (
          response.status in self.RETRYABLE_STATUSES
          or _is_rate_limit_403(response)
      ) and attempt < self._max_attempts:
        self._backoff(attempt, f"{method} {url}: HTTP {response.status}")
        continue
      raise map_http_error(response, method, url)

  def _backoff(self, attempt: int, why: str) -> None:
    """Logs a transient failure, counts the retry, and sleeps with jitter."""
    with self._metrics_lock:
      self.retry_count += 1
    delay = min(self._max_delay, self._base_delay * (2 ** (attempt - 1)))
    delay = delay * (0.5 + 0.5 * self._jitter())
    LOG.warning(
        "Transient failure (%s); retrying in %.1fs (attempt %d/%d)",
        why,
        delay,
        attempt,
        self._max_attempts,
    )
    self.sleep(delay)

  def get(self, url: str, params: Mapping[str, Any] | None = None) -> Any:
    """Performs a JSON GET request with retries.

    Args:
      url: Target REST URL.
      params: Optional URL query parameters, or None when none are needed.

    Returns:
      The decoded JSON response body, or ``{}`` when empty.
    """
    return self.request("GET", url, params=params)

  def post(
      self,
      url: str,
      body: Any = None,
      params: Mapping[str, Any] | None = None,
  ) -> Any:
    """Performs a JSON POST request with retries.

    Args:
      url: Target REST URL.
      body: Optional JSON-serializable payload, or None to omit the body.
      params: Optional URL query parameters, or None when none are needed.

    Returns:
      The decoded JSON response body, or ``{}`` when empty.
    """
    return self.request("POST", url, params=params, body=body)

  def patch(
      self,
      url: str,
      body: Any = None,
      params: Mapping[str, Any] | None = None,
      headers: Mapping[str, str] | None = None,
  ) -> Any:
    """Performs a JSON PATCH request with retries.

    Args:
      url: Target REST URL.
      body: Optional JSON-serializable payload, or None to omit the body.
      params: Optional URL query parameters, or None when none are needed.
      headers: Optional per-request HTTP headers, or None when none are needed.

    Returns:
      The decoded JSON response body, or ``{}`` when empty.
    """
    return self.request("PATCH", url, params=params, body=body, headers=headers)

  def delete(self, url: str, params: Mapping[str, Any] | None = None) -> Any:
    """Performs a JSON DELETE request with retries.

    Args:
      url: Target REST URL.
      params: Optional URL query parameters, or None when none are needed.

    Returns:
      The decoded JSON response body, or ``{}`` when empty.
    """
    return self.request("DELETE", url, params=params)

  def paginate(
      self,
      url: str,
      item_key: str,
      params: Mapping[str, Any] | None = None,
  ) -> list[dict[str, Any]]:
    """Returns all items of a paginated list call, following page tokens.

    Args:
      url: List endpoint URL.
      item_key: JSON response field holding the current page's item list.
      params: Optional base query parameters, or None when none are needed.

    Returns:
      Concatenated list of item dictionaries across all returned pages.

    Raises:
      errors.ApiError: On HTTP failure or if the API repeats a ``nextPageToken``
        value.
      errors.TransportError: If network retries exhaust.
    """
    query_params = dict(params or {})
    items: list[dict[str, Any]] = []
    seen_tokens: set[str] = set()
    if query_params.get("pageToken"):
      seen_tokens.add(str(query_params["pageToken"]))
    while True:
      page = self.get(url, params=query_params) or {}
      items.extend(page.get(item_key, []) or [])
      token = page.get("nextPageToken")
      if not token:
        return items
      token_str = str(token)
      if token_str in seen_tokens:
        raise errors.ApiError(
            f"pagination loop detected: repeated nextPageToken {token_str!r}",
            method="GET",
            url=url,
        )
      seen_tokens.add(token_str)
      query_params["pageToken"] = token_str

  # -- long running operations ---------------------------------------------
  def wait_operation(
      self,
      operation: Mapping[str, Any],
      base_url: str,
      what: str = "operation",
  ) -> dict[str, Any]:
    """Polls ``operation`` until done and returns its ``response`` payload.

    Args:
      operation: Initial operation dictionary returned by a mutating call.
      base_url: Service base URL under which ``operation["name"]`` is polled.
      what: Human-readable label included in timeout errors.

    Returns:
      The completed operation's ``response`` payload (with ``@type`` stripped),
      or ``{}`` when no ``response`` dict is returned.

    Raises:
      errors.OperationError: If the operation times out or fails with an
        unmapped error code.
      errors.ApiError: If the completed operation contains a mapped error or
        polling hits a non-retryable HTTP failure.
      errors.TransportError: If polling hits repeated network errors.
    """
    if not isinstance(operation, Mapping):
      return {}
    if operation.get("done") or not operation.get("name"):
      return _finish_operation(operation, str(operation.get("name") or what))
    op_name = _validate_resource_path(str(operation["name"]), "operation name")
    deadline = self._clock() + self._lro_timeout
    delay = self._lro_poll_interval
    while True:
      remaining = deadline - self._clock()
      if remaining <= 0:
        raise errors.OperationError(
            f"timed out after {self._lro_timeout:.0f}s waiting for {what} "
            f"({op_name})",
            url=op_name,
        )
      self.sleep(min(delay, remaining))
      current = self.get(f"{base_url}/{op_name}")
      if current.get("done"):
        return _finish_operation(current, op_name)
      if self._clock() >= deadline:
        raise errors.OperationError(
            f"timed out after {self._lro_timeout:.0f}s waiting for {what} "
            f"({op_name})",
            url=op_name,
        )
      delay = min(delay * 1.5, 15.0)


# --------------------------------------------------------------------------- #
# Path validation / encoding helpers                                           #
# --------------------------------------------------------------------------- #
def _quote_segment(segment: str, field_name: str = "resource segment") -> str:
  """Percent-encodes one atomic path segment after rejecting empty/traversal."""
  text = str(segment)
  if not text or text in (".", ".."):
    raise errors.ValidationError(
        f"invalid {field_name}: {segment!r} cannot be empty or '.'/'..'"
    )
  return urllib.parse.quote(text, safe="")


def _validate_resource_path(
    name: str,
    field_name: str = "resource name",
    *,
    prefix: str | None = None,
    preserve_encoding: bool = False,
) -> str:
  """Validates a multi-segment resource path against path/query injection."""
  if not isinstance(name, str) or not name:
    raise errors.ValidationError(
        f"invalid {field_name}: must be a non-empty string"
    )
  if prefix is not None and not name.startswith(prefix):
    raise errors.ValidationError(
        f"invalid {field_name} {name!r}: must start with {prefix!r}"
    )
  if (
      name.startswith("/")
      or any(ch in name for ch in ("?", "#", "\\"))
      or ".." in name
      or any(ch.isspace() or ord(ch) < 32 for ch in name)
  ):
    raise errors.ValidationError(
        f"invalid {field_name} {name!r}: contains disallowed path characters"
    )
  segments = name.split("/")
  for seg in segments:
    unquoted = urllib.parse.unquote(seg)
    if (
        not seg
        or seg in (".", "..")
        or unquoted in (".", "..")
        or ".." in unquoted.split("/")
    ):
      raise errors.ValidationError(
          f"invalid {field_name} {name!r}: contains empty or '.'/'..' segments"
      )
  if preserve_encoding:
    return name
  return "/".join(urllib.parse.quote(seg, safe=":") for seg in segments)


# --------------------------------------------------------------------------- #
# Service wrappers                                                             #
# --------------------------------------------------------------------------- #
class DataplexApi:
  """Dataplex v1: lakes/zones/assets (read), data domains, bindings, scans."""

  def __init__(self, client: ApiClient, base_url: str = config.DATAPLEX_API):
    """Initializes the instance.

    Args:
      client: Retrying ``ApiClient`` used to send REST calls.
      base_url: Base URL of the Dataplex v1 REST API.
    """
    self._client = client
    self._base = base_url

  def _url(self, name: str) -> str:
    safe_name = _validate_resource_path(name, "Dataplex resource name")
    return f"{self._base}/{safe_name}"

  # legacy LZA (read-only)
  def get_lake(self, lake_name: str) -> dict[str, Any]:
    """Reads the metadata of a legacy Dataplex lake."""
    return self._client.get(self._url(lake_name))

  def list_zones(self, lake_name: str) -> list[dict[str, Any]]:
    """Lists the zones of a legacy lake."""
    return self._client.paginate(
        self._url(f"{lake_name}/zones"), "zones", params={"pageSize": 500}
    )

  def list_assets(self, zone_name: str) -> list[dict[str, Any]]:
    """Lists the assets of a legacy zone."""
    return self._client.paginate(
        self._url(f"{zone_name}/assets"), "assets", params={"pageSize": 500}
    )

  def get_iam_policy(self, resource_name: str) -> dict[str, Any]:
    """Reads the IAM policy of a lake, zone or asset."""
    # Dataplex transcodes GetIamPolicy as GET with query parameters (unlike
    # Resource Manager v1, which uses POST with a body).
    return self._client.get(
        self._url(f"{resource_name}:getIamPolicy"),
        params={"options.requestedPolicyVersion": config.IAM_POLICY_VERSION},
    )

  # data domains (subdomains are data domains with ``parentDataDomain``)
  def get_data_domain(self, name: str) -> dict[str, Any]:
    """Reads a Data Domain or Subdomain by full resource name."""
    return self._client.get(self._url(name))

  def create_data_domain(
      self, parent: str, domain_id: str, body: Mapping[str, Any]
  ) -> dict[str, Any]:
    """Creates a Data Domain (or Subdomain) and waits for the operation."""
    op = self._client.post(
        self._url(f"{parent}/dataDomains"),
        body=dict(body),
        params={config.DATA_DOMAIN_ID_PARAM: domain_id},
    )
    return self._client.wait_operation(
        op, self._base, f"data domain {domain_id}"
    )

  def delete_data_domain(self, name: str) -> None:
    """Deletes a Data Domain (or Subdomain) and waits for completion."""
    op = self._client.delete(self._url(name))
    self._client.wait_operation(op, self._base, f"delete {name}")

  def list_domain_bindings(self, domain_name: str) -> list[dict[str, Any]]:
    """Lists the Domain Bindings of a (sub)domain."""
    # The list response wraps items in ``dataDomainBindings`` (verified
    # against the live API on 2026-10-13), not ``bindings``.
    return self._client.paginate(
        self._url(f"{domain_name}/bindings"),
        "dataDomainBindings",
        params={"pageSize": 500},
    )

  def create_domain_binding(
      self, domain_name: str, binding_id: str, resource: str
  ) -> dict[str, Any]:
    """Binds a resource to a (sub)domain and waits for the operation."""
    op = self._client.post(
        self._url(f"{domain_name}/bindings"),
        body={"resource": resource},
        params={config.DOMAIN_BINDING_ID_PARAM: binding_id},
    )
    return self._client.wait_operation(op, self._base, f"binding {binding_id}")

  def delete_domain_binding(self, name: str) -> None:
    """Deletes a Domain Binding and waits for completion."""
    op = self._client.delete(self._url(name))
    self._client.wait_operation(op, self._base, f"delete {name}")

  # data scans
  def get_data_scan(self, name: str) -> dict[str, Any]:
    """Reads a DataScan in BASIC view."""
    return self._client.get(self._url(name), params={"view": "BASIC"})

  def create_data_scan(
      self, parent: str, scan_id: str, body: Mapping[str, Any]
  ) -> dict[str, Any]:
    """Creates a DataScan and waits for the operation."""
    op = self._client.post(
        self._url(f"{parent}/dataScans"),
        body=dict(body),
        params={config.DATA_SCAN_ID_PARAM: scan_id},
    )
    return self._client.wait_operation(op, self._base, f"data scan {scan_id}")

  def delete_data_scan(self, name: str) -> None:
    """Deletes a DataScan and waits for completion."""
    op = self._client.delete(self._url(name))
    self._client.wait_operation(op, self._base, f"delete {name}")

  # legacy deletion (internal decommission only)
  def delete_resource(self, name: str) -> None:
    """Deletes a legacy Dataplex lake, zone or asset and waits for LRO."""
    op = self._client.delete(self._url(name))
    self._client.wait_operation(op, self._base, f"delete {name}")


class ResourceManagerApi:
  """Cloud Resource Manager: projects, tags, tag bindings and project IAM."""

  def __init__(
      self,
      client: ApiClient,
      v3_url: str = config.CRM_V3_API,
      v1_url: str = config.CRM_V1_API,
  ):
    """Initializes the instance.

    Args:
      client: Retrying ``ApiClient`` used to send REST calls.
      v3_url: Base URL of the Cloud Resource Manager v3 API.
      v1_url: Base URL of the Cloud Resource Manager v1 API (project IAM).
    """
    self._client = client
    self._v3 = v3_url
    self._v1 = v1_url

  def get_project(self, project_id: str) -> dict[str, Any]:
    """Reads project metadata (including numeric project number)."""
    encoded = _quote_segment(project_id, "project_id")
    return self._client.get(f"{self._v3}/projects/{encoded}")

  # tag keys / values -------------------------------------------------------
  def list_tag_keys(self, parent: str) -> list[dict[str, Any]]:
    """Lists the tag keys of a project or organization."""
    return self._client.paginate(
        f"{self._v3}/tagKeys",
        "tagKeys",
        params={"parent": parent, "pageSize": 300},
    )

  def get_tag_key(self, name: str) -> dict[str, Any]:
    """Reads a tag key by resource name (``tagKeys/<id>``)."""
    safe_name = _validate_resource_path(name, "tag key name", prefix="tagKeys/")
    return self._client.get(f"{self._v3}/{safe_name}")

  def create_tag_key(
      self, parent: str, short_name: str, description: str = ""
  ) -> dict[str, Any]:
    """Creates a tag key and waits for the operation."""
    op = self._client.post(
        f"{self._v3}/tagKeys",
        body={
            "parent": parent,
            "shortName": short_name,
            "description": description[:256],
        },
    )
    return self._client.wait_operation(op, self._v3, f"tag key {short_name}")

  def delete_tag_key(self, name: str) -> None:
    """Deletes a tag key and waits for completion."""
    safe_name = _validate_resource_path(name, "tag key name", prefix="tagKeys/")
    op = self._client.delete(f"{self._v3}/{safe_name}")
    self._client.wait_operation(op, self._v3, f"delete {name}")

  def list_tag_values(self, tag_key_name: str) -> list[dict[str, Any]]:
    """Lists the values of a tag key."""
    return self._client.paginate(
        f"{self._v3}/tagValues",
        "tagValues",
        params={"parent": tag_key_name, "pageSize": 300},
    )

  def create_tag_value(
      self, tag_key_name: str, short_name: str, description: str = ""
  ) -> dict[str, Any]:
    """Creates a tag value and waits for the operation."""
    op = self._client.post(
        f"{self._v3}/tagValues",
        body={
            "parent": tag_key_name,
            "shortName": short_name,
            "description": description[:256],
        },
    )
    return self._client.wait_operation(op, self._v3, f"tag value {short_name}")

  def delete_tag_value(self, name: str) -> None:
    """Deletes a tag value and waits for completion."""
    safe_name = _validate_resource_path(
        name, "tag value name", prefix="tagValues/"
    )
    op = self._client.delete(f"{self._v3}/{safe_name}")
    self._client.wait_operation(op, self._v3, f"delete {name}")

  # tag bindings (location-aware) ------------------------------------------
  def list_tag_bindings(
      self, resource_full_name: str, location: str | None
  ) -> list[dict[str, Any]]:
    """Lists the tag bindings attached to a resource.

    Args:
      resource_full_name: Service-qualified resource name (``//...``).
      location: Resource location for regional Resource Manager routing, or None
        to query the global Resource Manager v3 endpoint.

    Returns:
      All ``tagBindings`` entries attached to ``resource_full_name``.
    """
    base = config.regional_crm_api(location)
    return self._client.paginate(
        f"{base}/tagBindings",
        "tagBindings",
        params={"parent": resource_full_name, "pageSize": 300},
    )

  def create_tag_binding(
      self,
      resource_full_name: str,
      tag_value_name: str,
      location: str | None,
  ) -> dict[str, Any]:
    """Attaches a tag value to a resource and waits for the operation.

    Args:
      resource_full_name: Service-qualified resource name (``//...``).
      tag_value_name: Resource name of the tag value (``tagValues/<id>``).
      location: Resource location used to select the regional Resource Manager
        endpoint, or None to use the global endpoint.

    Returns:
      The created ``TagBinding`` resource dictionary.
    """
    base = config.regional_crm_api(location)
    op = self._client.post(
        f"{base}/tagBindings",
        body={"parent": resource_full_name, "tagValue": tag_value_name},
    )
    return self._client.wait_operation(
        op, base, f"tag binding {tag_value_name} -> {resource_full_name}"
    )

  def delete_tag_binding(self, binding_name: str, location: str | None) -> None:
    """Detaches a tag binding through the matching regional or global endpoint.

    Args:
      binding_name: Full ``tagBindings/...`` resource name to delete.
      location: Resource location used to select the regional Resource Manager
        endpoint, or None to use the global endpoint.
    """
    safe_name = _validate_resource_path(
        binding_name,
        "tag binding name",
        prefix="tagBindings/",
        preserve_encoding=True,
    )
    base = config.regional_crm_api(location)
    op = self._client.delete(f"{base}/{safe_name}")
    self._client.wait_operation(op, base, f"delete {binding_name}")

  # project IAM -------------------------------------------------------------
  def get_project_iam_policy(self, project_id: str) -> dict[str, Any]:
    """Reads a project IAM policy (version 3, with conditions)."""
    encoded = _quote_segment(project_id, "project_id")
    return self._client.post(
        f"{self._v1}/projects/{encoded}:getIamPolicy",
        body={"options": {"requestedPolicyVersion": config.IAM_POLICY_VERSION}},
    )

  def set_project_iam_policy(
      self, project_id: str, policy: Mapping[str, Any]
  ) -> dict[str, Any]:
    """Writes a project IAM policy, protected by its etag."""
    encoded = _quote_segment(project_id, "project_id")
    return self._client.post(
        f"{self._v1}/projects/{encoded}:setIamPolicy",
        body={"policy": dict(policy)},
    )


class StorageApi:
  """Cloud Storage JSON API (bucket metadata and bucket IAM)."""

  def __init__(self, client: ApiClient, base_url: str = config.STORAGE_API):
    """Initializes the instance.

    Args:
      client: Retrying ``ApiClient`` used to send REST calls.
      base_url: Base URL of the Cloud Storage v1 JSON API.
    """
    self._client = client
    self._base = base_url

  def get_bucket(self, bucket: str) -> dict[str, Any]:
    """Reads bucket metadata (location, owning project)."""
    encoded = _quote_segment(bucket, "bucket")
    return self._client.get(
        f"{self._base}/b/{encoded}",
        params={
            "fields": (
                "name,location,locationType,projectNumber,customPlacementConfig"
            )
        },
    )

  def get_bucket_iam_policy(self, bucket: str) -> dict[str, Any]:
    """Reads the IAM policy of a bucket."""
    encoded = _quote_segment(bucket, "bucket")
    return self._client.get(
        f"{self._base}/b/{encoded}/iam",
        params={"optionsRequestedPolicyVersion": config.IAM_POLICY_VERSION},
    )

  def set_bucket_iam_policy(
      self, bucket: str, policy: Mapping[str, Any]
  ) -> dict[str, Any]:
    """Writes the IAM policy of a bucket."""
    encoded = _quote_segment(bucket, "bucket")
    return self._client.request(
        "PUT", f"{self._base}/b/{encoded}/iam", body=dict(policy)
    )


class BigQueryApi:
  """BigQuery v2 API (dataset metadata and dataset access entries)."""

  def __init__(self, client: ApiClient, base_url: str = config.BIGQUERY_API):
    """Initializes the instance.

    Args:
      client: Retrying ``ApiClient`` used to send REST calls.
      base_url: Base URL of the BigQuery v2 REST API.
    """
    self._client = client
    self._base = base_url

  def get_dataset(self, project: str, dataset: str) -> dict[str, Any]:
    """Reads BigQuery dataset metadata (including location, access and etag)."""
    encoded_project = _quote_segment(project, "project")
    encoded_dataset = _quote_segment(dataset, "dataset")
    return self._client.get(
        f"{self._base}/projects/{encoded_project}/datasets/{encoded_dataset}"
    )

  def patch_dataset_access(
      self,
      project: str,
      dataset: str,
      access: Sequence[Mapping[str, Any]],
      etag: str | None = None,
  ) -> dict[str, Any]:
    """Replaces the access list (ACL) of a dataset.

    Args:
      project: Project of the dataset.
      dataset: Dataset id.
      access: The complete new access list.
      etag: Etag read together with the current access list, or None for an
        unconditional patch; when given, the update uses ``If-Match`` so a
        concurrent change surfaces as a 412 / ConflictError.

    Returns:
      The updated dataset resource.
    """
    encoded_project = _quote_segment(project, "project")
    encoded_dataset = _quote_segment(dataset, "dataset")
    headers = {"If-Match": etag} if etag else None
    return self._client.patch(
        f"{self._base}/projects/{encoded_project}/datasets/{encoded_dataset}",
        body={"access": list(access)},
        headers=headers,
    )


@dataclasses.dataclass(frozen=True)
class GcpClients:
  """Bundle of service wrappers sharing one ApiClient.

  Attributes:
    client: Shared retrying ``ApiClient`` instance.
    dataplex: Dataplex v1 facade.
    resource_manager: Cloud Resource Manager v1/v3 facade.
    storage: Cloud Storage v1 facade.
    bigquery: BigQuery v2 facade.
  """

  client: ApiClient
  dataplex: DataplexApi
  resource_manager: ResourceManagerApi
  storage: StorageApi
  bigquery: BigQueryApi

  @classmethod
  def from_client(cls, client: ApiClient) -> GcpClients:
    """Builds the per-service facades on top of one ApiClient."""
    return cls(
        client=client,
        dataplex=DataplexApi(client),
        resource_manager=ResourceManagerApi(client),
        storage=StorageApi(client),
        bigquery=BigQueryApi(client),
    )

  @classmethod
  def from_transport(
      cls, transport: Transport, **client_kwargs: Any
  ) -> GcpClients:
    """Builds the facades on top of a transport (used with fakes)."""
    return cls.from_client(ApiClient(transport, **client_kwargs))

  def close(self) -> None:
    """Closes the shared underlying client and transport."""
    self.client.close()

  def __enter__(self) -> GcpClients:
    """Enters the context manager and returns this client bundle."""
    return self

  def __exit__(self, *unused_args: Any) -> None:
    """Exits the context manager and closes the underlying transport."""
    self.close()


def default_clients(
    quota_project: str | None = None,
    impersonate_service_account: str | None = None,
) -> GcpClients:
  """Builds API clients authenticated with Application Default Credentials.

  Args:
    quota_project: Billing/quota project ID, or None to use credential defaults.
    impersonate_service_account: Service account email to impersonate, or None
      to use ``GOOGLE_IMPERSONATE_SERVICE_ACCOUNT`` if set or direct ADC.

  Returns:
    A ``GcpClients`` bundle backed by ``RequestsTransport``.
  """
  transport = build_authorized_transport(
      quota_project, impersonate_service_account
  )
  return GcpClients.from_transport(transport)
