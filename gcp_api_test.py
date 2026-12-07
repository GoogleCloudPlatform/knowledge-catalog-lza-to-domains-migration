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
"""Tests for the REST layer: retries, VPC-SC fast-fail, error mapping, LROs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from concurrent import futures
import datetime
import json
import os
import threading
from typing import Any
import unittest
from unittest import mock

import google.auth
from google.auth import credentials as auth_credentials
from google.auth import exceptions as auth_exceptions
from google.auth import impersonated_credentials
import requests
from requests import exceptions as requests_exceptions

import config
import errors
import fake_gcp
import gcp_api


class _ScriptedTransport(gcp_api.Transport):
  """Returns scripted responses in order (or raises scripted exceptions)."""

  def __init__(self, responses: Sequence[gcp_api.HttpResponse | Exception]):
    self.responses = list(responses)
    self.calls: list[tuple[str, str, Any, Any]] = []

  def request(
      self,
      method: str,
      url: str,
      *,
      params: Mapping[str, Any] | None = None,
      json_body: Any = None,
      timeout: float = 60,
      headers: Mapping[str, str] | None = None,
  ) -> gcp_api.HttpResponse:
    del timeout, headers  # Unused by the scripted transport.
    self.calls.append((method, url, params, json_body))
    item = self.responses.pop(0)
    if isinstance(item, Exception):
      raise item
    return item


class _RecordingTransport(gcp_api.Transport):
  """Records request URLs and returns a canned 200 OK response."""

  def __init__(self, response: gcp_api.HttpResponse | None = None):
    self.calls: list[tuple[str, str, Any, Any, Any]] = []
    self._response = response or fake_gcp.ok_response({})

  def request(
      self,
      method: str,
      url: str,
      *,
      params: Mapping[str, Any] | None = None,
      json_body: Any = None,
      timeout: float = 60,
      headers: Mapping[str, str] | None = None,
  ) -> gcp_api.HttpResponse:
    del timeout
    self.calls.append((method, url, params, json_body, headers))
    return self._response


def _client(
    transport: gcp_api.Transport, **kwargs: Any
) -> tuple[gcp_api.ApiClient, list[float]]:
  sleeps: list[float] = []
  kwargs.setdefault("sleep", sleeps.append)
  kwargs.setdefault("jitter", lambda: 1.0)
  return gcp_api.ApiClient(transport, **kwargs), sleeps


def _require_hint(err: errors.MigrationError) -> str:
  if err.hint is None:
    raise AssertionError(f"expected non-None hint on {err!r}")
  return err.hint


class RetryTest(unittest.TestCase):

  def test_transient_5xx_and_429_are_retried_with_backoff(self):
    transport = _ScriptedTransport([
        fake_gcp.error_response(503, "unavailable"),
        fake_gcp.error_response(429, "quota"),
        fake_gcp.ok_response({"ok": True}),
    ])
    client, sleeps = _client(transport)
    self.assertEqual({"ok": True}, client.get("https://example.com/y"))
    self.assertEqual(3, len(transport.calls))
    self.assertEqual([1.0, 2.0], sleeps)

  def test_retry_budget_exhausted_raises_mapped_error(self):
    transport = _ScriptedTransport([fake_gcp.error_response(503, "down")] * 3)
    client, _ = _client(transport, max_attempts=3)
    with self.assertRaisesRegex(errors.ApiError, "down") as ctx:
      client.get("https://example.com/y")
    self.assertEqual(503, ctx.exception.status)
    self.assertEqual(3, len(transport.calls))

  def test_connection_errors_are_retried(self):
    transport = _ScriptedTransport(
        [errors.TransportError("reset"), fake_gcp.ok_response({"fine": 1})]
    )
    client, _ = _client(transport)
    self.assertEqual({"fine": 1}, client.get("https://example.com/y"))
    self.assertEqual(1, client.retry_count)

  def test_permission_denied_is_never_retried_and_has_hint(self):
    transport = _ScriptedTransport(
        [fake_gcp.permission_error("dataplex.dataDomains.create")] * 5
    )
    client, sleeps = _client(transport)
    with self.assertRaisesRegex(
        errors.PermissionDeniedError, "dataplex.dataDomains.create"
    ) as ctx:
      client.post("https://dataplex.googleapis.com/v1/x")
    self.assertNotIsInstance(ctx.exception, errors.VpcServiceControlsError)
    self.assertEqual(1, len(transport.calls))
    self.assertEqual([], sleeps)
    hint = _require_hint(ctx.exception)
    self.assertIn("roles/dataplex.admin", hint)
    self.assertIn("dataplex.dataDomains.create", hint)

  def test_bigquery_403_rate_limit_is_retried_and_maps_exhaustion(self):
    rate_limit_resp = gcp_api.HttpResponse(
        status=403,
        body={
            "error": {
                "code": 403,
                "message": "Exceeded rate limits: too many dataset updates",
                "errors": [{
                    "domain": "usageLimits",
                    "reason": "rateLimitExceeded",
                    "message": "Exceeded rate limits",
                }],
            }
        },
        text="",
    )
    transport = _ScriptedTransport(
        [rate_limit_resp, rate_limit_resp, fake_gcp.ok_response({"ok": 1})]
    )
    client, sleeps = _client(transport)
    self.assertEqual({"ok": 1}, client.get("https://bigquery.googleapis.com/x"))
    self.assertEqual([1.0, 2.0], sleeps)

    user_rate_limit_resp = gcp_api.HttpResponse(
        status=403,
        body={
            "error": {
                "code": 403,
                "message": "User rate limit exceeded",
                "errors": [{"reason": "userRateLimitExceeded"}],
            }
        },
        text="",
    )
    exhausted_transport = _ScriptedTransport([user_rate_limit_resp] * 2)
    exhausted_client, exhausted_sleeps = _client(
        exhausted_transport, max_attempts=2
    )
    with self.assertRaisesRegex(
        errors.ResourceExhaustedError, "User rate limit exceeded"
    ) as ctx:
      exhausted_client.get("https://bigquery.googleapis.com/x")
    self.assertEqual([1.0], exhausted_sleeps)
    self.assertIn("quota exhausted", _require_hint(ctx.exception))


class VpcScTest(unittest.TestCase):

  def test_vpc_sc_403_fails_fast_without_retry(self):
    transport = _ScriptedTransport([fake_gcp.vpc_sc_error()] * 5)
    client, sleeps = _client(transport)
    with self.assertRaisesRegex(
        errors.VpcServiceControlsError, "abc123-perimeter"
    ) as ctx:
      client.post("https://dataplex.googleapis.com/v1/x")
    self.assertEqual(1, len(transport.calls))
    self.assertEqual([], sleeps)
    self.assertEqual("abc123-perimeter", ctx.exception.perimeter_id)
    self.assertIn("SEC-02", _require_hint(ctx.exception))

  def test_vpc_sc_detection_variants(self):
    self.assertTrue(
        gcp_api.is_vpc_sc_violation(
            "Request is prohibited by organization's policy", []
        )
    )
    self.assertTrue(
        gcp_api.is_vpc_sc_violation(
            "denied", [{"reason": "VPC_SERVICE_CONTROLS"}]
        )
    )
    self.assertTrue(
        gcp_api.is_vpc_sc_violation(
            "denied", [{"reason": "vpcServiceControls"}]
        )
    )
    self.assertTrue(
        gcp_api.is_vpc_sc_violation(
            "denied", [{"metadata": {"securityPolicyName": "p"}}]
        )
    )
    self.assertFalse(
        gcp_api.is_vpc_sc_violation(
            "Permission 'x' denied on resource",
            [{"reason": "IAM_PERMISSION_DENIED"}],
        )
    )

  def test_discovery_vpc_sc_403_fails_fast_with_perimeter_id(self):
    discovery_vpc_sc = gcp_api.HttpResponse(
        status=403,
        body={
            "error": {
                "code": 403,
                "message": (
                    "VPC Service Controls: Request is prohibited by "
                    "organization's policy."
                ),
                "errors": [{
                    "domain": "global",
                    "reason": "vpcServiceControls",
                    "message": "Request is prohibited by organization's policy",
                    "metadata": {
                        "vpcServiceControlsUniqueIdentifier": "disc-perim-42"
                    },
                }],
            }
        },
        text="",
    )
    transport = _ScriptedTransport([discovery_vpc_sc] * 3)
    client, sleeps = _client(transport)
    with self.assertRaisesRegex(
        errors.VpcServiceControlsError, "disc-perim-42"
    ) as ctx:
      client.get("https://storage.googleapis.com/storage/v1/b/bucket")
    self.assertEqual(1, len(transport.calls))
    self.assertEqual([], sleeps)
    self.assertEqual("disc-perim-42", ctx.exception.perimeter_id)
    self.assertIn("SEC-02", _require_hint(ctx.exception))

  def test_plain_403_is_distinguished_from_vpc_sc(self):
    err = gcp_api.map_http_error(
        fake_gcp.permission_error("resourcemanager.tagKeys.create"), "POST", "u"
    )
    self.assertIsInstance(err, errors.PermissionDeniedError)
    self.assertNotIsInstance(err, errors.VpcServiceControlsError)
    self.assertIn("roles/resourcemanager.tagAdmin", _require_hint(err))

  def test_lro_vpc_sc_error_carries_sec_02_hint_and_perimeter_diagnostic(self):
    client, _ = _client(_ScriptedTransport([]))
    with self.assertRaisesRegex(
        errors.VpcServiceControlsError, "lro-perim-99"
    ) as ctx:
      client.wait_operation(
          {
              "name": "projects/p/locations/l/operations/op1",
              "done": True,
              "error": {
                  "code": 7,
                  "message": "Request is prohibited by organization's policy",
                  "details": [{
                      "reason": "SECURITY_POLICY_VIOLATED",
                      "metadata": {"uid": "lro-perim-99"},
                  }],
              },
          },
          config.DATAPLEX_API,
      )
    self.assertEqual("lro-perim-99", ctx.exception.perimeter_id)
    self.assertIn(
        "VPC Service Controls perimeter rejected the request"
        " (vpcServiceControlsUniqueIdentifier=lro-perim-99): Request is"
        " prohibited by organization's policy",
        str(ctx.exception),
    )
    self.assertIn("SEC-02", _require_hint(ctx.exception))

    with self.assertRaisesRegex(
        errors.VpcServiceControlsError, "prohibited by organization's policy"
    ) as no_uid_ctx:
      client.wait_operation(
          {
              "name": "projects/p/locations/l/operations/op2",
              "done": True,
              "error": {
                  "code": 7,
                  "message": "Request is prohibited by organization's policy",
                  "details": [],
              },
          },
          config.DATAPLEX_API,
      )
    self.assertIsNone(no_uid_ctx.exception.perimeter_id)
    self.assertIn(
        "VPC Service Controls perimeter rejected the request: Request is"
        " prohibited by organization's policy",
        str(no_uid_ctx.exception),
    )
    self.assertIn("SEC-02", _require_hint(no_uid_ctx.exception))


class ErrorMappingTest(unittest.TestCase):

  def test_status_codes_map_to_classes(self):
    cases = [
        (400, "INVALID_ARGUMENT", errors.InvalidArgumentError),
        (401, "UNAUTHENTICATED", errors.UnauthenticatedError),
        (404, "NOT_FOUND", errors.NotFoundError),
        (409, "ALREADY_EXISTS", errors.AlreadyExistsError),
        (409, "ABORTED", errors.ConflictError),
        (409, "", errors.ConflictError),
        (412, "FAILED_PRECONDITION", errors.ConflictError),
        (500, "INTERNAL", errors.ApiError),
    ]
    for status, reason, klass in cases:
      with self.subTest(status=status, reason=reason):
        err = gcp_api.map_http_error(
            fake_gcp.error_response(status, "m", reason), "GET", "https://u"
        )
        self.assertIsInstance(err, klass)
        self.assertEqual(status, err.status)

  def test_discovery_409_reasons_map_safely(self):
    cases = [
        ("alreadyExists", errors.AlreadyExistsError),
        ("duplicate", errors.AlreadyExistsError),
        ("conflict", errors.ConflictError),
        ("aborted", errors.ConflictError),
        (None, errors.ConflictError),
    ]
    for disc_reason, klass in cases:
      with self.subTest(disc_reason=disc_reason):
        err_list = [{"reason": disc_reason}] if disc_reason else []
        resp = gcp_api.HttpResponse(
            status=409,
            body={"error": {"code": 409, "message": "409", "errors": err_list}},
            text="",
        )
        err = gcp_api.map_http_error(resp, "POST", "https://u")
        self.assertIsInstance(err, klass)
        self.assertEqual(409, err.status)

  def test_non_json_409_maps_to_conflict_not_already_exists(self):
    resp = gcp_api.HttpResponse(status=409, body=None, text="conflict")
    err = gcp_api.map_http_error(resp, "POST", "https://u")
    self.assertIsInstance(err, errors.ConflictError)
    self.assertNotIsInstance(err, errors.AlreadyExistsError)

  def test_unauthenticated_hint_points_to_adc(self):
    err = gcp_api.map_http_error(
        fake_gcp.error_response(401, "no token"), "GET", "u"
    )
    self.assertIn("gcloud auth application-default login", _require_hint(err))

  def test_non_json_body_is_tolerated(self):
    resp = gcp_api.HttpResponse(status=502, body=None, text="<html>bad</html>")
    err = gcp_api.map_http_error(resp, "GET", "u")
    self.assertIn("<html>bad</html>", err.message)

  def test_map_operation_error_handles_non_numeric_code(self):
    err = gcp_api.map_operation_error(
        {"code": "ABORTED", "message": "aborted op"}, "operations/1"
    )
    self.assertIsInstance(err, errors.OperationError)
    self.assertEqual("ABORTED", err.reason)
    self.assertEqual("aborted op", err.message)

  def test_2xx_non_json_raises_api_error_and_empty_or_null_returns_empty(self):
    transport = _ScriptedTransport([
        gcp_api.HttpResponse(status=200, body=None, text="<html>login</html>"),
    ])
    client, sleeps = _client(transport)
    with self.assertRaisesRegex(
        errors.ApiError, "expected JSON response body"
    ) as ctx:
      client.get("https://example.test/x")
    self.assertEqual(200, ctx.exception.status)
    self.assertEqual(1, len(transport.calls))
    self.assertEqual([], sleeps)

    for status, text in (
        (200, ""),
        (204, "  \n"),
        (200, "null"),
        (200, "  null  "),
    ):
      with self.subTest(status=status, text=text):
        ok_client, _ = _client(
            _ScriptedTransport([
                gcp_api.HttpResponse(status=status, body=None, text=text),
            ])
        )
        self.assertEqual({}, ok_client.get("https://example.test/x"))

  def test_invalid_json_and_url_required_raise_validation_error(self):
    for exc in (
        requests_exceptions.InvalidJSONError("Out of range float values"),
        requests_exceptions.URLRequired("A valid URL is required"),
    ):
      with self.subTest(exc=type(exc).__name__):
        session = _FailingSession(exc)
        client, sleeps = _client(gcp_api.RequestsTransport(session))
        with self.assertRaisesRegex(
            errors.ValidationError, "invalid HTTP request"
        ):
          client.post("https://example.test/x", body={"bad": "payload"})
        self.assertEqual(1, session.calls)
        self.assertEqual([], sleeps)


class _FailingSession:
  """Session stub that always raises ``exc``."""

  def __init__(self, exc: BaseException):
    self._exc = exc
    self.calls = 0

  def request(self, *args: Any, **kwargs: Any) -> Any:
    del args, kwargs
    self.calls += 1
    raise self._exc


class _FakeHttpResponse:
  """Minimal ``requests.Response`` lookalike for unit tests."""

  def __init__(self, status_code: int, payload: Any = None, text: str = ""):
    self.status_code = status_code
    self._payload = payload
    self.text = text or (json.dumps(payload) if payload is not None else "")

  def json(self) -> Any:
    return self._payload


class _TrackingSession:
  """Session fake tracking thread identity, headers, and close() calls."""

  def __init__(self, statuses: list[int] | None = None):
    self.thread_ids: set[int] = set()
    self.headers_seen: list[dict[str, str]] = []
    self.closed = False
    self._statuses = list(statuses or [])

  def request(
      self,
      method: str,
      url: str,
      *,
      params: Any = None,
      headers: Mapping[str, str] | None = None,
      timeout: float = 60,
      **unused_kwargs: Any,
  ) -> _FakeHttpResponse:
    del method, url, params, timeout, unused_kwargs
    self.thread_ids.add(threading.get_ident())
    self.headers_seen.append(dict(headers or {}))
    status = self._statuses.pop(0) if self._statuses else 200
    return _FakeHttpResponse(status, {"ok": status == 200})

  def mount(self, prefix: str, adapter: Any) -> None:
    del prefix, adapter

  def close(self) -> None:
    self.closed = True


class _FakeCredentials(auth_credentials.Credentials):
  """Thread-safe counting credentials fake for ``RequestsTransport`` tests."""

  def __init__(
      self,
      initial_token: str | None = None,
      quota_project_id: str | None = None,
  ):
    super().__init__()
    self.token = initial_token
    self._quota_project_id = quota_project_id
    self.refresh_count = 0
    if initial_token is not None:
      self.expiry = datetime.datetime.now(datetime.timezone.utc).replace(
          tzinfo=None
      ) + datetime.timedelta(hours=1)

  @property
  def quota_project_id(self) -> str | None:
    return self._quota_project_id

  def refresh(self, request: Any) -> None:
    del request
    self.refresh_count += 1
    self.token = f"token-{self.refresh_count}"
    self.expiry = datetime.datetime.now(datetime.timezone.utc).replace(
        tzinfo=None
    ) + datetime.timedelta(hours=1)


class RequestsTransportTest(unittest.TestCase):

  def test_credential_refresh_failure_fails_fast(self):
    # A token refresh failure (expired ADC, metadata server without scopes)
    # is not a transient network error: it must surface as Unauthenticated
    # with the ADC hint, without consuming the retry budget.
    session = _FailingSession(
        auth_exceptions.RefreshError("No service account scopes")
    )
    client = gcp_api.ApiClient(
        gcp_api.RequestsTransport(session), sleep=lambda _: None
    )
    with self.assertRaisesRegex(
        errors.UnauthenticatedError, "No service account scopes"
    ) as ctx:
      client.get("https://dataplex.googleapis.com/v1/projects/p/locations/l")
    self.assertIn(
        "gcloud auth application-default login",
        _require_hint(ctx.exception),
    )
    self.assertEqual(1, session.calls)

  def test_expired_adc_with_403_substring_or_permission_word_is_unauth(self):
    url = "https://dataplex.googleapis.com/v1/projects/p/locations/l"
    for msg in (
        "invalid_grant for project 100403999",
        "expired token: check permission for project 100403999",
    ):
      with self.subTest(msg=msg):
        session = _FailingSession(auth_exceptions.RefreshError(msg))
        client = gcp_api.ApiClient(
            gcp_api.RequestsTransport(session), sleep=lambda _: None
        )
        with self.assertRaisesRegex(errors.UnauthenticatedError, msg):
          client.get(url)
        self.assertEqual(1, session.calls)

    session = _FailingSession(
        auth_exceptions.RefreshError("HTTP 403: Forbidden")
    )
    client = gcp_api.ApiClient(
        gcp_api.RequestsTransport(session), sleep=lambda _: None
    )
    with self.assertRaisesRegex(
        errors.PermissionDeniedError, "HTTP 403"
    ) as ctx:
      client.get(url)
    self.assertNotIsInstance(ctx.exception, errors.VpcServiceControlsError)

  def test_impersonation_403_refresh_error_surfaces_token_creator_hint(self):
    payload = json.dumps({
        "error": {
            "code": 403,
            "message": (
                "Permission 'iam.serviceAccounts.getAccessToken' denied on "
                "resource (or it may not exist)."
            ),
            "status": "PERMISSION_DENIED",
        }
    })
    session = _FailingSession(
        auth_exceptions.RefreshError(
            "Unable to acquire impersonated credentials", payload
        )
    )
    client = gcp_api.ApiClient(
        gcp_api.RequestsTransport(session), sleep=lambda _: None
    )
    with self.assertRaisesRegex(
        errors.PermissionDeniedError, "iam.serviceAccounts.getAccessToken"
    ) as ctx:
      client.get("https://dataplex.googleapis.com/v1/projects/p/locations/l")
    self.assertNotIsInstance(ctx.exception, errors.VpcServiceControlsError)
    self.assertIn(
        "roles/iam.serviceAccountTokenCreator",
        _require_hint(ctx.exception),
    )
    self.assertEqual(1, session.calls)

  def test_impersonation_vpc_sc_refresh_error_surfaces_sec02(self):
    payload = json.dumps({
        "error": {
            "code": 403,
            "message": (
                "Request is prohibited by organization's policy. "
                "vpcServiceControlsUniqueIdentifier: imp-perim-9"
            ),
            "status": "PERMISSION_DENIED",
            "details": [{
                "reason": "SECURITY_POLICY_VIOLATED",
                "metadata": {"uid": "imp-perim-9"},
            }],
        }
    })
    session = _FailingSession(
        auth_exceptions.RefreshError(
            "Unable to acquire impersonated credentials", payload
        )
    )
    client = gcp_api.ApiClient(
        gcp_api.RequestsTransport(session), sleep=lambda _: None
    )
    with self.assertRaisesRegex(
        errors.VpcServiceControlsError, "imp-perim-9"
    ) as ctx:
      client.get("https://dataplex.googleapis.com/v1/projects/p/locations/l")
    self.assertEqual("imp-perim-9", ctx.exception.perimeter_id)
    self.assertIn("SEC-02", _require_hint(ctx.exception))
    self.assertEqual(1, session.calls)

  def test_invalid_url_raises_validation_error_without_retry(self):
    session = _FailingSession(requests_exceptions.InvalidURL("bad url"))
    client, sleeps = _client(gcp_api.RequestsTransport(session))
    with self.assertRaisesRegex(errors.ValidationError, "invalid HTTP request"):
      client.get("https://example.test/x")
    self.assertEqual(1, session.calls)
    self.assertEqual([], sleeps)

  def test_programming_error_is_not_wrapped_as_transport_error(self):
    session = _FailingSession(TypeError("Object of type set is not JSON"))
    client, sleeps = _client(gcp_api.RequestsTransport(session))
    with self.assertRaisesRegex(TypeError, "Object of type set"):
      client.post("https://example.test/x", body={"bad": {1}})
    self.assertEqual(1, session.calls)
    self.assertEqual([], sleeps)

  def test_network_failures_remain_transport_errors(self):
    session = _FailingSession(requests.ConnectionError("connection reset"))
    transport = gcp_api.RequestsTransport(session)
    with self.assertRaisesRegex(errors.TransportError, "connection reset"):
      transport.request("GET", "https://example.test/x")

  def test_concurrent_requests_lock_refresh_use_thread_local_sessions(self):
    created_sessions: list[_TrackingSession] = []
    sessions_lock = threading.Lock()

    def make_session() -> _TrackingSession:
      sess = _TrackingSession()
      with sessions_lock:
        created_sessions.append(sess)
      return sess

    creds = _FakeCredentials(initial_token=None)
    barrier = threading.Barrier(8)
    with gcp_api.RequestsTransport(
        credentials=creds,
        extra_headers={"x-goog-user-project": "quota-p"},
        session_factory=make_session,
    ) as transport:

      def worker() -> int:
        barrier.wait(timeout=5)
        return transport.request("GET", "https://example.test/x").status

      with futures.ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(lambda _: worker(), range(8)))

    self.assertEqual([200] * 8, statuses)
    self.assertEqual(1, creds.refresh_count)
    # 8 worker sessions plus 1 dedicated auth_request session.
    self.assertEqual(9, len(created_sessions))
    self.assertTrue(all(sess.closed for sess in created_sessions))
    api_sessions = [sess for sess in created_sessions if sess.headers_seen]
    self.assertEqual(8, len(api_sessions))
    for sess in api_sessions:
      self.assertEqual(1, len(sess.thread_ids))
      self.assertEqual("Bearer token-1", sess.headers_seen[0]["authorization"])
      self.assertEqual("quota-p", sess.headers_seen[0]["x-goog-user-project"])

  def test_401_triggers_single_token_refresh_and_retry(self):
    sess = _TrackingSession(statuses=[401, 200])
    creds = _FakeCredentials(initial_token="stale-token")
    with gcp_api.RequestsTransport(
        credentials=creds,
        session_factory=lambda: sess,
    ) as transport:
      response = transport.request("GET", "https://example.test/x")
    self.assertEqual(200, response.status)
    self.assertEqual(1, creds.refresh_count)
    self.assertEqual(
        ["Bearer stale-token", "Bearer token-1"],
        [hdrs["authorization"] for hdrs in sess.headers_seen],
    )


class BuildAuthorizedTransportTest(unittest.TestCase):

  def test_quota_project_precedence_and_impersonation(self):
    creds = _FakeCredentials(initial_token="tok", quota_project_id="cred-quota")
    flag_sess = _TrackingSession()
    with (
        mock.patch.object(
            google.auth, "default", return_value=(creds, "adc-proj")
        ),
        mock.patch.object(requests, "Session", return_value=flag_sess),
    ):
      with gcp_api.build_authorized_transport(
          quota_project="flag-quota"
      ) as transport:
        self.assertIsInstance(transport, gcp_api.RequestsTransport)
        transport.request("GET", "https://example.test/x")
    self.assertEqual(
        "flag-quota", flag_sess.headers_seen[0]["x-goog-user-project"]
    )

    env_sess = _TrackingSession()
    imp_creds = _FakeCredentials(initial_token="imp-tok", quota_project_id=None)
    with (
        mock.patch.object(
            google.auth, "default", return_value=(creds, "adc-proj")
        ),
        mock.patch.object(
            impersonated_credentials, "Credentials", return_value=imp_creds
        ) as mock_imp,
        mock.patch.object(requests, "Session", return_value=env_sess),
        mock.patch.dict(
            os.environ,
            {
                "GOOGLE_IMPERSONATE_SERVICE_ACCOUNT": (
                    "env@p.iam.gserviceaccount.com"
                )
            },
        ),
    ):
      with gcp_api.build_authorized_transport() as env_transport:
        env_transport.request("GET", "https://example.test/x")
    mock_imp.assert_called_once_with(
        source_credentials=creds,
        target_principal="env@p.iam.gserviceaccount.com",
        target_scopes=[config.CLOUD_PLATFORM_SCOPE],
        quota_project_id=None,
    )
    self.assertNotIn("x-goog-user-project", env_sess.headers_seen[0])
    self.assertEqual(
        "Bearer imp-tok", env_sess.headers_seen[0]["authorization"]
    )

    adc_sess = _TrackingSession()
    adc_creds = _FakeCredentials(initial_token="adc-tok")
    with (
        mock.patch.object(
            google.auth, "default", return_value=(adc_creds, "adc-proj")
        ),
        mock.patch.object(
            impersonated_credentials, "Credentials", return_value=imp_creds
        ) as mock_flag_imp,
        mock.patch.object(requests, "Session", return_value=adc_sess),
        mock.patch.dict(os.environ, {}, clear=True),
    ):
      with gcp_api.build_authorized_transport(
          impersonate_service_account="sa@p.iam.gserviceaccount.com"
      ) as sa_transport:
        sa_transport.request("GET", "https://example.test/x")
    mock_flag_imp.assert_called_once_with(
        source_credentials=adc_creds,
        target_principal="sa@p.iam.gserviceaccount.com",
        target_scopes=[config.CLOUD_PLATFORM_SCOPE],
        quota_project_id=None,
    )
    self.assertNotIn("x-goog-user-project", adc_sess.headers_seen[0])
    explicit_imp_creds = _FakeCredentials(
        initial_token="imp-tok", quota_project_id="explicit-quota"
    )
    with (
        mock.patch.object(
            google.auth, "default", return_value=(adc_creds, "adc-proj")
        ),
        mock.patch.object(
            impersonated_credentials,
            "Credentials",
            return_value=explicit_imp_creds,
        ) as mock_explicit_imp,
        mock.patch.object(requests, "Session", return_value=adc_sess),
        mock.patch.dict(os.environ, {}, clear=True),
    ):
      with gcp_api.build_authorized_transport(
          quota_project="explicit-quota",
          impersonate_service_account="sa@p.iam.gserviceaccount.com",
      ) as explicit_sa_transport:
        explicit_sa_transport.request("GET", "https://example.test/x")
    mock_explicit_imp.assert_called_once_with(
        source_credentials=adc_creds,
        target_principal="sa@p.iam.gserviceaccount.com",
        target_scopes=[config.CLOUD_PLATFORM_SCOPE],
        quota_project_id="explicit-quota",
    )
    self.assertEqual(
        "explicit-quota", adc_sess.headers_seen[-1]["x-goog-user-project"]
    )
    with (
        mock.patch.object(
            google.auth, "default", return_value=(creds, "adc-proj")
        ),
        mock.patch.object(requests, "Session", return_value=adc_sess),
        mock.patch.dict(os.environ, {}, clear=True),
    ):
      with gcp_api.build_authorized_transport() as cred_transport:
        cred_transport.request("GET", "https://example.test/x")
    self.assertEqual(
        "cred-quota", adc_sess.headers_seen[-1]["x-goog-user-project"]
    )
    with (
        mock.patch.object(
            google.auth, "default", return_value=(adc_creds, "adc-proj")
        ),
        mock.patch.object(requests, "Session", return_value=adc_sess),
        mock.patch.dict(os.environ, {}, clear=True),
    ):
      with gcp_api.build_authorized_transport() as direct_transport:
        direct_transport.request("GET", "https://example.test/x")
    self.assertEqual(
        "adc-proj", adc_sess.headers_seen[-1]["x-goog-user-project"]
    )

  def test_missing_adc_raises_unauthenticated_with_hint(self):
    with mock.patch.object(
        google.auth,
        "default",
        side_effect=auth_exceptions.DefaultCredentialsError("missing adc"),
    ):
      with self.assertRaisesRegex(
          errors.UnauthenticatedError, "missing adc"
      ) as ctx:
        gcp_api.build_authorized_transport()
    self.assertIn(
        "gcloud auth application-default login",
        _require_hint(ctx.exception),
    )


class LroTest(unittest.TestCase):

  def test_wait_operation_polls_until_done(self):
    transport = _ScriptedTransport([
        fake_gcp.ok_response(
            {"name": "projects/p/locations/l/operations/1", "done": False}
        ),
        fake_gcp.ok_response({
            "name": "projects/p/locations/l/operations/1",
            "done": True,
            "response": {"@type": "t", "name": "r"},
        }),
    ])
    client, _ = _client(transport)
    result = client.wait_operation(
        {"name": "projects/p/locations/l/operations/1", "done": False},
        config.DATAPLEX_API,
    )
    self.assertEqual({"name": "r"}, result)
    self.assertEqual(2, len(transport.calls))
    self.assertTrue(
        all(call[1].endswith("/operations/1") for call in transport.calls)
    )

  def test_wait_operation_maps_errors(self):
    transport = _ScriptedTransport([
        fake_gcp.ok_response({
            "name": "operations/2",
            "done": True,
            "error": {"code": 6, "message": "exists"},
        }),
    ])
    client, _ = _client(transport)
    with self.assertRaisesRegex(errors.AlreadyExistsError, "exists"):
      client.wait_operation({"name": "operations/2"}, config.CRM_V3_API)

  def test_wait_operation_times_out_and_clamps_delay(self):
    responses = [
        fake_gcp.ok_response({"name": "operations/3", "done": False})
    ] * 50
    transport = _ScriptedTransport(responses)
    clock = {"t": 0.0}

    def fake_clock() -> float:
      clock["t"] += 100.0
      return clock["t"]

    client, sleeps = _client(
        transport, clock=fake_clock, lro_timeout=250, lro_poll_interval=300
    )
    with self.assertRaisesRegex(errors.OperationError, "timed out"):
      client.wait_operation({"name": "operations/3"}, config.CRM_V3_API)
    # deadline = 100 + 250 = 350; next clock read = 200 -> remaining = 150.
    self.assertEqual([150.0], sleeps)

  def test_done_operation_returns_immediately(self):
    client, _ = _client(_ScriptedTransport([]))
    self.assertEqual(
        {"x": 1},
        client.wait_operation(
            {"name": "op", "done": True, "response": {"x": 1}}, "https://b"
        ),
    )

  def test_done_empty_lro_does_not_leak_operation_name(self):
    client, _ = _client(_ScriptedTransport([]))
    self.assertEqual(
        {},
        client.wait_operation(
            {"name": "projects/p/locations/l/operations/del-1", "done": True},
            config.DATAPLEX_API,
        ),
    )

  def test_empty_or_none_operation_name_does_not_poll(self):
    transport = _ScriptedTransport([])
    client, _ = _client(transport)
    self.assertEqual(
        {},
        client.wait_operation({"name": "", "done": False}, config.DATAPLEX_API),
    )
    self.assertEqual(
        {},
        client.wait_operation(
            {"name": None, "done": False}, config.DATAPLEX_API
        ),
    )
    self.assertEqual([], transport.calls)


class PaginationTest(unittest.TestCase):

  def test_paginate_follows_tokens(self):
    transport = _ScriptedTransport([
        fake_gcp.ok_response({"zones": [{"name": "a"}], "nextPageToken": "t1"}),
        fake_gcp.ok_response({"zones": [{"name": "b"}]}),
    ])
    client, _ = _client(transport)
    items = client.paginate(
        "https://example.com/zones", "zones", {"pageSize": 1}
    )
    self.assertEqual(["a", "b"], [item["name"] for item in items])
    self.assertEqual("t1", transport.calls[1][2]["pageToken"])

  def test_paginate_rejects_repeated_page_token(self):
    transport = _ScriptedTransport([
        fake_gcp.ok_response({"zones": [{"name": "a"}], "nextPageToken": "t1"}),
        fake_gcp.ok_response({"zones": [{"name": "b"}], "nextPageToken": "t1"}),
    ])
    client, _ = _client(transport)
    with self.assertRaisesRegex(errors.ApiError, "pagination loop detected"):
      client.paginate("https://example.com/zones", "zones")


class ServiceFacadesAndFakeGcpTest(unittest.TestCase):

  def test_dataplex_rm_storage_and_bigquery_facades_against_fake(self):
    env, lake = fake_gcp.hybrid_lake()
    with env.clients() as clients:
      lake_meta = clients.dataplex.get_lake(lake)
      self.assertEqual("Sales", lake_meta["displayName"])
      zones = clients.dataplex.list_zones(lake)
      self.assertEqual(2, len(zones))
      assets = clients.dataplex.list_assets(zones[0]["name"])
      self.assertEqual(1, len(assets))
      self.assertEqual(
          "roles/dataplex.viewer",
          clients.dataplex.get_iam_policy(lake)["bindings"][0]["role"],
      )

      parent = "projects/test-project/locations/us"
      domain = clients.dataplex.create_data_domain(
          parent,
          "sales-us",
          {
              "displayName": "Sales US",
              "contacts": {
                  "identities": [
                      {"contactRole": "owner", "contactId": "o@example.com"}
                  ]
              },
          },
      )
      self.assertEqual(
          domain["name"],
          clients.dataplex.get_data_domain(domain["name"])["name"],
      )

      env.require_domain_identity_grant = False
      binding = clients.dataplex.create_domain_binding(
          domain["name"],
          "orders",
          "//bigquery.googleapis.com/projects/test-project/datasets/orders",
      )
      self.assertEqual(
          1, len(clients.dataplex.list_domain_bindings(domain["name"]))
      )
      clients.dataplex.delete_domain_binding(binding["name"])
      self.assertEqual(
          0, len(clients.dataplex.list_domain_bindings(domain["name"]))
      )

      scan_body = {
          "type": "DATA_DISCOVERY",
          "data": {
              "resource": (
                  "//storage.googleapis.com/projects/test-project/"
                  "buckets/test-project-raw-bucket"
              )
          },
      }
      scan_parent = "projects/test-project/locations/us-central1"
      with self.assertRaisesRegex(
          errors.InvalidArgumentError, "missing dataScanId"
      ):
        clients.dataplex.create_data_scan(scan_parent, "", scan_body)
      scan = clients.dataplex.create_data_scan(scan_parent, "scan-1", scan_body)
      self.assertNotIn("state", scan_body)
      self.assertEqual("ACTIVE", scan["state"])
      self.assertEqual(
          "ACTIVE",
          clients.dataplex.get_data_scan(scan["name"])["state"],
      )
      clients.dataplex.delete_data_scan(scan["name"])
      clients.dataplex.delete_data_domain(domain["name"])

      proj = clients.resource_manager.get_project("test-project")
      self.assertEqual("projects/123456789012", proj["name"])
      tag_key = clients.resource_manager.create_tag_key(
          "projects/test-project", "dataplex-lake"
      )
      self.assertEqual(
          tag_key["name"],
          clients.resource_manager.get_tag_key(tag_key["name"])["name"],
      )
      self.assertEqual(
          1,
          len(clients.resource_manager.list_tag_keys("projects/test-project")),
      )
      tag_val = clients.resource_manager.create_tag_value(
          tag_key["name"], "sales"
      )
      self.assertEqual(
          1, len(clients.resource_manager.list_tag_values(tag_key["name"]))
      )
      tag_binding = clients.resource_manager.create_tag_binding(
          "//bigquery.googleapis.com/projects/test-project/datasets/orders",
          tag_val["name"],
          "us",
      )
      self.assertEqual(
          1,
          len(
              clients.resource_manager.list_tag_bindings(
                  "//bigquery.googleapis.com/projects/test-project/"
                  "datasets/orders",
                  "us",
              )
          ),
      )
      clients.resource_manager.delete_tag_binding(tag_binding["name"], "us")
      clients.resource_manager.delete_tag_value(tag_val["name"])
      clients.resource_manager.delete_tag_key(tag_key["name"])

      bucket_meta = clients.storage.get_bucket("test-project-raw-bucket")
      self.assertEqual("US-CENTRAL1", bucket_meta["location"])
      bucket_policy = clients.storage.get_bucket_iam_policy(
          "test-project-raw-bucket"
      )
      bucket_policy["version"] = 3
      bucket_policy["bindings"].append(
          {"role": "roles/storage.admin", "members": ["user:a@example.com"]}
      )
      updated_bucket_policy = clients.storage.set_bucket_iam_policy(
          "test-project-raw-bucket", bucket_policy
      )
      self.assertNotEqual(bucket_policy["etag"], updated_bucket_policy["etag"])

      ds = clients.bigquery.get_dataset("test-project", "orders")
      patched_ds = clients.bigquery.patch_dataset_access(
          "test-project",
          "orders",
          [{
              "role": "roles/bigquery.dataViewer",
              "userByEmail": "a@example.com",
          }],
          etag=ds["etag"],
      )
      self.assertEqual("READER", patched_ds["access"][0]["role"])

  def test_fake_gcp_allows_global_tag_binding_on_global_resource(self):
    env = fake_gcp.FakeGcp()
    lake = env.add_lake("test-project", "us-central1", "l1")
    zone = env.add_zone(lake, "raw")
    env.add_dataset_asset(zone, "gds", "gds", location="global")
    with env.clients() as clients:
      tag_key = clients.resource_manager.create_tag_key(
          "projects/test-project", "k1"
      )
      tag_val = clients.resource_manager.create_tag_value(tag_key["name"], "v1")
      binding = clients.resource_manager.create_tag_binding(
          "//bigquery.googleapis.com/projects/test-project/datasets/gds",
          tag_val["name"],
          location=None,
      )
      self.assertEqual("", binding["location"])
      self.assertEqual(
          1,
          len(
              clients.resource_manager.list_tag_bindings(
                  "//bigquery.googleapis.com/projects/test-project/"
                  "datasets/gds",
                  location=None,
              )
          ),
      )

  def test_fake_storage_iam_checks_etag_and_conditional_version(self):
    env, _ = fake_gcp.hybrid_lake()
    with env.clients() as clients:
      with self.assertRaisesRegex(errors.ConflictError, "etag mismatch"):
        clients.storage.set_bucket_iam_policy(
            "test-project-raw-bucket", {"etag": "stale", "bindings": []}
        )
      policy = clients.storage.get_bucket_iam_policy("test-project-raw-bucket")
      policy["version"] = 1
      policy["bindings"] = [{
          "role": "roles/storage.objectViewer",
          "members": ["user:a@example.com"],
          "condition": {"title": "c", "expression": "true"},
      }]
      with self.assertRaisesRegex(
          errors.InvalidArgumentError, "policy version 3"
      ):
        clients.storage.set_bucket_iam_policy("test-project-raw-bucket", policy)

  def test_fake_bigquery_concurrent_headers_do_not_race(self):
    env, _ = fake_gcp.hybrid_lake()
    clients = env.clients()
    ds = clients.bigquery.get_dataset("test-project", "orders")
    stale_etag = ds["etag"]
    clients.bigquery.patch_dataset_access(
        "test-project",
        "orders",
        [{"role": "roles/bigquery.dataViewer", "userByEmail": "a@example.com"}],
        etag=stale_etag,
    )
    transport = env.transport()

    def call_patch(use_stale_etag: bool) -> int:
      hdrs = {"If-Match": stale_etag} if use_stale_etag else None
      return transport.request(
          "PATCH",
          f"{config.BIGQUERY_API}/projects/test-project/datasets/orders",
          json_body={"access": []},
          headers=hdrs,
      ).status

    with futures.ThreadPoolExecutor(max_workers=8) as pool:
      futs = [pool.submit(call_patch, idx % 2 == 0) for idx in range(16)]
      statuses = [fut.result() for fut in futs]
    for idx, status in enumerate(statuses):
      self.assertEqual(412 if idx % 2 == 0 else 200, status)


class UrlEncodingAndValidationTest(unittest.TestCase):

  def test_atomic_segments_are_url_encoded(self):
    transport = _RecordingTransport()
    clients = gcp_api.GcpClients.from_transport(transport)
    clients.resource_manager.get_project("bad/proj?x=1#frag%20")
    clients.resource_manager.get_project_iam_policy("bad/proj?x=1")
    clients.storage.get_bucket("bkt/name?a=1#h")
    clients.storage.get_bucket_iam_policy("bkt/name#h")
    clients.bigquery.get_dataset("p/1", "ds?q=1#f")
    clients.bigquery.patch_dataset_access("p/1", "ds?q=1", [])

    urls = [call[1] for call in transport.calls]
    self.assertEqual(
        f"{config.CRM_V3_API}/projects/bad%2Fproj%3Fx%3D1%23frag%2520",
        urls[0],
    )
    self.assertEqual(
        f"{config.CRM_V1_API}/projects/bad%2Fproj%3Fx%3D1:getIamPolicy",
        urls[1],
    )
    self.assertEqual(
        f"{config.STORAGE_API}/b/bkt%2Fname%3Fa%3D1%23h",
        urls[2],
    )
    self.assertEqual(
        f"{config.STORAGE_API}/b/bkt%2Fname%23h/iam",
        urls[3],
    )
    self.assertEqual(
        f"{config.BIGQUERY_API}/projects/p%2F1/datasets/ds%3Fq%3D1%23f",
        urls[4],
    )
    self.assertEqual(
        f"{config.BIGQUERY_API}/projects/p%2F1/datasets/ds%3Fq%3D1",
        urls[5],
    )

  def test_empty_or_dot_atomic_segments_are_rejected(self):
    clients = gcp_api.GcpClients.from_transport(_RecordingTransport())
    for bad in ("", ".", ".."):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(errors.ValidationError, "invalid"):
          clients.storage.get_bucket(bad)
        with self.assertRaisesRegex(errors.ValidationError, "invalid"):
          clients.resource_manager.get_project(bad)
        with self.assertRaisesRegex(errors.ValidationError, "invalid"):
          clients.bigquery.get_dataset(bad, "ds")

  def test_delete_tag_binding_preserves_encoded_slashes_and_rejects_bad(self):
    transport = _RecordingTransport(
        fake_gcp.ok_response({"name": "op", "done": True, "response": {}})
    )
    clients = gcp_api.GcpClients.from_transport(transport)
    valid_name = (
        "tagBindings/%2F%2Fbigquery.googleapis.com%2Fprojects%2Fp%2F"
        "datasets%2Fd/tagValues/12345"
    )
    clients.resource_manager.delete_tag_binding(valid_name, "us")
    self.assertEqual(
        f"{config.regional_crm_api('us')}/{valid_name}",
        transport.calls[0][1],
    )
    for bad in (
        "tagKeys/123",
        "tagBindings/a?x=1",
        "tagBindings/a#frag",
        "tagBindings/../secret",
        "tagBindings/%2e%2e/tagKeys/123",
        "tagBindings/%2E/tagKeys/123",
        "tagBindings/a%2F..%2Fb/tagValues/123",
        "tagBindings/a\\b",
    ):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(errors.ValidationError, "invalid"):
          clients.resource_manager.delete_tag_binding(bad, "us")

  def test_resource_paths_reject_query_fragment_and_traversal(self):
    clients = gcp_api.GcpClients.from_transport(_RecordingTransport())
    with self.assertRaisesRegex(errors.ValidationError, "invalid"):
      clients.dataplex.get_lake("projects/p/locations/l/lakes/x?foo=bar")
    with self.assertRaisesRegex(errors.ValidationError, "invalid"):
      clients.dataplex.get_lake("projects/p/locations/l/lakes/../other")
    with self.assertRaisesRegex(errors.ValidationError, "invalid"):
      clients.resource_manager.get_tag_key("tagKeys/1#frag")


class RegionalEndpointTest(unittest.TestCase):

  def test_regional_crm_api(self):
    self.assertEqual(
        "https://us-central1-cloudresourcemanager.googleapis.com/v3",
        config.regional_crm_api("us-central1"),
    )
    self.assertEqual(
        "https://us-cloudresourcemanager.googleapis.com/v3",
        config.regional_crm_api("US"),
    )
    self.assertEqual(config.CRM_V3_API, config.regional_crm_api("global"))
    self.assertEqual(config.CRM_V3_API, config.regional_crm_api(""))
    self.assertEqual(config.CRM_V3_API, config.regional_crm_api(None))
    with self.assertRaisesRegex(errors.ValidationError, "not a valid"):
      config.regional_crm_api("attacker.example#")


if __name__ == "__main__":
  unittest.main()
