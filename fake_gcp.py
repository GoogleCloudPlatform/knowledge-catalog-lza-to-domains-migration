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
"""In-memory fake of the Google Cloud REST surfaces used by the tool.

The fake implements a ``gcp_api.Transport`` that routes requests by URL the
same way the real services do (including long-running operations, regional
Resource Manager endpoints, etag concurrency and the Data Domain location
constraint) so the migration stages can be exercised end-to-end in tests
without credentials or network access.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import copy
import json
import re
import threading
from typing import Any
import urllib.parse

import config
import errors
import gcp_api

JsonDict = dict[str, Any]


def error_response(
    status: int,
    message: str,
    reason: str = "",
    details: Sequence[JsonDict] | None = None,
) -> gcp_api.HttpResponse:
  """Builds a Google-style JSON error response with the given status.

  Args:
    status: Numeric HTTP status code (for example ``404`` or ``503``).
    message: Human-readable error message.
    reason: Canonical error status string (for example ``NOT_FOUND``).
    details: Optional structured ``error.details`` entries, or None for an empty
      list.

  Returns:
    An ``HttpResponse`` containing the encoded JSON error payload.
  """
  body = {
      "error": {
          "code": status,
          "message": message,
          "status": reason,
          "details": list(details or []),
      }
  }
  return gcp_api.HttpResponse(status=status, body=body, text=json.dumps(body))


def ok_response(body: Any) -> gcp_api.HttpResponse:
  """Builds an HTTP 200 JSON ``HttpResponse`` with ``body``.

  Args:
    body: JSON-serializable response payload.

  Returns:
    An ``HttpResponse`` with status ``200``.
  """
  return gcp_api.HttpResponse(status=200, body=body, text=json.dumps(body))


def vpc_sc_error() -> gcp_api.HttpResponse:
  """Builds the 403 payload a VPC Service Controls perimeter returns."""
  return error_response(
      403,
      "Request is prohibited by organization's policy. "
      "vpcServiceControlsUniqueIdentifier: abc123-perimeter",
      "PERMISSION_DENIED",
      [{
          "@type": "type.googleapis.com/google.rpc.ErrorInfo",
          "reason": "SECURITY_POLICY_VIOLATED",
          "domain": "googleapis.com",
          "metadata": {"uid": "abc123-perimeter"},
      }],
  )


def permission_error(permission: str) -> gcp_api.HttpResponse:
  """Builds a plain 403 PERMISSION_DENIED payload for ``permission``."""
  return error_response(
      403,
      f"Permission '{permission}' denied on resource (or it may not exist).",
      "PERMISSION_DENIED",
  )


class Failure:
  """A fault injected for requests matching ``matcher``."""

  def __init__(
      self,
      matcher: Callable[[str, str], bool],
      response: gcp_api.HttpResponse | None,
      times: int | None = 1,
      exception: Exception | None = None,
  ):
    """Initializes the instance.

    Args:
      matcher: Predicate ``(method, url) -> bool`` selecting requests to fail.
      response: Scripted HTTP error response, or None when raising
        ``exception``.
      times: Number of matching requests to fail, or None to fail indefinitely.
      exception: Transport exception to raise instead of returning ``response``,
        or None when returning ``response``.

    Raises:
      ValueError: If both ``response`` and ``exception`` are None.
    """
    if exception is None and response is None:
      raise ValueError("Failure requires either response or exception")
    self.matcher = matcher
    self.response = response
    self.times = times
    self.exception = exception
    self.hits = 0

  def consume(self) -> bool:
    """Returns True while this scripted failure should still fire."""
    if self.times is not None and self.hits >= self.times:
      return False
    self.hits += 1
    return True


class FakeGcp:
  """Mutable in-memory Google Cloud environment."""

  def __init__(
      self,
      project_id: str = "test-project",
      project_number: str = "123456789012",
  ):
    """Initializes the instance.

    Args:
      project_id: Default Google Cloud project ID registered in the fake.
      project_number: Numeric project number paired with ``project_id``.
    """
    self.lock = threading.RLock()
    self.projects: dict[str, str] = {project_id: project_number}
    self.lakes: dict[str, JsonDict] = {}
    self.zones: dict[str, JsonDict] = {}
    self.assets: dict[str, JsonDict] = {}
    self.iam_policies: dict[str, JsonDict] = {}
    self.buckets: dict[str, JsonDict] = {}
    self.bucket_iam: dict[str, JsonDict] = {}
    self.datasets: dict[tuple[str, str], JsonDict] = {}
    self.data_domains: dict[str, JsonDict] = {}
    self.domain_bindings: dict[str, JsonDict] = {}
    self.data_scans: dict[str, JsonDict] = {}
    self.tag_keys: dict[str, JsonDict] = {}
    self.tag_values: dict[str, JsonDict] = {}
    self.tag_bindings: dict[str, JsonDict] = {}
    self.project_policies: dict[str, JsonDict] = {}
    self.operations: dict[str, JsonDict] = {}
    self.calls: list[tuple[str, str, Any]] = []
    self.failures: list[Failure] = []
    self.lro_pending_polls = 1
    self._counter = 0
    self.enforce_location_constraint = True
    self.require_domain_identity_grant = True

  # ---------------------------------------------------------------- fixtures
  def add_project(self, project_id: str, number: str) -> None:
    """Registers an additional project ID and project number."""
    self.projects[project_id] = number

  def add_lake(
      self,
      project: str,
      location: str,
      lake_id: str,
      display_name: str = "",
      **extra: Any,
  ) -> str:
    """Registers a legacy lake and returns its resource name."""
    name = f"projects/{project}/locations/{location}/lakes/{lake_id}"
    self.lakes[name] = {"name": name, "displayName": display_name, **extra}
    return name

  def add_zone(
      self,
      lake_name: str,
      zone_id: str,
      zone_type: str = "RAW",
      discovery: JsonDict | None = None,
      **extra: Any,
  ) -> str:
    """Registers a zone under ``lake_name``.

    Args:
      lake_name: Full resource name of the parent lake.
      zone_id: Short zone identifier.
      zone_type: Zone type (for example ``RAW`` or ``CURATED``).
      discovery: Optional ``discoverySpec`` dictionary, or None to use a default
        hourly enabled discovery spec.
      **extra: Additional fields merged into the stored zone dictionary.

    Returns:
      The full zone resource name.
    """
    name = f"{lake_name}/zones/{zone_id}"
    self.zones[name] = {
        "name": name,
        "type": zone_type,
        "discoverySpec": (
            discovery or {"enabled": True, "schedule": "0 * * * *"}
        ),
        **extra,
    }
    return name

  def add_bucket_asset(
      self,
      zone_name: str,
      asset_id: str,
      bucket: str,
      location: str = "US-CENTRAL1",
      project: str | None = None,
      discovery: JsonDict | None = None,
      custom_locations: Sequence[str] | None = None,
  ) -> str:
    """Registers a Cloud Storage asset and the bucket it points to.

    Args:
      zone_name: Full resource name of the parent zone.
      asset_id: Short asset identifier.
      bucket: Cloud Storage bucket name.
      location: Bucket location string.
      project: Owning project ID, or None to infer it from ``zone_name``.
      discovery: Optional ``discoverySpec`` dictionary, or None for an enabled
        6-hour cron schedule.
      custom_locations: Optional dual-region data locations, or None for a
        standard single/multi-region bucket.

    Returns:
      The full asset resource name.
    """
    project = project or zone_name.split("/")[1]
    name = f"{zone_name}/assets/{asset_id}"
    self.assets[name] = {
        "name": name,
        # Like the real API, bucket assets expose only the bare bucket name.
        "resourceSpec": {"type": "STORAGE_BUCKET", "name": bucket},
        "resourceStatus": {"state": "READY"},
        "discoverySpec": (
            discovery
            if discovery is not None
            else {"enabled": True, "schedule": "0 */6 * * *"}
        ),
    }
    bucket_meta: JsonDict = {
        "name": bucket,
        "location": location,
        "projectNumber": self.projects.get(project, "0"),
    }
    if custom_locations is not None:
      bucket_meta["locationType"] = "dual-region"
      bucket_meta["customPlacementConfig"] = {
          "dataLocations": list(custom_locations)
      }
    self.buckets[bucket] = bucket_meta
    return name

  def add_dataset_asset(
      self,
      zone_name: str,
      asset_id: str,
      dataset: str,
      location: str = "US",
      project: str | None = None,
  ) -> str:
    """Registers a BigQuery dataset asset and the dataset it points to.

    Args:
      zone_name: Full resource name of the parent zone.
      asset_id: Short asset identifier.
      dataset: BigQuery dataset ID.
      location: Dataset location string.
      project: Owning project ID, or None to infer it from ``zone_name``.

    Returns:
      The full asset resource name.
    """
    project = project or zone_name.split("/")[1]
    name = f"{zone_name}/assets/{asset_id}"
    self.assets[name] = {
        "name": name,
        "resourceSpec": {
            "type": "BIGQUERY_DATASET",
            "name": f"projects/{project}/datasets/{dataset}",
        },
        "resourceStatus": {"state": "READY"},
        "discoverySpec": {"enabled": False},
    }
    self.datasets[(project, dataset)] = {"location": location, "access": []}
    return name

  def set_iam(self, resource: str, bindings: Sequence[JsonDict]) -> None:
    """Sets the legacy IAM bindings of a lake, zone or asset."""
    self.iam_policies[resource] = {
        "version": 3,
        "bindings": copy.deepcopy(list(bindings)),
        "etag": "AAA=",
    }

  def set_project_policy(
      self, project: str, bindings: Sequence[JsonDict]
  ) -> None:
    """Sets the project IAM policy bindings of ``project``."""
    self.project_policies[project] = {
        "version": 3,
        "bindings": copy.deepcopy(list(bindings)),
        "etag": "etag-1",
    }

  def fail(
      self,
      pattern: str,
      response: gcp_api.HttpResponse,
      method: str | None = None,
      times: int | None = 1,
  ) -> Failure:
    """Scripts an HTTP failure for requests whose URL matches ``pattern``.

    Args:
      pattern: Regular expression matched against request URLs.
      response: HTTP error response to return when matched.
      method: Optional HTTP verb to match, or None to match any HTTP verb.
      times: Number of matching calls to fail, or None to fail indefinitely.

    Returns:
      The registered ``Failure`` object.
    """
    regex = re.compile(pattern)

    def _matcher(req_method: str, url: str) -> bool:
      return bool(regex.search(url)) and (
          method is None or req_method == method
      )

    failure = Failure(_matcher, response, times)
    self.failures.append(failure)
    return failure

  def fail_transport(self, pattern: str, times: int = 1) -> Failure:
    """Scripts a network-level failure for URLs matching ``pattern``."""
    regex = re.compile(pattern)
    failure = Failure(
        lambda _method, url: bool(regex.search(url)),
        None,
        times,
        exception=errors.TransportError("connection reset"),
    )
    self.failures.append(failure)
    return failure

  def transport(self) -> FakeTransport:
    """Returns a ``FakeTransport`` bound to this fake environment."""
    return FakeTransport(self)

  def clients(self, **kwargs: Any) -> gcp_api.GcpClients:
    """Returns ``GcpClients`` wired to this fake with zero-delay sleep."""
    kwargs.setdefault("sleep", lambda _seconds: None)
    return gcp_api.GcpClients.from_transport(self.transport(), **kwargs)

  def calls_matching(
      self, pattern: str, method: str | None = None
  ) -> list[tuple[str, str, Any]]:
    """Returns the recorded calls whose URL (and optionally method) match.

    Args:
      pattern: Regular expression matched against recorded request URLs.
      method: Optional HTTP verb filter, or None to include all HTTP methods.

    Returns:
      Matching ``(method, url, body)`` call tuples in chronological order.
    """
    regex = re.compile(pattern)
    return [
        call
        for call in self.calls
        if regex.search(call[1]) and (method is None or call[0] == method)
    ]

  def mutating_calls(self) -> list[tuple[str, str, Any]]:
    """Returns all recorded non-GET mutating calls."""
    return [
        call
        for call in self.calls
        if call[0] in ("POST", "PUT", "PATCH", "DELETE")
        and not call[1].endswith(":getIamPolicy")
    ]

  # -------------------------------------------------------- LRO / ID helpers
  def next_id(self, prefix: str) -> str:
    """Returns a monotonically increasing fake identifier with ``prefix``."""
    with self.lock:
      self._counter += 1
      return f"{prefix}{self._counter}"

  def start_lro(self, op_name: str, response: JsonDict) -> JsonDict:
    """Registers a new long-running operation returning ``response``."""
    self.operations[op_name] = {
        "name": op_name,
        "done": False,
        "response": response,
        "polls_left": self.lro_pending_polls,
    }
    return {"name": op_name, "done": False, "metadata": {}}

  def poll_lro(self, op_name: str) -> gcp_api.HttpResponse:
    """Advances ``op_name`` by one poll and returns its current LRO state."""
    op = self.operations.get(op_name)
    if not op:
      return error_response(404, f"operation {op_name} not found", "NOT_FOUND")
    if op["polls_left"] > 0:
      op["polls_left"] -= 1
      return ok_response({"name": op_name, "done": False})
    return ok_response(
        {"name": op_name, "done": True, "response": op["response"]}
    )


class FakeTransport(gcp_api.Transport):
  """Routes requests to the in-memory FakeGcp."""

  def __init__(self, env: FakeGcp):
    """Initializes the instance.

    Args:
      env: Mutable ``FakeGcp`` backing store for all simulated API calls.
    """
    self.env = env

  # ------------------------------------------------------------------ entry
  def request(
      self,
      method: str,
      url: str,
      *,
      params: Mapping[str, Any] | None = None,
      json_body: Any = None,
      timeout: float = config.HTTP_TIMEOUT_SECONDS,
      headers: Mapping[str, str] | None = None,
  ) -> gcp_api.HttpResponse:
    """Routes one HTTP request to the in-memory API implementations.

    Args:
      method: HTTP verb (for example ``GET``, ``POST``, ``PATCH``, ``DELETE``).
      url: Target REST URL.
      params: Optional URL query parameters, or None when none are needed.
      json_body: Optional JSON request body, or None to pass an empty body.
      timeout: Ignored by the in-memory fake transport.
      headers: Optional per-request HTTP headers (e.g. ``If-Match``), or None.

    Returns:
      The simulated ``HttpResponse`` from the matched fake endpoint.

    Raises:
      Exception: Any scripted ``Failure.exception`` matching the request.
    """
    del timeout
    env = self.env
    query_params = dict(params or {})
    req_headers = dict(headers or {})
    with env.lock:
      env.calls.append((method, url, copy.deepcopy(json_body)))
      for failure in env.failures:
        if failure.matcher(method, url) and failure.consume():
          if failure.exception is not None:
            raise failure.exception
          if failure.response is None:
            raise ValueError("Failure has neither exception nor response")
          return failure.response
      try:
        return self._route(
            method, url, query_params, json_body or {}, req_headers
        )
      except KeyError as exc:
        return error_response(404, f"not found: {exc}", "NOT_FOUND")

  # ---------------------------------------------------------------- routing
  def _route(
      self,
      method: str,
      url: str,
      params: JsonDict,
      body: JsonDict,
      headers: Mapping[str, str],
  ) -> gcp_api.HttpResponse:
    parsed = urllib.parse.urlparse(url)
    host, path = parsed.netloc, parsed.path
    if parsed.query:
      params.update(dict(urllib.parse.parse_qsl(parsed.query)))
    if host == "dataplex.googleapis.com":
      return self._dataplex(method, path[len("/v1/") :], params, body)
    if host.endswith("cloudresourcemanager.googleapis.com"):
      location = host[: -len("cloudresourcemanager.googleapis.com")].rstrip("-")
      if path.startswith("/v3/"):
        return self._crm_v3(method, path[len("/v3/") :], params, body, location)
      if path.startswith("/v1/"):
        return self._crm_v1(method, path[len("/v1/") :], params, body)
    if host == "storage.googleapis.com":
      return self._storage(method, path, params, body)
    if host == "bigquery.googleapis.com":
      return self._bigquery(method, path, params, body, headers)
    return error_response(404, f"unrouted {method} {url}", "NOT_FOUND")

  # --------------------------------------------------------------- dataplex
  def _dataplex(
      self, method: str, name: str, params: JsonDict, body: JsonDict
  ) -> gcp_api.HttpResponse:
    env = self.env
    if name.endswith(":getIamPolicy") and method == "GET":
      resource = name[: -len(":getIamPolicy")]
      if (
          resource not in env.lakes
          and resource not in env.zones
          and resource not in env.assets
      ):
        return error_response(404, f"{resource} not found", "NOT_FOUND")
      return ok_response(
          env.iam_policies.get(
              resource, {"version": 3, "bindings": [], "etag": "AAA="}
          )
      )
    if "/operations/" in name and method == "GET":
      return env.poll_lro(name)
    if method == "GET":
      if name in env.lakes:
        return ok_response(env.lakes[name])
      if name.endswith("/zones"):
        lake = name[: -len("/zones")]
        if lake not in env.lakes:
          return error_response(404, f"{lake} not found", "NOT_FOUND")
        return ok_response({
            "zones": [
                zone
                for zone_name, zone in env.zones.items()
                if zone_name.startswith(lake + "/zones/")
            ]
        })
      if name.endswith("/assets"):
        zone = name[: -len("/assets")]
        return ok_response({
            "assets": [
                asset
                for asset_name, asset in env.assets.items()
                if asset_name.startswith(zone + "/assets/")
            ]
        })
      if name in env.data_domains:
        return ok_response(env.data_domains[name])
      if name.endswith("/bindings"):
        domain = name[: -len("/bindings")]
        if domain not in env.data_domains:
          # Real API behaviour: existence of missing parent domains on the
          # /bindings sub-collection is masked with 403 PERMISSION_DENIED.
          return error_response(
              403,
              "Permission 'dataplex.dataDomainBindings.list' denied on "
              f"'{domain}'",
              "PERMISSION_DENIED",
          )
        return ok_response({
            "dataDomainBindings": [
                binding
                for binding_name, binding in env.domain_bindings.items()
                if binding_name.startswith(domain + "/bindings/")
            ]
        })
      if name in env.data_scans:
        return ok_response(env.data_scans[name])
      if "/dataDomains/" in name or "/dataScans/" in name:
        # Real API behaviour: existence of data domains / scans is masked.
        perm = (
            "dataplex.dataScans.get"
            if "/dataScans/" in name
            else "dataplex.dataDomains.get"
        )
        return error_response(
            403, f"Permission '{perm}' denied on '{name}'", "PERMISSION_DENIED"
        )
      return error_response(404, f"{name} not found", "NOT_FOUND")
    if method == "POST":
      if name.endswith("/dataDomains"):
        return self._create_domain(name[: -len("/dataDomains")], params, body)
      if name.endswith("/bindings"):
        return self._create_binding(name[: -len("/bindings")], params, body)
      if name.endswith("/dataScans"):
        return self._create_scan(name[: -len("/dataScans")], params, body)
    if method == "DELETE":
      for store in (
          env.domain_bindings,
          env.data_domains,
          env.data_scans,
          env.assets,
          env.zones,
          env.lakes,
      ):
        if name in store:
          del store[name]
          prefix = (
              name.split("/dataDomains/")[0]
              .split("/lakes/")[0]
              .split("/dataScans/")[0]
          )
          op = env.next_id(f"{prefix}/operations/del-")
          return ok_response(env.start_lro(op, {}))
      return error_response(404, f"{name} not found", "NOT_FOUND")
    return error_response(405, f"unsupported {method} {name}")

  def _create_domain(
      self, parent: str, params: JsonDict, body: JsonDict
  ) -> gcp_api.HttpResponse:
    env = self.env
    domain_id = params.get(config.DATA_DOMAIN_ID_PARAM) or params.get(
        "data_domain_id"
    )
    if not domain_id:
      return error_response(400, "missing dataDomainId", "INVALID_ARGUMENT")
    name = f"{parent}/dataDomains/{domain_id}"
    if name in env.data_domains:
      return error_response(409, f"{name} already exists", "ALREADY_EXISTS")
    parent_domain = body.get("parentDataDomain")
    if parent_domain and parent_domain not in env.data_domains:
      return error_response(
          404, f"parent {parent_domain} not found", "NOT_FOUND"
      )
    identities = (body.get("contacts") or {}).get("identities") or []
    if not any(
        identity.get("contactRole") == "owner" and identity.get("contactId")
        for identity in identities
    ):
      return error_response(
          400, "contacts.identities must include an owner", "INVALID_ARGUMENT"
      )
    resource = {"name": name, "uid": env.next_id("uid-"), **body}
    if parent_domain:  # the real API returns the parent with the project number
      project_id = parent_domain.split("/")[1]
      number = env.projects.get(project_id, project_id)
      resource["parentDataDomain"] = parent_domain.replace(
          f"projects/{project_id}/", f"projects/{number}/", 1
      )
    env.data_domains[name] = resource
    op = env.next_id(f"{parent}/operations/op-")
    return ok_response(env.start_lro(op, resource))

  def _resource_location(self, resource: str) -> str | None:
    env = self.env
    match = re.fullmatch(
        r"//bigquery\.googleapis\.com/projects/([^/]+)/datasets/([^/]+)",
        resource,
    )
    if match:
      ds = env.datasets.get((match.group(1), match.group(2)))
      return ds["location"].lower() if ds else None
    match = re.fullmatch(
        r"//storage\.googleapis\.com/projects/_/buckets/([^/]+)", resource
    )
    if match:
      bucket = env.buckets.get(match.group(1))
      return bucket["location"].lower() if bucket else None
    return None

  def domain_principal(self, domain: str) -> str:
    """Returns the service identity principal of a (sub)domain."""
    project_id = domain.split("/")[1]
    number = self.env.projects.get(project_id, project_id)
    location = domain.split("/locations/")[1].split("/")[0]
    return config.DOMAIN_IDENTITY_PRINCIPAL.format(
        project_number=number,
        location=location,
        domain_id=domain.rsplit("/", 1)[1],
    )

  def _identity_granted(self, domain: str, resource: str) -> bool:
    env = self.env
    principal = self.domain_principal(domain)
    match = re.fullmatch(
        r"//bigquery\.googleapis\.com/projects/([^/]+)/datasets/([^/]+)",
        resource,
    )
    if match:
      ds = env.datasets.get((match.group(1), match.group(2))) or {}
      wanted = {
          config.DOMAIN_IDENTITY_DATASET_ROLE,
          config.BIGQUERY_LEGACY_ROLE_ALIASES.get(
              config.DOMAIN_IDENTITY_DATASET_ROLE
          ),
      }
      return any(
          entry.get("iamMember") == principal and entry.get("role") in wanted
          for entry in ds.get("access", [])
      )
    match = re.fullmatch(
        r"//storage\.googleapis\.com/projects/_/buckets/([^/]+)", resource
    )
    if match:
      policy = env.bucket_iam.get(match.group(1)) or {}
      return any(
          principal in binding.get("members", [])
          and binding.get("role") == config.DOMAIN_IDENTITY_BUCKET_ROLE
          for binding in policy.get("bindings", [])
      )
    return False

  def _create_binding(
      self, domain: str, params: JsonDict, body: JsonDict
  ) -> gcp_api.HttpResponse:
    env = self.env
    if domain not in env.data_domains:
      return error_response(404, f"{domain} not found", "NOT_FOUND")
    binding_id = params.get(config.DOMAIN_BINDING_ID_PARAM) or params.get(
        "domain_binding_id"
    )
    if not binding_id:
      return error_response(400, "missing binding id", "INVALID_ARGUMENT")
    resource = body.get("resource", "")
    if resource.startswith("//storage.googleapis.com/"):
      return error_response(
          400,
          "Cloud Storage buckets cannot be bound to data domains",
          "INVALID_ARGUMENT",
      )
    name = f"{domain}/bindings/{binding_id}"
    if name in env.domain_bindings or any(
        binding["resource"] == resource
        for binding_name, binding in env.domain_bindings.items()
        if binding_name.startswith(domain + "/bindings/")
    ):
      return error_response(
          409, f"binding for {resource} already exists", "ALREADY_EXISTS"
      )
    if env.require_domain_identity_grant and not self._identity_granted(
        domain, resource
    ):
      return error_response(
          403,
          "Permission denied: the data domain identity cannot "
          f"access {resource}",
          "PERMISSION_DENIED",
      )
    if env.enforce_location_constraint:
      domain_loc = domain.split("/locations/")[1].split("/")[0]
      res_loc = self._resource_location(resource)
      if res_loc is None:
        return error_response(
            404, f"resource {resource} not found", "NOT_FOUND"
        )
      if res_loc != domain_loc:
        return error_response(
            400,
            f"Resource location '{res_loc}' does not match data domain "
            f"location '{domain_loc}'",
            "INVALID_ARGUMENT",
        )
    record = {"name": name, "resource": resource}
    env.domain_bindings[name] = record
    op = env.next_id(f"{domain.split('/dataDomains/')[0]}/operations/op-")
    return ok_response(env.start_lro(op, record))

  def _create_scan(
      self, parent: str, params: JsonDict, body: JsonDict
  ) -> gcp_api.HttpResponse:
    env = self.env
    scan_id = params.get(config.DATA_SCAN_ID_PARAM) or params.get(
        "data_scan_id"
    )
    if not scan_id:
      return error_response(400, "missing dataScanId", "INVALID_ARGUMENT")
    name = f"{parent}/dataScans/{scan_id}"
    if name in env.data_scans:
      return error_response(409, f"{name} already exists", "ALREADY_EXISTS")
    if body.get("type") != "DATA_DISCOVERY":
      return error_response(
          400, "only DATA_DISCOVERY is supported", "INVALID_ARGUMENT"
      )
    resource = (body.get("data") or {}).get("resource", "")
    if not resource.startswith("//storage.googleapis.com/"):
      return error_response(
          400, "discovery scans require a bucket resource", "INVALID_ARGUMENT"
      )
    if "/projects/_/" in resource:  # real API behaviour observed 2026-10-13
      return error_response(500, "An internal error has occurred", "INTERNAL")
    scan_body = copy.deepcopy(dict(body))
    scan_body.setdefault("state", "ACTIVE")
    record = {"name": name, "state": "ACTIVE", **scan_body}
    env.data_scans[name] = record
    op = env.next_id(f"{parent}/operations/op-")
    return ok_response(env.start_lro(op, record))

  # ----------------------------------------------------------------- crm v3
  def _crm_v3(
      self,
      method: str,
      name: str,
      params: JsonDict,
      body: JsonDict,
      location: str,
  ) -> gcp_api.HttpResponse:
    env = self.env
    if name.startswith("operations/") and method == "GET":
      return env.poll_lro(name)
    if name.startswith("projects/") and method == "GET":
      project_id = name.split("/", 1)[1]
      if project_id in env.projects:
        number = env.projects[project_id]
        return ok_response(
            {"name": f"projects/{number}", "projectId": project_id}
        )
      for pid, number in env.projects.items():
        if number == project_id:
          return ok_response({"name": f"projects/{number}", "projectId": pid})
      return error_response(
          403,
          "Permission 'resourcemanager.projects.get' denied on "
          "resource '//cloudresourcemanager.googleapis.com/"
          f"projects/{project_id}' (or it may not exist).",
          "PERMISSION_DENIED",
      )
    if name == "tagKeys":
      if method == "GET":
        return ok_response({
            "tagKeys": [
                tag_key
                for tag_key in env.tag_keys.values()
                if tag_key["parent"] == params.get("parent")
            ]
        })
      if method == "POST":
        for tag_key in env.tag_keys.values():
          if (
              tag_key["parent"] == body["parent"]
              and tag_key["shortName"] == body["shortName"]
          ):
            return error_response(
                409, "tag key already exists", "ALREADY_EXISTS"
            )
        key_name = env.next_id("tagKeys/")
        parent_id = body["parent"].split("/", 1)[1]
        record = {
            "name": key_name,
            "parent": body["parent"],
            "shortName": body["shortName"],
            "namespacedName": f"{parent_id}/{body['shortName']}",
            "description": body.get("description", ""),
        }
        env.tag_keys[key_name] = record
        return ok_response(env.start_lro(env.next_id("operations/op-"), record))
    if name == "tagValues":
      if method == "GET":
        return ok_response({
            "tagValues": [
                tag_value
                for tag_value in env.tag_values.values()
                if tag_value["parent"] == params.get("parent")
            ]
        })
      if method == "POST":
        key = env.tag_keys.get(body["parent"])
        if not key:
          return error_response(404, "tag key not found", "NOT_FOUND")
        for tag_value in env.tag_values.values():
          if (
              tag_value["parent"] == body["parent"]
              and tag_value["shortName"] == body["shortName"]
          ):
            return error_response(
                409, "tag value already exists", "ALREADY_EXISTS"
            )
        value_name = env.next_id("tagValues/")
        record = {
            "name": value_name,
            "parent": body["parent"],
            "shortName": body["shortName"],
            "namespacedName": f"{key['namespacedName']}/{body['shortName']}",
            "description": body.get("description", ""),
        }
        env.tag_values[value_name] = record
        return ok_response(env.start_lro(env.next_id("operations/op-"), record))
    if name.startswith("tagKeys/") and method == "GET":
      return ok_response(env.tag_keys[name])
    if name.startswith("tagValues/") and method == "GET":
      return ok_response(env.tag_values[name])
    if name == "tagBindings":
      if method == "GET":
        parent = params.get("parent")
        expected = self._resource_location(parent) if parent else None
        if (
            expected
            and expected != location
            and not (expected == "global" and not location)
        ):
          return error_response(
              400,
              f"tag bindings for {parent} must be accessed "
              f"through the {expected} endpoint",
              "INVALID_ARGUMENT",
          )
        return ok_response({
            "tagBindings": [
                binding
                for binding in env.tag_bindings.values()
                if binding["parent"] == parent
            ]
        })
      if method == "POST":
        parent = body["parent"]
        expected = self._resource_location(parent)
        if expected is None:
          return error_response(
              404, f"resource {parent} not found", "NOT_FOUND"
          )
        if expected != location and not (expected == "global" and not location):
          return error_response(
              400,
              f"tag bindings for {parent} must be created "
              f"through the {expected} endpoint",
              "INVALID_ARGUMENT",
          )
        if body["tagValue"] not in env.tag_values:
          return error_response(404, "tag value not found", "NOT_FOUND")
        for binding in env.tag_bindings.values():
          if (
              binding["parent"] == parent
              and binding["tagValue"] == body["tagValue"]
          ):
            return error_response(
                409, "tag binding already exists", "ALREADY_EXISTS"
            )
        existing = [
            binding
            for binding in env.tag_bindings.values()
            if binding["parent"] == parent
        ]
        if len(existing) >= config.MAX_TAG_BINDINGS_PER_RESOURCE:
          return error_response(
              400, "too many tag bindings on resource", "INVALID_ARGUMENT"
          )
        value = env.tag_values[body["tagValue"]]
        binding_name = env.next_id("tagBindings/binding-")
        record = {
            "name": binding_name,
            "parent": parent,
            "tagValue": body["tagValue"],
            "tagValueNamespacedName": value["namespacedName"],
            "location": location,
        }
        env.tag_bindings[binding_name] = record
        return ok_response(env.start_lro(env.next_id("operations/op-"), record))
    if name.startswith("tagBindings/") and method == "DELETE":
      env.tag_bindings.pop(name, None)
      return ok_response(env.start_lro(env.next_id("operations/op-"), {}))
    if (name.startswith("tagKeys/") or name.startswith("tagValues/")) and (
        method == "DELETE"
    ):
      env.tag_keys.pop(name, None)
      env.tag_values.pop(name, None)
      return ok_response(env.start_lro(env.next_id("operations/op-"), {}))
    return error_response(404, f"unrouted crm v3 {method} {name}", "NOT_FOUND")

  # ----------------------------------------------------------------- crm v1
  def _crm_v1(
      self, method: str, name: str, params: JsonDict, body: JsonDict
  ) -> gcp_api.HttpResponse:
    del params
    env = self.env
    match = re.fullmatch(r"projects/([^/:]+):(getIamPolicy|setIamPolicy)", name)
    if not match or method != "POST":
      return error_response(
          404, f"unrouted crm v1 {method} {name}", "NOT_FOUND"
      )
    project, verb = match.groups()
    if project not in env.projects:
      return error_response(
          403,
          "Permission 'resourcemanager.projects.getIamPolicy' "
          f"denied on resource projects/{project}",
          "PERMISSION_DENIED",
      )
    policy = env.project_policies.setdefault(
        project, {"version": 1, "bindings": [], "etag": "etag-1"}
    )
    if verb == "getIamPolicy":
      return ok_response(copy.deepcopy(policy))
    new_policy = body.get("policy") or {}
    if new_policy.get("etag") != policy.get("etag"):
      return error_response(
          409,
          "There were concurrent policy changes. Please retry "
          "the whole read-modify-write with exponential backoff.",
          "ABORTED",
      )
    if len(json.dumps(new_policy)) > config.MAX_IAM_POLICY_BYTES:
      return error_response(
          400, "Policy size exceeds the 64KB limit", "INVALID_ARGUMENT"
      )
    for binding in new_policy.get("bindings", []):
      if binding.get("condition") and new_policy.get("version") != 3:
        return error_response(
            400,
            "conditional bindings require policy version 3",
            "INVALID_ARGUMENT",
        )
    stored = copy.deepcopy(new_policy)
    stored["etag"] = env.next_id("etag-")
    env.project_policies[project] = stored
    return ok_response(copy.deepcopy(stored))

  # ---------------------------------------------------------------- storage
  def _storage(
      self,
      method: str,
      path: str,
      params: JsonDict,
      body: JsonDict | None = None,
  ) -> gcp_api.HttpResponse:
    del params
    env = self.env
    match = re.fullmatch(r"/storage/v1/b/([^/]+)", path)
    if match and method == "GET":
      bucket = env.buckets.get(match.group(1))
      if not bucket:
        return error_response(
            404, "The specified bucket does not exist.", "NOT_FOUND"
        )
      return ok_response(dict(bucket))
    match = re.fullmatch(r"/storage/v1/b/([^/]+)/iam", path)
    if match:
      name = match.group(1)
      if name not in env.buckets:
        return error_response(
            404, "The specified bucket does not exist.", "NOT_FOUND"
        )
      policy = env.bucket_iam.setdefault(
          name, {"version": 1, "bindings": [], "etag": "CAE="}
      )
      if method == "GET":
        return ok_response(copy.deepcopy(policy))
      if method == "PUT":
        new_policy = copy.deepcopy(dict(body or {}))
        if new_policy.get("etag") != policy.get("etag"):
          return error_response(
              412,
              "Precondition check failed: bucket IAM policy etag mismatch",
              "FAILED_PRECONDITION",
          )
        raw_version = new_policy.get("version")
        is_valid_int = isinstance(raw_version, int) and not isinstance(
            raw_version, bool
        )
        version = raw_version if is_valid_int else 1
        for binding in new_policy.get("bindings", []) or []:
          if binding.get("condition") and version < 3:
            return error_response(
                400,
                "conditional bindings require policy version 3",
                "INVALID_ARGUMENT",
            )
        new_policy["etag"] = env.next_id("CA")
        env.bucket_iam[name] = new_policy
        return ok_response(copy.deepcopy(new_policy))
    return error_response(404, f"unrouted storage {method} {path}", "NOT_FOUND")

  # --------------------------------------------------------------- bigquery
  def _bigquery(
      self,
      method: str,
      path: str,
      params: JsonDict,
      body: JsonDict | None = None,
      headers: Mapping[str, str] | None = None,
  ) -> gcp_api.HttpResponse:
    del params
    match = re.fullmatch(
        r"/bigquery/v2/projects/([^/]+)/datasets/([^/]+)", path
    )
    if not match:
      return error_response(
          404, f"unrouted bigquery {method} {path}", "NOT_FOUND"
      )
    ds = self.env.datasets.get((match.group(1), match.group(2)))
    if not ds:
      return error_response(
          404,
          f"Not found: Dataset {match.group(1)}:{match.group(2)}",
          "NOT_FOUND",
      )
    ds.setdefault("etag", "ds-etag-0")
    if method == "PATCH":
      wanted = next(
          (
              val
              for key, val in (headers or {}).items()
              if key.lower() == "if-match"
          ),
          None,
      )
      if wanted and wanted != ds["etag"]:
        return error_response(
            412,
            "Precondition check failed: dataset etag mismatch",
            "FAILED_PRECONDITION",
        )
      access = (body or {}).get("access")
      if access is not None:
        for entry in access:
          if entry.get("role", "").startswith("roles/") and entry[
              "role"
          ] not in (
              "roles/bigquery.dataOwner",
              "roles/bigquery.dataEditor",
              "roles/bigquery.dataViewer",
          ):
            return error_response(
                400,
                f"Role {entry['role']} is not supported for "
                "dataset access entries",
                "INVALID_ARGUMENT",
            )
        legacy = config.BIGQUERY_LEGACY_ROLE_ALIASES
        updated_access = []
        for entry in copy.deepcopy(access):
          role = entry.get("role")
          if isinstance(role, str):
            entry["role"] = legacy.get(role, role)
          updated_access.append(entry)
        ds["access"] = updated_access
        ds["etag"] = self.env.next_id("ds-etag-")
    if method in ("GET", "PATCH"):
      return ok_response({
          "datasetReference": {
              "projectId": match.group(1),
              "datasetId": match.group(2),
          },
          **copy.deepcopy(ds),
      })
    return error_response(
        404, f"unrouted bigquery {method} {path}", "NOT_FOUND"
    )


# --------------------------------------------------------------------------- #
# Convenience topologies                                                       #
# --------------------------------------------------------------------------- #
def hybrid_lake(
    env: FakeGcp | None = None,
    project: str = "test-project",
    lake_id: str = "sales",
) -> tuple[FakeGcp, str]:
  """Builds a us-central1 lake governing a regional bucket and a US dataset.

  Args:
    env: Optional existing ``FakeGcp`` to populate, or None to create a new one.
    project: Project ID hosting the lake and resources.
    lake_id: Short lake identifier.

  Returns:
    ``(env, lake_name)`` tuple with the populated environment and lake name.
  """
  env = env or FakeGcp(project)
  lake = env.add_lake(project, "us-central1", lake_id, display_name="Sales")
  raw = env.add_zone(lake, "raw", "RAW")
  curated = env.add_zone(lake, "curated", "CURATED")
  env.add_bucket_asset(
      raw, "raw-bucket", f"{project}-raw-bucket", "US-CENTRAL1"
  )
  env.add_dataset_asset(curated, "orders", "orders", "US")
  env.set_iam(
      lake,
      [{
          "role": "roles/dataplex.viewer",
          "members": ["group:lake-viewers@example.com"],
      }],
  )
  env.set_iam(
      raw,
      [{
          "role": "roles/dataplex.dataReader",
          "members": ["group:raw-readers@example.com"],
      }],
  )
  env.set_iam(
      curated,
      [{
          "role": "roles/dataplex.dataWriter",
          "members": [
              "user:analyst@example.com",
              "deleted:user:gone@example.com?uid=1",
          ],
      }],
  )
  return env, lake


def single_region_lake(
    env: FakeGcp | None = None,
    project: str = "test-project",
    lake_id: str = "finance",
) -> tuple[FakeGcp, str]:
  """Builds a us-central1 lake whose assets are all in us-central1.

  Args:
    env: Optional existing ``FakeGcp`` to populate, or None to create a new one.
    project: Project ID hosting the lake and resources.
    lake_id: Short lake identifier.

  Returns:
    ``(env, lake_name)`` tuple with the populated environment and lake name.
  """
  env = env or FakeGcp(project)
  lake = env.add_lake(project, "us-central1", lake_id, display_name="Finance")
  raw = env.add_zone(lake, "raw", "RAW")
  env.add_dataset_asset(raw, "ledger", "ledger", "us-central1")
  env.add_bucket_asset(raw, "landing", f"{project}-landing", "US-CENTRAL1")
  env.set_iam(
      raw,
      [{
          "role": "roles/dataplex.dataReader",
          "members": ["group:finance@example.com"],
      }],
  )
  return env, lake
