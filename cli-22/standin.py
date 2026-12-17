"""One loopback validation attempt. Only the mirror client contacts PyPI."""
from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import signal
import sys
import threading
from time import monotonic
from urllib.parse import unquote, urljoin
from uuid import UUID, uuid4

import httpx
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from pydantic import ValidationError
from python_package_registry_models import contract_window
from python_package_registry_models.canonical import canonical_sha256
from python_package_registry_models.distribution_artifacts import parse_distribution_artifact
from python_package_registry_models.fingerprint import contract_fingerprint
from python_package_registry_models.package_validation import (
    ClaimPackageValidationBody,
    FailPackageResolutionBody,
    GateFile,
    PackageValidationAttemptResponse,
    PackageValidationClaimResponse,
    PackageValidationDefinition,
    PackageValidationFilesResponse,
    PackageValidationPlanView,
    PackageValidationResolvedResponse,
    ReportPackageValidationBody,
    ResolvePackageGateBody,
)
from python_package_registry_models.workflow_contracts import (
    REGISTRY_API_VERSION,
    REGISTRY_PRODUCT,
    RegistryCompatibilityWindowResponse,
)

ROOT = "cli22-probe"
API = "/+api/v1"
CHUNK = 1024 * 1024
MAX_FILE = 2147483648
LEASE = timedelta(minutes=5)


class Refusal(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status, self.code = status, code


def window_document():
    oldest = contract_window.OLDEST_CLI_REVISION
    current = contract_window.CONTRACT_REVISION
    return RegistryCompatibilityWindowResponse(
        product=REGISTRY_PRODUCT,
        handshake=contract_window.HANDSHAKE_FORM,
        api_version=REGISTRY_API_VERSION,
        contract_revision=current,
        oldest_cli_revision=oldest,
        revision_digests=[
            {"revision": revision, "digest": contract_window.REVISION_DIGESTS[revision]}
            for revision in range(oldest, current + 1)
        ],
        minimum_cli_version=contract_window.MINIMUM_CLI_VERSION,
        revision_ends=[
            {"revision": revision, "ends_on": ends_on}
            for revision, ends_on in contract_window.REVISION_ENDS
        ],
        server_version="0.1.0a1",
        contract_fingerprint=contract_fingerprint(),
    ).model_dump(mode="json")


def probe_file(path):
    identity = parse_distribution_artifact(path.name)
    if (identity.normalized_name, identity.version, identity.kind) != (ROOT, "1.0", "wheel"):
        raise ValueError("Expected the cli22-probe 1.0 wheel")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return GateFile(
        normalized_name=ROOT, version=identity.version, filename=path.name,
        artifact_kind="wheel", origin="candidate", tier="public", package_id=uuid4(),
        size_bytes=path.stat().st_size, sha256=digest, requires_python=">=3.12",
    )


def make_plan(tenant, probe, externals, image, revision, imports):
    resource = str(uuid4())
    policy = PackageValidationDefinition(
        runner_key="self-run", checks=("install", "imports"),
        imports=imports, timeout_seconds=1800,
    ).model_dump(mode="json")
    if ROOT in externals or any(canonicalize_name(n, validate=True) != n for n in externals):
        raise ValueError("Expected canonical external names distinct from the probe")
    files = [probe.model_dump(mode="json")]
    plan = {
        "tenant_id": str(tenant), "candidate_id": str(uuid4()), "build_id": str(uuid4()),
        "build_manifest_digest": canonical_sha256(files), "catalog_revision": 1,
        "upstream_policy": "pypi", "connection_id": str(uuid4()), "connection_generation": 1,
        "roots": [ROOT],
        "packages": {ROOT: {
            "package_id": str(probe.package_id), "resource_id": resource, "tier": "public",
            "source_id": str(uuid4()), "revision": 1, "depends_on": [], "files": files,
        }},
        "external": {name: [f"declaration:{uuid4()}"] for name in sorted(externals)},
        "baseline": {f"{resource}:public": None}, "withdrawals": [],
        "policy": policy, "policy_digest": canonical_sha256(policy), "policy_revision": 1,
        "runner": {"runner_key": "self-run", "image": image,
                   "harness_revision": revision, "target": policy["target"]},
    }
    # The view drops freshness fields. Hash and return the entire original plan.
    PackageValidationPlanView.model_validate(plan)
    return plan


def identity(file):
    return file.normalized_name, file.sha256, file.filename


def inventory_from_pypi(name, document, foreign):
    # The registry blocks a gate on a file whose parsed name is another
    # project's (dependency_origin_mismatch), and PyPI lists such files under
    # mpmath. This stand-in skips and records them instead: the proposed rule.
    entries = {}
    for row in document["files"]:
        filename = row["filename"]
        digest = row.get("hashes", {}).get("sha256")
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            continue
        try:
            artifact = parse_distribution_artifact(filename)
        except ValueError:
            continue
        if artifact.normalized_name != name or artifact.filename != filename:
            foreign.append({"project": name, "filename": filename})
            continue
        file = GateFile(
            normalized_name=name, version=artifact.version, filename=filename,
            artifact_kind=artifact.kind, sha256=digest, origin="external",
            requires_python=row.get("requires-python"),
        )
        url = urljoin(f"https://pypi.org/simple/{name}/", row["url"])
        entries[identity(file)] = (file, url)
        if len(entries) > 4000:
            raise Refusal(409, "dependency_inventory_limit")
    return entries


def content_length(value):
    if not value or not re.fullmatch("[0-9]+", value):
        raise Refusal(422, "public_file_length_missing")
    size = int(value)
    if size > MAX_FILE:
        raise Refusal(413, "public_file_too_large")
    return size


def resolve_digest(plan, body, completed):
    if body.plan_digest != canonical_sha256(plan):
        raise Refusal(409, "resolution_plan_mismatch")
    versions = {}
    for file in body.files:
        if completed.get(identity(file)) != file:
            raise Refusal(409, "gate_artifact_not_prefetched")
        versions.setdefault(file.normalized_name, set()).add(file.version)
    roots = set(plan["roots"])
    if any(len(v) != 1 for v in versions.values()) or not roots <= versions.keys():
        raise Refusal(409, "resolution_selection_incomplete")
    if not roots <= {canonicalize_name(Requirement(r).name) for r in body.runtime_requirements}:
        raise Refusal(409, "resolution_roots_missing")
    for pin in (*body.runtime_requirements, *body.build_requirements):
        req = Requirement(pin)
        if versions.get(canonicalize_name(req.name)) != {next(iter(req.specifier)).version}:
            raise Refusal(409, "resolution_lock_mismatch")
    return canonical_sha256({
        "plan_digest": body.plan_digest,
        "files": sorted((row.model_dump(mode="json") for row in body.files),
                        key=lambda row: (row["normalized_name"], row["filename"])),
        "runtime_requirements": sorted(body.runtime_requirements),
        "build_requirements": sorted(body.build_requirements),
    })


class Attempt:
    """Keep credentials and cached URLs separate from the public measurements."""

    def __init__(self, plan, runner, wheel, token_file, output):
        self.plan, self.runner, self.wheel = plan, runner, wheel
        self.token_file, self.output = token_file, output
        self.lock = threading.Lock()
        self.inventory_locks = {name: threading.Lock() for name in plan["external"]}
        probe = GateFile.model_validate(plan["packages"][ROOT]["files"][0])
        self.inventories = {ROOT: {identity(probe): (probe, None)}}
        self.completed = {}
        self.created = datetime.now(UTC)
        self.started = self.finished = self.last_heartbeat = None
        self.secret = self.attempt_id = self.gate_id = self.expires = None
        self.state = "queued"
        self.results = {
            "externals": sorted(plan["external"]), "plan_digest": canonical_sha256(plan),
            "gate_digest": None, "requests": [], "downloads": [],
            "inventories": {}, "resolve": None, "report": None, "failure": None, "foreign_files_skipped": [],
            "heartbeats": {"count": 0, "largest_gap_seconds": None},
            "timestamps": dict.fromkeys(("claim", "first_download", "resolve", "report", "failure")),
        }

    def save(self):
        with self.lock:
            temporary = self.output.with_suffix(".tmp")
            temporary.write_text(json.dumps(self.results, indent=2) + "\n")
            temporary.replace(self.output)

    def claim(self, auth, data):
        with self.lock:
            if not self.token_file.is_file():
                raise Refusal(401, "runner_unauthorized")
            expected = "BuildBarrelRunner " + self.token_file.read_text().strip()
            if not auth.isascii() or not secrets.compare_digest(auth, expected):
                raise Refusal(401, "runner_unauthorized")
            if not isinstance(data, dict) or data.get("harness_revision") != self.plan["runner"]["harness_revision"]:
                raise Refusal(409, "validation_harness_mismatch")
            ClaimPackageValidationBody.model_validate(data)
            if self.started is not None:
                return PackageValidationClaimResponse(attempt_id=None).model_dump(exclude_unset=True)
            self.attempt_id, self.gate_id = uuid4(), uuid4()
            self.secret = "dvat_" + secrets.token_hex(32)
            self.state = "resolving"
            self.started = datetime.now(UTC)
            self.expires = self.started + LEASE
            self.results["timestamps"]["claim"] = self.started.isoformat()
            return PackageValidationClaimResponse(
                attempt_id=self.attempt_id, gate_id=self.gate_id, secret=self.secret,
                lease_expires_at=self.expires, plan=self.plan, plan_digest=self.results["plan_digest"],
            ).model_dump(mode="json")

    def authorize(self, attempt, auth):
        with self.lock:
            if (not self.secret or not auth.isascii() or attempt != str(self.attempt_id)
                    or not secrets.compare_digest(auth, "BuildBarrelValidation " + self.secret)):
                raise Refusal(401, "attempt_unauthorized")
            if datetime.now(UTC) >= self.expires:
                raise Refusal(409, "validation_attempt_expired")

    def inventory(self, name, client):
        if name == ROOT:
            return self.inventories[ROOT]
        if name not in self.inventory_locks:
            raise Refusal(403, "dependency_undeclared")
        # Do not block heartbeats while waiting for PyPI.
        with self.inventory_locks[name]:
            if name not in self.inventories:
                page = client.get(f"https://pypi.org/simple/{name}/", headers={
                    "Accept": "application/vnd.pypi.simple.v1+json",
                })
                page.raise_for_status()
                foreign = []
                self.inventories[name] = inventory_from_pypi(name, page.json(), foreign)
                with self.lock:
                    self.results["foreign_files_skipped"].extend(foreign)
            return self.inventories[name]

    def attempt_document(self):
        return PackageValidationAttemptResponse(
            id=self.attempt_id, gate_id=self.gate_id, number=1, runner_id=self.runner,
            state=self.state, created_at=self.created, started_at=self.started,
            finished_at=self.finished, lease_expires_at=self.expires, result=self.results["report"],
        ).model_dump(mode="json")

    def post(self, action, data):
        with self.lock:
            now = datetime.now(UTC)
            stats = self.results
            if action == "heartbeat":
                if self.finished:
                    raise Refusal(409, "validation_attempt_finished")
                beat = monotonic()
                counts = stats["heartbeats"]
                counts["count"] += 1
                if self.last_heartbeat is not None:
                    gap = beat - self.last_heartbeat
                    counts["largest_gap_seconds"] = max(counts["largest_gap_seconds"] or 0, gap)
                self.last_heartbeat = beat
                self.expires = min(now + LEASE, self.started + timedelta(seconds=self.plan["policy"]["timeout_seconds"]))
            elif action == "resolve":
                body = ResolvePackageGateBody.model_validate(data)
                digest = resolve_digest(self.plan, body, self.completed)
                if stats["gate_digest"] and stats["gate_digest"] != digest:
                    raise Refusal(409, "conflicting_resolution_receipt")
                if self.finished:
                    raise Refusal(409, "validation_attempt_finished")
                if stats["resolve"] is None:
                    stats["resolve"] = body.model_dump(mode="json")
                    stats["gate_digest"] = digest
                    stats["timestamps"]["resolve"] = now.isoformat()
                    self.state = "running"
                return PackageValidationResolvedResponse(
                    attempt_id=self.attempt_id, gate_digest=digest, lease_expires_at=self.expires,
                ).model_dump(mode="json")
            elif action == "report":
                body = ReportPackageValidationBody.model_validate(data)
                if (body.gate_digest != stats["gate_digest"]
                        or set(body.checks) != set(self.plan["policy"]["checks"])):
                    raise Refusal(409, "validation_result_binding_mismatch")
                if body.outcome == "passed" and (body.exit_code or body.failure_code or "failed" in body.checks.values()):
                    raise Refusal(409, "validation_result_inconsistent")
                result = body.model_dump(mode="json")
                if stats["report"] is not None:
                    if stats["report"] != result:
                        raise Refusal(409, "conflicting_validation_result")
                    return self.attempt_document()
                self.state, self.finished = body.outcome, now
                stats["report"] = result
                stats["timestamps"]["report"] = now.isoformat()
            elif action == "fail-resolution":
                if self.state != "resolving":
                    raise Refusal(409, "validation_attempt_not_resolving")
                stats["failure"] = FailPackageResolutionBody.model_validate(data).model_dump(mode="json")
                self.state, self.finished = "failed", now
                stats["timestamps"]["failure"] = now.isoformat()
            else:
                raise Refusal(404, "not_found")
            return self.attempt_document()


class Handler(BaseHTTPRequestHandler):
    timeout = 90

    def log_message(self, *args):
        # Never emit BaseHTTPRequestHandler's raw request line.
        pass

    def respond(self, status, length, content_type, refusal=None):
        self.status = status
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        if refusal:
            self.send_header("X-Registry-Refusal", refusal)
        self.end_headers()

    def write(self, chunk):
        self.wfile.write(chunk)
        self.sent += len(chunk)

    def document(self, data, status=200):
        payload = json.dumps(data, separators=(",", ":")).encode()
        refusal = data["code"] if status == 413 else None
        self.respond(status, len(payload), "application/json", refusal)
        if self.command != "HEAD":
            self.write(payload)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 2 * CHUNK:
            raise Refusal(400, "invalid_body")
        return json.loads(self.rfile.read(length)) if length else {}

    def stream_file(self, file, length, chunks):
        self.respond(200, length, "application/octet-stream")
        if self.command == "HEAD":
            return
        attempt = self.server.attempt
        self.download["size_bytes"] = length
        with attempt.lock:
            times = attempt.results["timestamps"]
            if times["first_download"] is None:
                times["first_download"] = datetime.now(UTC).isoformat()
        for chunk in chunks:
            if self.sent + len(chunk) > length:
                raise Refusal(502, "file_size_mismatch")
            if self.sent + len(chunk) == length:
                # A resolve can arrive on another connection as the last write returns.
                with attempt.lock:
                    self.write(chunk)
                    attempt.completed[identity(file)] = file
                    self.download["completed"] = True
                return
            self.write(chunk)
        if length == 0:
            with attempt.lock:
                attempt.completed[identity(file)] = file
                self.download["completed"] = True
        else:
            raise Refusal(502, "file_size_mismatch")

    def serve_file(self, name, digest, filename):
        attempt = self.server.attempt
        entry = attempt.inventory(name, self.server.client).get((name, digest, filename))
        if entry is None:
            raise Refusal(404, "file_not_found")
        file, url = entry
        if self.command == "GET":
            self.download = {
                "normalized_name": name, "version": file.version, "filename": filename,
                "sha256": digest, "completed": False,
            }
        if url is None:
            with attempt.wheel.open("rb") as wheel:
                self.stream_file(file, file.size_bytes, iter(lambda: wheel.read(CHUNK), b""))
        else:
            with self.server.client.stream(self.command, url, headers={"Accept-Encoding": "identity"}) as upstream:
                upstream.raise_for_status()
                length = content_length(upstream.headers.get("Content-Length"))
                self.stream_file(file, length, upstream.iter_raw(chunk_size=CHUNK))

    def route(self, path):
        attempt = self.server.attempt
        if self.command == "GET" and self.path == API + "/meta?handshake=2":
            return self.document(window_document())
        base = f"{API}/tenants/{attempt.plan['tenant_id']}/package-validation/"
        auth = self.headers.get("Authorization", "")
        if self.command == "POST" and path == f"{base}runners/{attempt.runner}/claim":
            return self.document(attempt.claim(auth, self.read_json()))
        prefix = base + "attempts/"
        if not path.startswith(prefix):
            raise Refusal(404, "not_found")
        attempt_id, _, action = path[len(prefix):].partition("/")
        attempt.authorize(attempt_id, auth)
        parts = action.split("/")
        if self.command == "GET" and len(parts) == 2 and parts[0] == "projects":
            name = parts[1]
            inventory = attempt.inventory(name, self.server.client)
            files = [file for file, _ in inventory.values()]
            response = PackageValidationFilesResponse(files=files)
            with attempt.lock:
                attempt.results["inventories"][name] = {
                    "files": len(files), "versions": len({file.version for file in files}),
                }
            return self.document(response.model_dump(mode="json"))
        if self.command in ("GET", "HEAD") and len(parts) == 4 and parts[0] == "files":
            return self.serve_file(*parts[1:])
        if self.command == "POST" and action in ("heartbeat", "resolve", "report", "fail-resolution"):
            self.checkpoint = action in ("report", "fail-resolution")
            return self.document(attempt.post(action, self.read_json()))
        raise Refusal(404, "not_found")

    def handle_route(self):
        start = monotonic()
        self.sent, self.status, self.download, self.checkpoint = 0, None, None, False
        # Keep the fixed handshake query only. Redact credential-shaped path segments too.
        path = self.path.partition("?")[0]
        safe_path = re.sub(r"(?:dvrun_|dvat_)[A-Za-z0-9_-]+", "[redacted]", unquote(path))
        if self.path == API + "/meta?handshake=2":
            safe_path += "?handshake=2"
        error = None
        try:
            self.route(unquote(path))
        except Refusal as exc:
            error = exc
        except (ValidationError, ValueError):
            error = Refusal(400, "invalid_document")
        except (httpx.HTTPError, OSError):
            error = Refusal(502, "stream_error")
        except Exception as exc:
            error = Refusal(500, type(exc).__name__)
        finally:
            if error and self.status is None:
                try:
                    self.document({"code": error.code}, error.status)
                except OSError:
                    pass
            seconds = round(monotonic() - start, 6)
            record = {"method": self.command, "path": safe_path, "status": self.status,
                      "bytes_out": self.sent, "seconds": seconds}
            if error:
                record["code"] = error.code
            attempt = self.server.attempt
            with attempt.lock:
                if self.download is not None:
                    self.download.update(status=self.status, seconds=seconds,
                                         bytes_sent=self.sent if self.status == 200 else 0)
                    attempt.results["downloads"].append(self.download)
                attempt.results["requests"].append(record)
            print(json.dumps(record, separators=(",", ":")), file=sys.stderr, flush=True)
            if self.checkpoint:
                attempt.save()

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = handle_route


class Server(ThreadingHTTPServer):
    # Join workers before the final snapshot so even the last report is accounted for.
    daemon_threads = False
    request_queue_size = 64


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", type=UUID, required=True)
    parser.add_argument("--runner", type=UUID, required=True)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--externals", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--imports", nargs="+", required=True)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--port-file", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    plan = make_plan(args.tenant, probe_file(args.wheel), args.externals.read_text().splitlines(),
                     args.image, args.revision, args.imports)
    attempt = Attempt(plan, args.runner, args.wheel, args.token_file, args.output)
    stopping = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    try:
        with httpx.Client(follow_redirects=True, timeout=60, trust_env=False) as client:
            with Server(("127.0.0.1", 0), Handler) as server:
                server.attempt, server.client = attempt, client
                server.timeout = 0.25
                args.port_file.write_text(str(server.server_port) + "\n")
                while not stopping.is_set():
                    server.handle_request()
    finally:
        attempt.save()


if __name__ == "__main__":
    main()
