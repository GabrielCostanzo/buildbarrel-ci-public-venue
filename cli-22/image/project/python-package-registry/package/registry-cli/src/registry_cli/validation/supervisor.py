"""Lease-scoped supervisor. Run on a dedicated Docker host, outside package code.

The only networked process is this supervisor. It validates registry responses,
prefetches approved inputs, verifies their hashes and passes ordinary files into
network-less containers. Runner/report credentials never enter those containers.
"""
from __future__ import annotations

import argparse
import bz2
from collections import defaultdict
from contextlib import contextmanager, nullcontext, suppress
from email.parser import BytesHeaderParser
import errno
from functools import partial
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
from urllib.parse import quote, urlsplit
import uuid
import zipfile
import zlib

import httpx
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.tags import parse_tag
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version
from python_package_registry_models.canonical import canonical_sha256
from python_package_registry_models.package_validation import (
    MAX_SUPERVISOR_DOCUMENT_BYTES, ApprovedPackageRunner, GateFile, PackageValidationClaimResponse,
    PackageValidationDefinition, PackageValidationFilesResponse, PackageValidationPlanView,
    PackageValidationResolvedResponse, ReportPackageValidationBody, ResolvePackageGateBody,
)

from registry_cli import tolerant, window
from registry_cli.client import without_cookies
from registry_cli.compatibility import install_command
from registry_cli.errors import RegistryClientError

MIRROR_FILE_BYTES = 2 * 1024**3  # Default BUILDBARREL_PYPI_FILE_BYTES, inclusive.
MAX_FILE = MIRROR_FILE_BYTES
DISK_RESERVE = 1024**3
MAX_WORK = 32 * 1024**3
INSTALL_MARGIN = 512 * 1024**2
LOW_SPACE = 256 * 1024**2
COPY_RATE = 4 * 1024**2
MAX_EXPANDED_SDIST = 2 * 1024**3
MAX_FILES = 1000
MAX_INVENTORY = 50000
MAX_METADATA = 1024**2
MAX_ZIP_DIRECTORY = 16 * 1024**2
MAX_WALK_ROUNDS = 16
MAX_OUTPUT = 2 * 1024 * 1024
# PEP 508's environment markers. The approved image's interpreter reports exactly
# these, whatever packaging release the supervisor itself runs with.
MARKER_NAMES = frozenset({"implementation_name", "implementation_version", "os_name", "platform_machine",
                          "platform_python_implementation", "platform_release", "platform_system",
                          "platform_version", "python_full_version", "python_version", "sys_platform"})
# Registry writes may first wait up to 30 s in the server's write admission.
READ_TIMEOUT, WRITE_TIMEOUT = 30, 60


class SupervisorError(Exception):
    """Messages are fixed operator diagnostics, never HTTP bodies or credentials."""


class InputRefused(SupervisorError):
    """The supervisor cannot stage these inputs on this runner."""

    def __init__(self, message, *, output=b""):
        # Bounded uv output belongs in the evidence digest only, never in str(exc).
        super().__init__(message)
        self.output = output


class DependencyFailure(SupervisorError):
    """Only an established dependency failure may be charged to the package."""


def _check_file_size(size):
    if size > MAX_FILE:
        raise InputRefused(
            "Validation input exceeds the mirror's one-file limit "
            f"({size} bytes observed, {MAX_FILE} bytes allowed). Choose a smaller distribution.")


@contextmanager
def _staging():
    """The runner's own disk or quota filling up is this runner's limit, not the package's."""
    try:
        yield
    except OSError as error:
        if error.errno not in (errno.ENOSPC, errno.EDQUOT):
            raise
        raise InputRefused(
            "The runner's disk filled up while staging validation inputs. "
            "Use a runner with more free disk space.") from None


def _free(directory):
    try:
        return shutil.disk_usage(directory).free
    except OSError:
        raise InputRefused(
            "Cannot measure free disk space for validation. Check the runner's disks.") from None


def _check_space(label, needed, limit, remedy="Use a runner with more free disk space."):
    if needed > limit:
        raise InputRefused(
            f"Validation {label} ({needed} bytes needed, {limit} bytes allowed). {remedy}")


class InputBudget:
    """Reserve known sizes even if an unsized wheel comes first."""

    def __init__(self, directory, files, docker_root=None):
        self.disk = docker_root or directory
        self.shared = self.disk.stat().st_dev == directory.stat().st_dev
        local = max(0, _free(directory) - DISK_RESERVE)
        self.available = local if self.shared else max(0, _free(self.disk) - DISK_RESERVE)
        # Leave the resolver one input copy's worth of scratch, up to 1 GiB.
        # Only the downloads and one streamed volume coexist on a shared disk.
        copies = 2 if self.shared else 1
        self.limit = min(local, max(self.available // (copies + 1), (self.available - 1024**3) // copies))
        self.total = 0
        self.reserve(files)

    def reserve(self, files):
        for file in files:
            if file.size_bytes is not None:
                _check_file_size(file.size_bytes)
                self.total += file.size_bytes
        self._check_total(self.total)

    def _check_total(self, total):
        _check_space("inputs exceed this attempt's total limit", total, self.limit)

    def check(self, file, size):
        _check_file_size(size)
        # Replace this file's reservation with its response size, never charge both.
        self._check_total(self.total - (file.size_bytes or 0) + size)

    def check_install(self, inputs, expanded):
        # The install copy must fit before the downloads can be deleted.
        available = max(0, _free(self.disk) - DISK_RESERVE)
        _check_space("input copy exceeds the disk limit", inputs, available)
        if expanded is None:
            return
        if self.shared:
            available += self.total
        limit = max(0, min(self.available, available))
        work = expanded + INSTALL_MARGIN
        _check_space("install exceeds the work space limit", work, MAX_WORK, "Choose smaller distributions.")
        _check_space("install exceeds the disk limit", inputs + work, limit)


class Progress:
    def __init__(self):
        self.last = time.monotonic()

    def show(self, action, done, total):
        now = time.monotonic()
        if now - self.last >= 30:
            self.last = now
            print(f"Validation {action}: {done} of {total} bytes.", file=sys.stderr, flush=True)


def harness_revision():
    digest = hashlib.sha256()
    for name in ("sandbox.py", "supervisor.py"):
        digest.update(name.encode() + b"\0" + Path(__file__).with_name(name).read_bytes())
    return digest.hexdigest()


def _not_json(value):
    # Python's decoder takes NaN and Infinity; JSON does not.
    raise ValueError(f"{value} is not JSON")


def _refusal_code(response):
    """The code of a small JSON refusal, or None; its message is never shown."""
    data = bytearray()
    try:
        for block in response.iter_bytes():
            data.extend(block)
            if len(data) > 8192:
                return None
        code = json.loads(data).get("code")
    except (ValueError, AttributeError, httpx.HTTPError):
        return None
    return code if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) else None


def private_token(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 512:
                raise SupervisorError("Runner credential must be an owner-only regular file.")
            value = stream.read(513).decode("ascii").strip()
    except (OSError, UnicodeError):
        raise SupervisorError("Runner credential file is unavailable.") from None
    if not re.fullmatch(r"dvrun_[A-Za-z0-9_-]{32,256}", value):
        raise SupervisorError("Runner credential has the wrong family.")
    return value


def registry_origin(value):
    parsed = urlsplit(value)
    if (parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
        or not parsed.hostname or (parsed.scheme != "https" and not
            (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}))):
        raise SupervisorError("Use an HTTPS registry origin (or loopback HTTP for isolated tests).")
    return value.rstrip("/")


class Registry:
    def __init__(self, origin, tenant_id, runner_id, token):
        self.origin = registry_origin(origin)
        self.root = f"/+api/v1/tenants/{uuid.UUID(str(tenant_id))}/package-validation"
        self.runner_id, self.runner_token = str(uuid.UUID(str(runner_id))), token
        self.secret = self.attempt_id = None
        self.input_budget = None
        self.progress = Progress()
        self.client = httpx.Client(base_url=self.origin, follow_redirects=False, trust_env=False, timeout=READ_TIMEOUT)
        self.last_heartbeat = time.monotonic()
        self.deadline = float("inf")

    def close(self):
        self.client.close()

    def _auth(self, poll=False):
        return {"Authorization": f"BuildBarrelRunner {self.runner_token}" if poll else f"BuildBarrelValidation {self.secret}"}

    def check_window(self):
        """Read the registry's compatibility metadata afresh, with no credential.

        Done before every claim: one success is no lease on the next. A
        version mismatch names the command that installs the CLI the registry serves.
        """
        try:
            with self.client.stream("GET", window.METADATA_PATH, headers={"Accept": "application/json"},
                                    auth=without_cookies, timeout=READ_TIMEOUT) as response:
                if response.status_code != 200:
                    raise SupervisorError(
                        f"Registry compatibility metadata is unavailable (HTTP {response.status_code}).")
                window.check(window.read_metadata(response), self.origin)
        except RegistryClientError as error:
            raise SupervisorError(f"{error} ({error.code})") from None

    def request(self, method, suffix, *, poll=False, body=None):
        timeout = READ_TIMEOUT if method == "GET" else WRITE_TIMEOUT
        with self.client.stream(method, self.root + suffix, headers=self._auth(poll), json=body, timeout=timeout) as response:
            if response.status_code == 409 and poll and _refusal_code(response) == "validation_harness_mismatch":
                raise SupervisorError(
                    "The registry approves another supervisor revision for this runner. Run the "
                    f"supervisor from the CLI the registry serves: {install_command(self.origin)}")
            if response.status_code not in {200, 201}:
                raise SupervisorError(f"Registry refused the validation operation (HTTP {response.status_code}).")
            data = bytearray()
            for block in response.iter_bytes():
                if len(data) + len(block) > MAX_SUPERVISOR_DOCUMENT_BYTES:
                    raise SupervisorError("Registry response exceeded its bound.")
                if method == "GET":
                    self.heartbeat()
                data.extend(block)
            try:
                return json.loads(data, parse_constant=_not_json)
            except (ValueError, RecursionError):
                raise SupervisorError("Registry returned an invalid validation response.") from None

    def claim(self, build_id=None):
        self.check_window()
        # The registry gives work only to the harness its approval names (C5).
        body = {"harness_revision": harness_revision(), **({"build_id": str(build_id)} if build_id else {})}
        claim = tolerant.read(PackageValidationClaimResponse,
                              self.request("POST", f"/runners/{self.runner_id}/claim", poll=True, body=body))
        if claim.attempt_id is not None:
            if not claim.plan or not claim.secret or not claim.plan_digest or not claim.gate_id:
                raise SupervisorError("Registry returned an incomplete claim.")
            # The whole plan, every key included, before any part of it is read.
            if canonical_sha256(claim.plan) != claim.plan_digest:
                raise SupervisorError("Registry returned a plan that does not match its digest.")
            self.attempt_id, self.secret = str(claim.attempt_id), claim.secret
            try:
                view = PackageValidationPlanView.model_validate(claim.plan)
            except ValueError:
                # Ended at once as this supervisor's failure, not held until its lease runs out.
                try:
                    self.attempt("POST", "/fail-resolution", {"reason": "validation_supervisor_unavailable"})
                except Exception:
                    pass
                raise SupervisorError("Registry returned a plan this supervisor cannot read.") from None
            self.deadline = time.monotonic() + view.policy.timeout_seconds - 10
        return claim

    def attempt(self, method, suffix, body=None):
        return self.request(method, f"/attempts/{self.attempt_id}{suffix}", body=body)

    def heartbeat(self):
        if time.monotonic() >= self.deadline:
            raise SupervisorError("Validation deadline expired.")
        if time.monotonic() - self.last_heartbeat >= 30:
            self.attempt("POST", "/heartbeat", {})
            self.last_heartbeat = time.monotonic()

    def download(self, file, path):
        budget = self.input_budget or InputBudget(path.parent, [file])
        suffix = f"/attempts/{self.attempt_id}/files/{quote(file.normalized_name, safe='')}/{file.sha256}/{quote(file.filename, safe='')}"
        digest, size = hashlib.sha256(), 0
        self.heartbeat()
        with self.client.stream("GET", self.root + suffix, headers=self._auth()) as response:
            if response.status_code == 413 and response.headers.get("X-Registry-Refusal") == "public_file_too_large":
                raise InputRefused(
                    "Registry refused a validation input (HTTP 413). It exceeds the mirror's "
                    "one-file limit. Choose a smaller distribution.")
            if response.status_code != 200:
                raise SupervisorError(f"Registry refused a validation input (HTTP {response.status_code}).")
            length = response.headers.get("Content-Length")
            if length is not None:
                if not re.fullmatch(r"[0-9]{1,20}", length):
                    raise InputRefused("Registry returned an invalid validation input length.")
                budget.check(file, int(length))
            total = int(length) if length is not None else file.size_bytes
            if total is None:
                total = f"up to {min(MAX_FILE, budget.limit - budget.total)}"
            with path.open("xb") as stream:
                for block in response.iter_bytes():
                    size += len(block)
                    # A chunk past either bound is refused as that, even at the deadline.
                    budget.check(file, size)
                    self.heartbeat()
                    digest.update(block)
                    stream.write(block)
                    self.progress.show("download", size, total)
        self.heartbeat()
        if digest.hexdigest() != file.sha256 or (file.size_bytes is not None and size != file.size_bytes):
            raise SupervisorError("Validation input digest or size disagrees with its manifest.")
        return size


class InputStream:
    """One writer owns the pipe. Only the supervisor thread talks to the registry."""

    def __init__(self, paths, documents):
        self.entries = [("files/" + p.name, p, p.stat().st_size) for p in paths]
        for name, content in documents.items():
            data = content.encode()
            self.entries.append((name, data, len(data)))
        self.total = sum(size for _, _, size in self.entries)
        self.timeout = 120 + (self.total + COPY_RATE - 1) // COPY_RATE
        self.done, self.failed = 0, False
        self.last = time.monotonic()

    def read(self, size):
        data = self.source.read(size)
        self.last = time.monotonic()
        self.done += len(data)
        return data

    def write(self, pipe):
        try:
            with pipe, tarfile.open(fileobj=pipe, mode="w|", bufsize=262144) as tar:
                tar.copybufsize = 262144
                for name, entry, size in self.entries:
                    item = tarfile.TarInfo(name)
                    item.mode, item.size = 0o444, size
                    try:
                        with (entry.open("rb") if isinstance(entry, Path) else io.BytesIO(entry)) as self.source:
                            tar.addfile(item, self)
                    except Exception:
                        # Closing a partial tar can itself block flushing to the pipe.
                        self.failed = True
                        raise
        except Exception:
            self.failed = True

    def refusal(self, reason):
        return InputRefused(f"Validation input copy {reason} ({self.done} of {self.total} bytes). "
                            "Check the runner's Docker storage and throughput.")


@contextmanager
def _defer_stop():
    """Deliver cancellation after acquiring the client or cleaning up its resources."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    pending = []
    previous = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, lambda number, frame: pending.append(number))
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if pending:
            # Unwind any outer volume scopes even outside the CLI, where the
            # default SIGTERM handler would terminate the process immediately.
            _stop(pending[0], None)


def _remove(command, timeout=10):
    try:
        return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=timeout).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _cleanup(name, *, volume=False):
    # --rm can already have removed the container. A volume can remain busy
    # briefly even after the daemon has acknowledged container removal.
    kind = "volume" if volume else "container"
    command = ["docker", "volume", "rm", name] if volume else ["docker", "rm", "--force", name]
    deadline = time.monotonic() + 10
    for _ in range(50):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if _remove(command, remaining):
            return
        if not volume or time.monotonic() >= deadline:
            break
        time.sleep(0.2)
    # Only a successful empty listing proves absence after a failed removal.
    listing = ["docker", kind, "ls", "--filter", "name=" + name, "--format", "{{.Name}}" if volume else "{{.Names}}"]
    if not volume:
        listing.append("--all")
    with suppress(OSError, subprocess.SubprocessError):
        result = subprocess.run(listing, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=1)
        if result.returncode == 0 and not result.stdout.strip():
            return
    with suppress(OSError, ValueError):
        print(f"Warning: could not confirm removal of validation {kind} {name}.", file=sys.stderr, flush=True)


@contextmanager
def _volume():
    name = "buildbarrel-validation-" + uuid.uuid4().hex
    try:
        subprocess.run(["docker", "volume", "create", "--label", "buildbarrel.owner=package-validation", name],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        yield name
    finally:
        with _defer_stop():
            _cleanup(name, volume=True)


def _docker_disk():
    try:
        result = subprocess.run(["docker", "info", "--format", "{{.DockerRootDir}}"], check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, text=True)
        root = Path(result.stdout.strip())
        if root.is_absolute() and root.is_dir():
            shutil.disk_usage(root)
            return root
    except (OSError, subprocess.SubprocessError):
        pass
    return Path(tempfile.gettempdir())


class WorkSpace:
    def __init__(self, disk, archive=None):
        self.disk = disk
        self.start = _free(disk)
        self.lowest = self.start
        self.limit = max(0, self.start - DISK_RESERVE)
        if archive:
            _check_space("input copy exceeds the disk limit", archive.total, self.limit)
        else:
            self.limit = min(MAX_WORK, self.limit)
        _check_space("disk reserve is unavailable", DISK_RESERVE, self.start)
        self.finished = threading.Event()
        self.error = None

    def sample(self):
        free = _free(self.disk)
        self.lowest = min(self.lowest, free)
        _check_space("work space exceeded its limit", self.start - free, self.limit,
                     "Reduce work space usage." if self.limit == MAX_WORK else "Use a runner with more free disk space.")

    def watch(self, name):
        # No lease or other registry I/O on this thread, including during a stop.
        try:
            while not self.finished.wait(0.2):
                self.sample()
            self.sample()
        except InputRefused as exc:
            self.error = exc
            _remove(["docker", "rm", "--force", name])

    @contextmanager
    def monitor(self, name, process):
        thread = threading.Thread(target=self.watch, args=(name,), daemon=True)
        try:
            thread.start()
            yield
        finally:
            with _defer_stop():
                self.finished.set()
                if thread.ident is not None:
                    thread.join()
        if self.error:
            raise self.error
        if process.returncode and self.lowest <= DISK_RESERVE + LOW_SPACE:
            raise InputRefused("Validation failed near the disk reserve "
                               f"({self.lowest} bytes free, {DISK_RESERVE} bytes reserved). "
                               "Use a runner with more free disk space.")


def _check_result(action, code, output):
    if not isinstance(output, bytes) or len(output) > MAX_OUTPUT:
        raise SupervisorError("Validation sandbox output is invalid or exceeded its bound.")
    if action not in {"resolve", "install"}:
        return
    if code == 43:
        raise InputRefused("Validation work space is not private and writable by the sandbox user.")
    if code == 44:
        raise InputRefused("Validation sandbox ran out of disk space. Check Docker storage and quotas.", output=output)
    if type(code) is not int or code not in ((0, 41, 42) if action == "install" else (0, 41)):
        raise InputRefused("Validation sandbox stopped unexpectedly. Check Docker and the 4 GiB memory limit.")


class DockerSandbox:
    def __init__(self, approved, heartbeat=lambda: None, *, pull=False):
        self.approved = ApprovedPackageRunner.model_validate(approved)
        if self.approved.harness_revision != harness_revision():
            raise SupervisorError(
                "This supervisor's revision is not approved for this gate. Run the one from the CLI the "
                "registry serves; if it is that one, the host's approval is out of date.")
        self.heartbeat = heartbeat
        self.progress = Progress()
        self.docker_root = None
        if pull:
            self.pull()

    def pull(self):
        """Fetch the approved image when this Docker host does not hold it.

        The reference carries the digest the registry approved, so what arrives
        is exactly that image. Every run still passes `--pull=never`.
        """
        held = subprocess.run(["docker", "image", "inspect", self.approved.image],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        if held.returncode == 0:
            return
        process = subprocess.Popen(["docker", "pull", "--quiet", self.approved.image],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        start = time.monotonic()
        try:
            while process.poll() is None:
                self.heartbeat()
                if time.monotonic() - start > 600:
                    raise SupervisorError("The approved validation image could not be pulled in time.")
                time.sleep(0.5)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=30)
        if process.returncode:
            raise SupervisorError("The approved validation image could not be pulled.")

    def command(self, name, action, volume=None, *, ingest=False):
        command = ["docker", "run", "--rm", "--pull=never", "--name", name,
            "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--pids-limit=128", "--memory=4g", "--cpus=2", "--ulimit", "nofile=1024:1024",
            "--user", "0:0" if ingest else "10001:10001", "--workdir=/work",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=1g,uid=10001,gid=10001,mode=0700",
            "--env", "HOME=/work", "--env", "UV_CACHE_DIR=/work/cache", "--env", "TMPDIR=/work/tmp",
            "--env", "UV_PYTHON_DOWNLOADS=never", "--env", "UV_OFFLINE=1"]
        if action in {"resolve", "install"}:
            command += ["--mount", f"type=volume,src={name},dst=/work"]
        else:
            command += ["--tmpfs", "/work:rw,nosuid,nodev,size=1g,uid=10001,gid=10001,mode=0700"]
        if volume:
            command += ["--mount", f"type=volume,src={volume},dst=/inputs" + ("" if ingest else ",readonly")]
        if ingest:
            command.append("--interactive")
        return command + [self.approved.image, "/usr/local/bin/python", "-I", "/opt/buildbarrel/sandbox.py", action]

    def run(self, action, volume=None, *, archive=None, timeout=600):
        disk = self.docker_root or Path(tempfile.gettempdir())
        if action in {"resolve", "install"}:
            with _volume() as name:
                return self._run(name, action, volume, timeout, work=WorkSpace(disk))
        name = "buildbarrel-validation-" + uuid.uuid4().hex
        work = WorkSpace(disk, archive) if archive else None
        return self._run(name, action, volume, timeout, archive=archive, work=work)

    def _run(self, name, action, volume, timeout, *, archive=None, work=None):
        command = self.command(name, action, volume, ingest=archive is not None)
        # Bounded files, not pipes: package output cannot deadlock the supervisor
        # or exhaust its memory. No package text is printed to the operator shell.
        with tempfile.TemporaryFile() as output:
            process = writer = None
            try:
                with _defer_stop():
                    process = subprocess.Popen(command, stdin=subprocess.PIPE if archive else subprocess.DEVNULL,
                                               stdout=output, stderr=output)
                start = time.monotonic()
                with work.monitor(name, process) if work else nullcontext():
                    if archive:
                        writer = threading.Thread(target=archive.write, args=(process.stdin,), daemon=True)
                        writer.start()
                    while process.poll() is None:
                        if work and work.error:
                            raise work.error
                        self.heartbeat()
                        now = time.monotonic()
                        if archive:
                            self.progress.show("input copy", archive.done, archive.total)
                            if archive.failed:
                                raise archive.refusal("failed")
                            if now - archive.last > 90:
                                raise archive.refusal("stalled for 90 seconds")
                            if now - start > timeout:
                                raise archive.refusal(f"exceeded its {timeout} second limit")
                        if now - start > timeout or os.fstat(output.fileno()).st_size > MAX_OUTPUT:
                            raise SupervisorError("Validation sandbox exceeded its time or output bound.")
                        time.sleep(0.2)
                if writer:
                    writer.join(timeout=2)
                    if writer.is_alive() or archive.failed or process.returncode or archive.done != archive.total:
                        raise archive.refusal("failed")
                output.seek(0)
                data = output.read(MAX_OUTPUT + 1)
                _check_result(action, process.returncode, data)
                return process.returncode, data
            finally:
                # Only this invocation's named container is removed, including
                # failed/expired requests. Never perform engine-wide cleanup.
                with _defer_stop():
                    if process is not None:
                        with suppress(OSError, subprocess.SubprocessError):
                            if process.poll() is None:
                                process.kill()
                        with suppress(OSError, subprocess.SubprocessError):
                            process.wait(timeout=5)
                    _cleanup(name)
                    if writer and writer.is_alive():
                        writer.join(timeout=2)

    @contextmanager
    def volume(self, paths, documents):
        with _volume() as name:
            archive = InputStream(paths, documents)
            self.run("ingest", name, archive=archive, timeout=archive.timeout)
            yield name

    def target(self):
        code, output = self.run("target", timeout=30)
        if code:
            raise SupervisorError("The approved validation image is unavailable.")
        try:
            target = json.loads(output)
            markers = target["markers"]
            if (target["revision"] != self.approved.harness_revision
                    or not re.fullmatch(r"3\.12\.\d+", target["python"])
                    or not isinstance(markers, dict) or markers.keys() != MARKER_NAMES
                    or not all(isinstance(v, str) and len(v) <= 256 for v in markers.values())
                    or markers["python_full_version"] != target["python"]):
                raise ValueError()
            self.docker_root = _docker_disk()
            return target
        except (ValueError, KeyError, TypeError):
            raise SupervisorError("The pinned image does not contain the approved harness and Python target.") from None


def eligible_files(files, target, requirements, uncertain=None):
    """Keep the full compatible inventory; never silently truncate versions."""
    tags = {tag for value in target["tags"] for tag in parse_tag(value)}
    constraints = {}
    for text in requirements:
        req = Requirement(text)
        # A conditional root does not constrain an unrelated inactive branch.
        if req.marker is None:
            constraints.setdefault(canonicalize_name(req.name), []).append(req.specifier)
    compatible = []
    for file in files:
        if any(not spec.contains(file.version, prereleases=True) for spec in constraints.get(file.normalized_name, [])):
            continue
        if file.artifact_kind == "wheel" and not tags.intersection(parse_wheel_filename(file.filename)[3]):
            continue
        try:
            if file.requires_python and Version(target["python"]) not in SpecifierSet(file.requires_python):
                continue
        except InvalidSpecifier:
            # A transitive pin may still rule out this row. Never stage it.
            if uncertain is None:
                raise InputRefused("Cannot verify the inventory's Requires-Python constraint.") from None
            uncertain.add(file.filename)
        compatible.append(file)
    wheels = {(f.normalized_name, f.version) for f in compatible if f.artifact_kind == "wheel"}
    # uv prefers a compatible wheel. Retain sdists only for versions that need
    # source building, so unnecessary source metadata cannot add build tools.
    return [f for f in compatible if f.artifact_kind == "wheel" or (f.normalized_name, f.version) not in wheels]


class _UnknownMetadata(SupervisorError):
    """uv can still try the full inventory when the walk cannot read a declaration."""


class _MetadataLimit(InputRefused):
    """Optional during the walk, mandatory for a selected input."""


def _metadata_limit(label, count, limit, unit="bytes"):
    if count > limit:
        raise _MetadataLimit(f"Validation {label} exceeds its limit ({count} {unit}, {limit} {unit} allowed).")


class _ZipReader(io.BufferedReader):
    # ZipFile reads the entire central directory before returning any entries.
    def read(self, size=-1):
        if size < 0:
            size = os.fstat(self.fileno()).st_size - self.tell()
        _metadata_limit("ZIP directory", size, MAX_ZIP_DIRECTORY)
        return super().read(size)


class _TarMember(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, *args):
        # tarfile reads extended headers before yielding the ordinary member.
        item = super().frombuf(*args)
        if item.size < 0 or item.type == tarfile.GNUTYPE_SPARSE:
            raise tarfile.ReadError("Unsupported source archive header.")
        if not item.isfile():
            _metadata_limit("source archive header", item.size, 65536)
        return item


class _TarReader:
    """Count the decompressor's output, including records tarfile never yields."""

    def __init__(self, stream, heartbeat):
        self.stream, self.heartbeat, self.total = stream, heartbeat, 0

    def read(self, size):
        self.heartbeat()
        data = self.stream.read(min(size, MAX_EXPANDED_SDIST + 1 - self.total))
        self.total += len(data)
        _metadata_limit("source tar expansion", self.total, MAX_EXPANDED_SDIST)
        return data


@contextmanager
def _zip(path):
    with _ZipReader(io.FileIO(path)) as stream, zipfile.ZipFile(stream) as archive:
        _metadata_limit("ZIP directory", len(archive.infolist()), 100000, "entries")
        yield archive


def _member(path, filename, limit, heartbeat):
    """Read one top-level distribution's metadata, never extract its tree."""
    def accept(name):
        parts = [part for part in name.split("/") if part not in {"", "."}]
        return (not name.startswith("/") and ".." not in parts and len(parts) == 2 and parts[1] == filename
                and (filename != "METADATA" or parts[0].endswith(".dist-info")))

    content = None
    if path.suffix in {".whl", ".zip"}:
        with _zip(path) as archive:
            matches = [item for item in archive.infolist() if accept(item.filename)]
            if len(matches) > 1:
                raise _UnknownMetadata("Distribution metadata is ambiguous.")
            if matches:
                item = matches[0]
                _metadata_limit("distribution metadata", item.file_size, limit)
                _metadata_limit("compressed metadata", item.compress_size, 2 * limit)
                if item.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED} or item.flag_bits & 1:
                    raise NotImplementedError("Distribution metadata is unsupported.")
                with archive.open(item) as stream:
                    content = stream.read(limit + 1)
    else:
        decompress = gzip.open if path.name.endswith(".tar.gz") else bz2.open
        with decompress(path, "rb") as stream:
            reader = _TarReader(stream, heartbeat)
            with tarfile.open(fileobj=reader, mode="r|", tarinfo=_TarMember, bufsize=65536) as archive:
                for count, item in enumerate(archive, 1):
                    _metadata_limit("source tar", count, 10000, "members")
                    if accept(item.name):
                        if content is not None or not item.isfile():
                            raise _UnknownMetadata("Source distribution metadata is ambiguous or invalid.")
                        _metadata_limit("distribution metadata", item.size, limit)
                        with archive.extractfile(item) as member:
                            content = member.read(limit + 1)
            # tarfile stops at the first end marker. Charge trailing padding too.
            while reader.read(65536):
                pass
    if content is not None:
        _metadata_limit("distribution metadata", len(content), limit)
    return content


def static_build_requirements(path, heartbeat=lambda: None):
    """Read bounded declarative metadata without extracting or executing an sdist."""
    content = _member(path, "pyproject.toml", 65536, heartbeat)
    if content is None:
        return ["setuptools>=40.8.0"]
    build = tomllib.loads(content.decode()).get("build-system", {})
    if not isinstance(build, dict):
        raise _UnknownMetadata("Invalid source distribution build requirements.")
    values = build.get("requires", ["setuptools>=40.8.0"])
    if not isinstance(values, list):
        raise _UnknownMetadata("Invalid source distribution build requirements.")
    _metadata_limit("build requirements", len(values), 100, "requirements")
    for value in values:
        if not isinstance(value, str):
            raise _UnknownMetadata("Invalid source distribution build requirements.")
        _metadata_limit("build requirement", len(value), 1024, "characters")
    return values


def _requirements(path, heartbeat):
    wheel = path.suffix == ".whl"
    data = _member(path, "METADATA" if wheel else "PKG-INFO", MAX_METADATA, heartbeat)
    if not data:
        raise ValueError()
    headers = BytesHeaderParser().parsebytes(re.split(rb"\r?\n\r?\n", data, maxsplit=1)[0])
    if headers.defects or not headers["Metadata-Version"]:
        raise ValueError()
    if not wheel:
        dynamic = {key.strip().lower() for line in headers.get_all("Dynamic", []) for key in line.split(",")}
        if Version(headers["Metadata-Version"]) < Version("2.2") or "requires-dist" in dynamic:
            raise ValueError()
    values = headers.get_all("Requires-Dist", [])
    if len(values) > 500 or any(not isinstance(value, str) or len(value) > 1024 for value in values):
        raise ValueError()
    return [Requirement(re.sub(r"\r?\n[ \t]+", " ", value)) for value in values]


def _newest(files, specs):
    versions = {Version(file.version) for file in files}
    matches = [v for v in versions if all(spec.contains(v, prereleases=True) for spec in specs)]
    if not any(spec.prereleases for spec in specs):
        matches = [v for v in matches if not v.is_prerelease] or matches
    chosen = max(matches, default=None)
    return [file for file in files if Version(file.version) == chosen]


def _check_count(count, limit):
    if count > limit:
        raise InputRefused(f"Validation inputs exceed the file count limit ({count} files, {limit} allowed). "
                           "Pin the versions in the validation policy.")


class InputPool:
    def __init__(self, registry, root, files, docker_root, uncertain=()):
        self.registry, self.root, self.files = registry, root, files
        self.uncertain = uncertain
        self.budget = registry.input_budget = InputBudget(root, [], docker_root)
        self.sizes, self.metadata = {}, {}
        self.requirement_count = 0

    def fetch(self, files):
        missing = [f for f in files if f.filename not in self.sizes]
        _check_count(len(self.sizes) + len(missing), MAX_FILES)
        if any(f.filename in self.uncertain for f in missing):
            raise InputRefused("Cannot verify the inventory's Requires-Python constraint.")
        self.budget.reserve(missing)
        for file in missing:
            size = self.registry.download(file, self.root / file.filename)
            if file.size_bytes is None:
                self.budget.total += size
            self.sizes[file.filename] = size

    def requirements(self, file):
        if file.filename not in self.metadata:
            path = self.root / file.filename
            heartbeat = self.registry.heartbeat
            runtime = _requirements(path, heartbeat)
            build = [] if file.artifact_kind == "wheel" else [
                Requirement(value) for value in static_build_requirements(path, heartbeat)]
            self.requirement_count += len(runtime) + len(build)
            if self.requirement_count > 10000:
                raise ValueError()
            self.metadata[file.filename] = runtime, build
        return self.metadata[file.filename]

    def narrow(self, packages, markers, runtime, build):
        """Walk both sets of roots. The gate permits only one version per name
        across both locks. Rebuild reachability each round to drop stale edges.
        """
        if not markers:
            return self.files
        inventory = defaultdict(list)
        for file in self.files:
            inventory[file.normalized_name].append(file)
        first = [file for file in self.files if file.normalized_name in packages]
        self.fetch(first)
        current = {name: _newest(rows, []) for name, rows in inventory.items() if name in packages}
        seeds = [(Requirement(value), "") for value in (*runtime, *build)]
        for _ in range(MAX_WALK_ROUNDS):
            self.registry.heartbeat()
            pending, visited, needs = list(seeds), set(), defaultdict(set)
            steps = 0
            while pending:
                req, extra = pending.pop()
                steps += 1
                if steps > 20000:
                    return self.files
                name = canonicalize_name(req.name)
                if name not in inventory or (req.marker and not req.marker.evaluate({**markers, "extra": extra})):
                    continue
                if req.url or len(req.extras) > 50:
                    return self.files
                needs[name].add(req.specifier)
                if name not in current:
                    continue
                for requested in req.extras or {""}:
                    if (name, requested) in visited:
                        continue
                    visited.add((name, requested))
                    for file in current[name]:
                        deps, tools = self.requirements(file)
                        pending.extend((dep, requested) for dep in deps)
                        pending.extend((tool, "") for tool in tools)
                        if len(pending) > 20000:
                            return self.files
            chosen = {}
            for name, specs in needs.items():
                if len(specs) > 100:
                    return self.files
                self.registry.heartbeat()
                chosen[name] = _newest(inventory[name], specs)
            # Re-read a changed parent's requirements before fetching any
            # newly discovered children. Its old pins may no longer apply.
            replacements = {name: rows for name, rows in chosen.items()
                            if rows and name in current and rows != current[name]}
            if replacements:
                self.fetch([file for rows in replacements.values() for file in rows])
                current.update(replacements)
                continue
            if not all(chosen.values()):
                return self.files
            selected = first + [f for name, rows in chosen.items() if name not in packages for f in rows]
            if chosen == current:
                return selected
            self.fetch(selected)
            current = chosen
        return self.files

    def prepare(self, packages, markers, runtime, build):
        # The walk is a download optimization. Unknown or conflicting metadata
        # leaves the same compatible inventory for uv as before.
        try:
            files = self.narrow(packages, markers, runtime, build)
        except (_UnknownMetadata, _MetadataLimit, ValueError, KeyError, TypeError, RecursionError,
                zipfile.BadZipFile, tarfile.TarError, EOFError, NotImplementedError, zlib.error):
            files = self.files
        self.fetch(files)
        return files

    def check_install(self, selection, documents):
        expanded = None
        for file in selection:
            self.registry.heartbeat()
            path = self.root / file.filename
            if file.artifact_kind == "sdist":
                expanded = expanded or 0
            elif zipfile.is_zipfile(path):
                with _zip(path) as archive:
                    expanded = (expanded or 0) + sum(item.file_size for item in archive.infolist())
        inputs = sum(self.sizes[f.filename] for f in selection)
        if expanded is not None:
            inputs += sum(len(data.encode()) for data in documents.values())
        self.budget.check_install(inputs, expanded)

    def clear(self):
        for filename in self.sizes:
            (self.root / filename).unlink(missing_ok=True)


def parse_lock(text):
    """uv's output is still untrusted: accept only exact names and versions, nothing else.

    The sandbox compiles without hashes: uv would otherwise unpack every local
    wheel to hash it. The inventory's verified digests are the hashes.
    """
    if len(text) > MAX_OUTPUT:
        raise SupervisorError("Resolved lock exceeded its bound.")
    entries = {}
    for line in text.replace("\\\n", " ").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # A requirement may hold spaces, as uv writes "name[a, b]==1.0"; no option may follow it.
        if line.startswith("-") or " -" in line:
            raise SupervisorError("Resolved lock contains an unsupported directive.")
        try:
            req = Requirement(line)
        except ValueError:
            raise SupervisorError("Resolved lock is not exactly version-pinned.") from None
        specs = list(req.specifier)
        if req.url or req.marker or len(specs) != 1 or specs[0].operator != "==" or "*" in specs[0].version:
            raise SupervisorError("Resolved lock is not exactly version-pinned.")
        name = canonicalize_name(req.name)
        if name in entries or len(entries) >= 500 or len(str(req)) > 1024:
            raise SupervisorError("Resolved lock has duplicate or unbounded entries.")
        entries[name] = (str(req), specs[0].version)
    return entries


def resolved_selection(output, files, roots):
    try:
        lines = [line.removeprefix("SANDBOX_LOCK=") for line in output.decode().splitlines()
                 if line.startswith("SANDBOX_LOCK=")]
        if len(lines) != 1:
            raise SupervisorError("Sandbox did not return one unambiguous resolution.")
        locks = json.loads(lines[0])
        if (not isinstance(locks, dict) or locks.keys() != {"runtime", "build"}
                or not all(isinstance(value, str) for value in locks.values())):
            raise ValueError()
        runtime, build = parse_lock(locks["runtime"]), parse_lock(locks["build"])
    except (ValueError, RecursionError):
        raise SupervisorError("Sandbox returned an invalid resolution.") from None
    if not set(roots) <= set(runtime):
        raise SupervisorError("Resolved lock omitted a candidate root.")
    if any(runtime[name][1] != build[name][1] for name in runtime.keys() & build.keys()):
        raise SupervisorError("Resolved locks disagree on a version.")
    selected, written = {}, {}
    for key, entries in (("runtime", runtime), ("build", build)):
        pinned = []
        for name, (requirement, version) in entries.items():
            # Every input of the chosen version, each pinned by its verified digest.
            matches = [file for file in files if file.normalized_name == name and file.version == version]
            if not matches:
                raise SupervisorError("Resolved lock selected an input outside the approved inventory.")
            for file in matches:
                selected[file.filename] = file
            pinned.append(requirement + "".join(f" --hash=sha256:{digest}" for digest in sorted({f.sha256 for f in matches})))
        written[key] = "".join(line + "\n" for line in pinned)
    return list(selected.values()), written, tuple(v[0] for v in runtime.values()), tuple(v[0] for v in build.values())


def execute(registry, claim, sandbox_factory=DockerSandbox):
    resolved, transcript = None, hashlib.sha256()
    try:
        plan = claim.plan
        policy = PackageValidationDefinition.model_validate(plan["policy"])
        # Inside the reporting block: a supervisor the registry does not
        # approve, or an image that cannot be had, ends the attempt at once
        # instead of holding it until its lease runs out.
        sandbox = sandbox_factory(plan["runner"], registry.heartbeat)
        if hasattr(sandbox, "progress"):
            registry.progress = sandbox.progress
        target = sandbox.target()
        roots = [name + ("[" + ",".join(policy.extras[name]) + "]" if policy.extras.get(name) else "") for name in plan["roots"]]
        runtime_in = roots + list(policy.validation_requirements)
        build_in = list(policy.build_requirements)
        files, uncertain = [], set()
        for name in sorted(set(plan["packages"]) | set(plan["external"])):
            registry.heartbeat()
            inventory = tolerant.read(PackageValidationFilesResponse, registry.attempt("GET", "/projects/" + quote(name, safe="")))
            registry.heartbeat()
            if any(file.normalized_name != name for file in inventory.files):
                raise SupervisorError("Registry returned an input for another project.")
            files.extend(eligible_files(inventory.files, target, runtime_in + build_in, uncertain))
            _check_count(len(files), MAX_INVENTORY)
        if len({file.filename for file in files}) != len(files):
            raise SupervisorError("Compatible dependency inventory contains duplicate filenames.")
        try:
            staged = tempfile.TemporaryDirectory(prefix="buildbarrel-validation-")
        except OSError:
            raise InputRefused(
                "Cannot create a folder for validation inputs in the runner's temporary directory. "
                "Check its free space and permissions.") from None
        with staged as directory:
            root = Path(directory)
            allowed = set(plan["external"])
            with _staging():
                pool = InputPool(registry, root, files, getattr(sandbox, "docker_root", None), uncertain)
                files = pool.prepare(plan["packages"], target.get("markers"), runtime_in, build_in)
            # Only uv's selected sdists can add tools to the actual build lock.
            # Pin their static tools and resolve again until the
            # source selection and build lock agree. Dynamic tools remain an
            # explicit policy input, and final validation has only pinned files.
            seen_build_inputs = set()
            for _ in range(8):
                build_inputs = tuple(sorted(set(build_in)))
                if build_inputs in seen_build_inputs:
                    raise DependencyFailure("Source selection and build requirements did not converge.")
                seen_build_inputs.add(build_inputs)
                docs = {"runtime.in": "\n".join(runtime_in) + "\n", "build.in": "\n".join(build_inputs) + "\n"}
                while True:
                    with _staging(), sandbox.volume([root / file.filename for file in files], docs) as volume:
                        code, output = sandbox.run("resolve", volume, timeout=policy.timeout_seconds)
                        _check_result("resolve", code, output)
                        transcript.update(output)
                    registry.heartbeat()
                    full = len(files) == len(pool.files)
                    if code == 0:
                        try:
                            selection, locks, runtime, build = resolved_selection(output, files, plan["roots"])
                            break
                        except SupervisorError:
                            if full:
                                raise
                    elif full:
                        raise DependencyFailure("Offline dependency resolution failed. "
                                                "Check declarations, tools and target compatibility.")
                    files = pool.files
                    try:
                        with _staging():
                            pool.fetch(files)
                    except InputRefused as error:
                        raise InputRefused("The narrowed inputs did not resolve. "
                                           f"Pin the versions in the validation policy. {error}") from None
                selected_build_inputs = set(policy.build_requirements)
                for file in selection:
                    if file.artifact_kind != "sdist":
                        continue
                    try:
                        for value in static_build_requirements(root / file.filename, registry.heartbeat):
                            req = Requirement(value)
                            if req.url or canonicalize_name(req.name) not in allowed:
                                raise DependencyFailure("A selected source distribution needs an undeclared "
                                                        "external build dependency.")
                            selected_build_inputs.add(value)
                    except (_UnknownMetadata, tomllib.TOMLDecodeError, UnicodeDecodeError, InvalidRequirement):
                        raise DependencyFailure("A selected source distribution has invalid build metadata.") from None
                if selected_build_inputs == set(build_inputs):
                    break
                build_in = sorted(selected_build_inputs)
            else:
                raise DependencyFailure("Source selection and build requirements did not converge.")
            docs.update({"runtime.lock": locks["runtime"], "build.lock": locks["build"], "imports.json": json.dumps(policy.imports)})
            pool.check_install(selection, docs)
            request = ResolvePackageGateBody(plan_digest=claim.plan_digest, files=selection,
                runtime_requirements=runtime, build_requirements=build)
            resolved = tolerant.read(PackageValidationResolvedResponse, registry.attempt("POST", "/resolve", request.model_dump(mode="json")))
            if resolved.attempt_id != claim.attempt_id:
                raise SupervisorError("Registry returned a resolution for another attempt.")
            # Fresh input volume and fresh container: rejected versions, unrelated
            # files and metadata caches from resolution cannot affect validation.
            with sandbox.volume([root / file.filename for file in selection], docs) as volume:
                pool.clear()
                code, output = sandbox.run("install", volume, timeout=policy.timeout_seconds)
                _check_result("install", code, output)
                transcript.update(output)
            registry.heartbeat()
            checks = {check: ("passed" if code == 0 or (check == "install" and code == 42) else "failed") for check in policy.checks}
            result = ReportPackageValidationBody(gate_digest=resolved.gate_digest, checks=checks,
                outcome="passed" if code == 0 else "failed", exit_code=max(0, min(255, code)),
                evidence_digest=transcript.hexdigest(), failure_code=None if code == 0 else
                    ("imports_failed" if code == 42 else "installation_failed"))
            registry.attempt("POST", "/report", result.model_dump(mode="json"))
            return {"attempt_id": str(claim.attempt_id), "gate_id": str(claim.gate_id),
                    "gate_digest": resolved.gate_digest, "outcome": result.outcome, "evidence_digest": result.evidence_digest}
    except Exception as exc:
        # The server independently rechecks lease, current policy and cancellation.
        # Revoked/stale attempts may reject this receipt and expire recoverably.
        try:
            if resolved is None:
                body = {} if isinstance(exc, DependencyFailure) else {"reason": "validation_supervisor_unavailable"}
                registry.attempt("POST", "/fail-resolution", body)
            else:
                if isinstance(exc, InputRefused):
                    transcript.update(exc.output)
                result = ReportPackageValidationBody(gate_digest=resolved.gate_digest,
                    checks={check: "failed" for check in policy.checks}, outcome="failed", exit_code=1,
                    evidence_digest=transcript.hexdigest(), failure_code="sandbox_failed")
                registry.attempt("POST", "/report", result.model_dump(mode="json"))
        except Exception:
            pass
        if not isinstance(exc, _REPORTED):
            raise SupervisorError("Validation supervisor failed while processing the attempt.") from None
        raise


_REPORTED = (SupervisorError, httpx.HTTPError, ValueError, OSError, subprocess.SubprocessError,
             zipfile.BadZipFile, tarfile.TarError, EOFError, NotImplementedError, RecursionError, zlib.error)


def _diagnostic(exc):
    # Exception strings from network/parsing libraries can contain arbitrary
    # remote data. Only our fixed diagnostic class is safe for the terminal.
    return str(exc) if isinstance(exc, SupervisorError) else "Validation supervisor failed; the attempt remains failed or recoverable."


def _stop(signum, frame):
    # Let the named container and volume context managers finish on CI cancellation.
    raise SystemExit(128 + signum)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run approved package validation outside the package sandbox.")
    parser.add_argument("--origin")
    parser.add_argument("--tenant", type=uuid.UUID)
    parser.add_argument("--runner", type=uuid.UUID)
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--revision", action="store_true", help="Print the supervisor/harness digest to approve.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--watch", action="store_true", help="Continue polling until stopped.")
    mode.add_argument("--wait", type=int, metavar="SECONDS",
                      help="For a CI job: wait up to SECONDS for queued work, run all of it, and fail when "
                           "nothing was validated or a validation did not pass.")
    parser.add_argument("--build", type=uuid.UUID, metavar="UUID",
                        help="With --wait: take only the validations of this build, the one the job's own run sealed.")
    parser.add_argument("--pull", action="store_true",
                        help="Pull the approved image by its digest when this Docker host does not hold it.")
    args = parser.parse_args(argv)
    if args.revision:
        print(harness_revision())
        return 0
    if not all((args.origin, args.tenant, args.runner, args.token_file)):
        parser.error("--origin, --tenant, --runner and --token-file are required")
    if args.wait is not None and not 1 <= args.wait <= 3600:
        parser.error("--wait takes 1 to 3600 seconds")
    if args.build is not None and args.wait is None:
        parser.error("--build needs --wait")
    registry = None
    previous = signal.signal(signal.SIGTERM, _stop)
    try:
        if shutil.which("docker") is None:
            raise SupervisorError("Docker is required where the supervisor runs.")
        registry = Registry(args.origin, args.tenant, args.runner, private_token(args.token_file))
        sandbox_factory = partial(DockerSandbox, pull=args.pull)
        deadline = None if args.wait is None else time.monotonic() + args.wait
        outcomes = []
        while True:
            claim = registry.claim(args.build)
            if claim.attempt_id:
                try:
                    result = execute(registry, claim, sandbox_factory)
                except _REPORTED as exc:
                    if args.wait is None:
                        raise
                    # A refusal or failure leaves the rest of the queue runnable.
                    print(_diagnostic(exc), file=sys.stderr, flush=True)
                    outcomes.append("error")
                    continue
                print(json.dumps(result), flush=True)
                outcomes.append(result["outcome"])
                if args.wait is not None:
                    # A build can queue one validation for each group and tier it touches.
                    continue
            elif args.wait is not None:
                if outcomes:
                    break
                if time.monotonic() >= deadline:
                    raise SupervisorError(
                        f"No validation was queued for {'this build' if args.build else 'this runner'} in the "
                        "time allowed. The build may be blocked, or its validation already ran: open the "
                        "build's candidate in the registry. A blocked build names its reason there, and a "
                        "policy must name this runner for the package's group and tier.")
            elif not args.watch:
                print(json.dumps({"outcome": "idle"}))
            if args.wait is None and not args.watch:
                return 0
            time.sleep(5)
        if any(outcome != "passed" for outcome in outcomes):
            raise SupervisorError("A validation did not pass.")
        return 0
    except _REPORTED as exc:
        print(_diagnostic(exc), file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
        if registry:
            registry.close()


if __name__ == "__main__":
    raise SystemExit(main())
