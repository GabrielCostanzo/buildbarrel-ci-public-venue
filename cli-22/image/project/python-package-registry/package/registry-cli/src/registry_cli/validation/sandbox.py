"""Fixed, credential-free harness copied into the pinned validation image.

Every invocation gets a new container and work directory. This program never
receives a control-plane URL, a report token, a host directory or a Docker socket.
Its output is untrusted input to the supervisor, not an authenticated result.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile

INPUTS = Path("/inputs")
WORK = Path("/work")
UV = "/usr/local/bin/uv"


def revision():
    root = Path(__file__).parent
    digest = hashlib.sha256()
    for name in ("sandbox.py", "supervisor.py"):
        digest.update(name.encode() + b"\0" + (root / name).read_bytes())
    return digest.hexdigest()


def uv(*args):
    command = [UV, "--offline", "--no-config", "--no-python-downloads", *args]
    # Forward the transcript as it arrives. Keep only enough overlap for a
    # diagnostic split between reads, even if uv later prints another error.
    space = re.compile(rb"no space left on device|os error (?:28|122)\b|\[errno 28\]|disk quota exceeded", re.I)
    tail, full = b"", False
    with subprocess.Popen(command, stderr=subprocess.PIPE) as process:
        while block := process.stderr.read1(65536):
            sys.stderr.buffer.write(block)
            sys.stderr.buffer.flush()
            data = tail + block
            full = full or bool(space.search(data))
            tail = data[-32:]
    if process.returncode:
        raise SystemExit(44 if full else 41)


def compile_requirements(source, destination, *options):
    if not source.read_text().strip():
        destination.write_text("")
        return
    uv("pip", "compile", str(source), "--python", sys.executable,
       "--no-index", "--find-links", str(INPUTS / "files"), "--no-annotate", "--no-header",
       "--no-strip-extras", "--output-file", str(destination), *options)


def main():
    action = sys.argv[1]
    if action == "target":
        from pip._vendor.packaging.markers import default_environment
        from pip._vendor.packaging.tags import sys_tags
        print(json.dumps({"revision": revision(), "python": ".".join(map(str, sys.version_info[:3])),
                          "markers": default_environment(),
                          "tags": [str(tag) for tag in sys_tags()]}))
        return
    if action == "ingest":
        # Only supervisor-created tar members are accepted. Never extract a
        # package archive here, and reject links, devices and arbitrary paths.
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as archive:
            for item in archive:
                parts = Path(item.name).parts
                if (not item.isfile() or len(parts) not in {1, 2}
                    or any(part in {"", ".", ".."} for part in parts)
                    or Path(item.name).is_absolute() or (len(parts) == 2 and parts[0] != "files")):
                    raise ValueError("invalid supervisor input")
                path = INPUTS.joinpath(*parts)
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(item) as source, path.open("xb") as destination:
                    while block := source.read(1024 * 1024):
                        destination.write(block)
                path.chmod(0o444)
        # Drain the stream's final record padding before closing the pipe.
        while sys.stdin.buffer.read(65536):
            pass
        return
    try:
        info = WORK.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_gid != os.getgid():
            raise SystemExit(43)
        # The image's WORKDIR gives /work to the sandbox user, and a fresh volume
        # copies that owner; only the owner may then use it.
        WORK.chmod(0o700)
        if stat.S_IMODE(WORK.lstat().st_mode) != 0o700:
            raise SystemExit(43)
        (WORK / "tmp").mkdir(mode=0o700)
    except OSError:
        raise SystemExit(43) from None
    if action == "resolve":
        compile_requirements(INPUTS / "build.in", WORK / "build.lock")
        compile_requirements(INPUTS / "runtime.in", WORK / "runtime.lock",
                             "--build-constraints", str(WORK / "build.lock"))
        print("SANDBOX_LOCK=" + json.dumps({"runtime": (WORK / "runtime.lock").read_text(),
                                         "build": (WORK / "build.lock").read_text()}))
        return
    if action == "install":
        uv("venv", "--python", sys.executable, str(WORK / "env"))
        uv("pip", "install", "--python", str(WORK / "env/bin/python"), "--no-index",
           "--find-links", str(INPUTS / "files"), "--build-constraints", str(INPUTS / "build.lock"),
           "--constraint", str(INPUTS / "runtime.lock"), "--requirement", str(INPUTS / "runtime.in"))
        # Import checks run in the same freshly installed environment. Import
        # names are policy-owned data, never Python/shell source interpolation.
        imports = json.loads((INPUTS / "imports.json").read_text())
        if imports:
            result = subprocess.run([str(WORK / "env/bin/python"), "-I", "-c",
                "import importlib,json,sys; [importlib.import_module(n) for n in json.loads(sys.argv[1])]",
                json.dumps(imports)])
            if result.returncode:
                raise SystemExit(42)
        return
    raise ValueError("unknown fixed harness action")


if __name__ == "__main__":
    main()
