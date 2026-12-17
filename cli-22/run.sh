#!/usr/bin/env bash
# One run per disposable Linux VM. The working tree can be read-only except results/.
set -euo pipefail
cd "$(dirname "$0")"
requirement=${1:?Pass one public PyPI requirement}
work=${RUNNER_TEMP:?Set RUNNER_TEMP to an absolute scratch directory}/cli22
[[ $work == /* ]] || exit 2
mkdir -m 700 "$work"
mkdir results
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
export HOME="$work" TMPDIR="$work" UV_CACHE_DIR="$work/cache" UV_PYTHON_INSTALL_DIR="$work/python"
export DOCKER_CONFIG="$work/docker"
mkdir "$DOCKER_CONFIG"

registry_id=
server_pid=
sampler_pid=
stop_monitors() {
    local pid
    for pid in "$sampler_pid" "$server_pid"; do
        if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; fi
    done
    for pid in "$sampler_pid" "$server_pid"; do
        if [[ -n $pid ]]; then
            wait "$pid" || echo "Monitor $pid exited abnormally" >&2
        fi
    done
    sampler_pid=
    server_pid=
}
cleanup() {
    stop_monitors
    rm -f -- "$work/runner-token"
    if [[ -n $registry_id ]]; then docker rm -f -v "$registry_id" >/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

facts=results/facts.txt
docker_root=$(docker info --format '{{.DockerRootDir}}')
{
    date -u
    printf 'ImageOS=%s\nImageVersion=%s\n' "${ImageOS:-unknown}" "${ImageVersion:-unknown}"
    printf 'nproc='
    nproc
    free -b
    printf 'docker_root=%s\n' "$docker_root"
    df -B1 / /tmp "$RUNNER_TEMP" "$docker_root"
    docker version
    docker info --format 'Storage driver={{.Driver}} Driver status={{json .DriverStatus}}'
    if docker info --format '{{json .DriverStatus}}' | grep -q 'io.containerd.snapshotter.v1'; then
        echo 'Image store=containerd'
    else
        echo 'Image store=classic or unspecified (no containerd snapshotter reported)'
    fi
    python3 --version
    uv --version
} | tee "$facts"

uv venv --python 3.12 "$work/venv"
export VIRTUAL_ENV="$work/venv"
export PATH="$VIRTUAL_ENV/bin:$PATH"
wheels=(wheels/*.whl)
[[ ${#wheels[@]} == 4 ]] || { echo 'Run prepare.sh before publishing the kit' >&2; exit 1; }
# The four CLI wheels and the lock's third-party pins: nothing is resolved by name.
uv pip install --python "$VIRTUAL_ENV/bin/python" --no-deps -r wheels/requirements.txt "${wheels[@]}"
revision=$(registry-validator --revision)
[[ $revision =~ ^[0-9a-f]{64}$ && $revision == "$(cat image/HARNESS_REVISION)" ]] || {
    echo 'Wheel and image harness revisions disagree' >&2
    exit 1
}
printf 'harness_revision=%s\n' "$revision" | tee -a "$facts"

elapsed() {
    local ns=$(( $(date +%s%N) - $1 ))
    printf '%d.%03d' "$((ns / 1000000000))" "$((ns / 1000000 % 1000))"
}
start=$(date +%s%N)
docker build -t cli22-validation \
    -f image/project/python-package-registry/infrastructure/package-validation/Dockerfile image/
printf 'build_seconds=%s\n' "$(elapsed "$start")" | tee -a "$facts"
registry_id=$(docker run -d --name cli22-registry -p 127.0.0.1:5000:5000 registry:2)
# The published port can accept and reset a connection before the registry listens.
for ((i=0; i<30; i++)); do
    curl --noproxy '*' --max-time 3 -fsS -o /dev/null http://127.0.0.1:5000/v2/ 2>/dev/null && break
    sleep 1
done
curl --noproxy '*' --max-time 3 -fsS -o /dev/null http://127.0.0.1:5000/v2/
repo=127.0.0.1:5000/package-validation
docker tag cli22-validation "$repo:cli22"
start=$(date +%s%N)
docker push "$repo:cli22"
printf 'push_seconds=%s\n' "$(elapsed "$start")" | tee -a "$facts"
image=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$repo:cli22" |
    grep -E '^127\.0\.0\.1:5000/package-validation@sha256:[0-9a-f]{64}$')
docker image inspect "$image" >/dev/null
printf 'image=%s\n' "$image" | tee -a "$facts"

# Change only the scratch copy. Parse a single requirement before writing either input.
cp -R probe "$work/probe"
direct=$(python - "$work" "$requirement" <<'PY'
import json
from pathlib import Path
import sys
import tomllib
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

work, raw = Path(sys.argv[1]), sys.argv[2]
try:
    req = Requirement(raw)
except InvalidRequirement:
    raise SystemExit("Expected one PyPI package requirement") from None
if req.url or len(raw.splitlines()) != 1 or "\n" in raw or "\r" in raw:
    raise SystemExit("Use a single line without a direct URL")
name = canonicalize_name(req.name)
if name == "cli22-probe":
    raise SystemExit("The probe cannot depend on itself")
project = work / "probe/pyproject.toml"
text = project.read_text().replace('dependencies = ["torch>=2.5,<3"]',
                                   "dependencies = " + json.dumps([str(req)]))
if tomllib.loads(text)["project"]["dependencies"] != [str(req)]:
    raise SystemExit("Unexpected probe template")
project.write_text(text)
(work / "requirement.in").write_text(str(req) + "\n")
print(name)
PY
)
uv build --wheel --out-dir "$work/dist" "$work/probe"
probe=("$work"/dist/*.whl)
[[ ${#probe[@]} == 1 && -f ${probe[0]} ]]
{
    printf 'probe_file=%s\n' "$(basename "${probe[0]}")"
    stat --format='probe_bytes=%s' "${probe[0]}"
    sha256sum "${probe[0]}" | awk '{print "probe_sha256=" $1}'
    printf 'requirement='
    cat "$work/requirement.in"
} | tee -a "$facts"

uv pip compile --python-version 3.12 --python-platform x86_64-manylinux_2_28 \
    --no-header --no-annotate "$work/requirement.in" > "$work/compiled.txt"
python - "$work/compiled.txt" "$direct" <<'PY' | tee results/externals.txt
from pathlib import Path
import sys
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

names = set()
for line in Path(sys.argv[1]).read_text().splitlines():
    if line.strip() and not line.lstrip().startswith("#"):
        req = Requirement(line)
        if req.url:
            raise SystemExit("Only public index distributions are supported")
        names.add(canonicalize_name(req.name))
if sys.argv[2] not in names:
    raise SystemExit("The requirement does not apply to the target")
print(*sorted(names), sep="\n")
PY

imports=(cli22_probe)
if [[ $direct == torch ]]; then imports=(torch cli22_probe); fi
tenant=$(python -c 'from uuid import uuid4; print(uuid4())')
runner=$(python -c 'from uuid import uuid4; print(uuid4())')
python standin.py --tenant "$tenant" --runner "$runner" --wheel "${probe[0]}" \
    --externals results/externals.txt --image "$image" --revision "$revision" \
    --imports "${imports[@]}" --token-file "$work/runner-token" --port-file "$work/port" \
    --output results/standin.json &
server_pid=$!
origin=
for ((i=0; i<60; i++)); do
    kill -0 "$server_pid" || break
    if [[ -s "$work/port" ]]; then
        url="http://127.0.0.1:$(cat "$work/port")"
        if curl --noproxy '*' --max-time 1 -fsS -o /dev/null "$url/+api/v1/meta?handshake=2"; then
            origin=$url
            break
        fi
    fi
    sleep 0.5
done
[[ -n $origin ]] || { echo 'Loopback registry did not become ready' >&2; exit 1; }

# Run Docker accounting separately so a slow system df cannot delay free-space samples.
python -u - "$docker_root" > results/disk.csv <<'PY' &
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import UTC, datetime
import signal
import subprocess
import sys
import threading
import time

stop = threading.Event()
signal.signal(signal.SIGTERM, lambda *_: stop.set())
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["utc", "root_available", "docker_available", "docker_system_df"])

def available(path):
    output = subprocess.check_output(["df", "-B1", "--output=avail", path], text=True)
    return int(output.splitlines()[-1])

def accounting():
    result = subprocess.run(["timeout", "30", "docker", "system", "df"], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return f"exit={result.returncode} " + result.stdout.strip().replace("\n", r"\n")

with ThreadPoolExecutor(max_workers=1) as pool:
    tick = next_df = time.monotonic()
    pending = None
    while True:
        if time.monotonic() >= next_df and pending is None:
            pending = pool.submit(accounting)
            next_df += 60
        details = ""
        if pending and (pending.done() or stop.is_set()):
            details = pending.result()
            pending = None
        writer.writerow([datetime.now(UTC).isoformat(), available("/"),
                         available(sys.argv[1]), details])
        if stop.is_set():
            break
        tick += 2
        stop.wait(max(0, tick - time.monotonic()))
PY
sampler_pid=$!
for ((i=0; i<100; i++)); do
    kill -0 "$sampler_pid"
    if [[ -s results/disk.csv ]] && [[ $(wc -l < results/disk.csv) -ge 2 ]]; then break; fi
    sleep 0.1
done
[[ $(wc -l < results/disk.csv) -ge 2 ]] || { echo 'No initial disk sample' >&2; exit 1; }

python - "$work/runner-token" <<'PY'
import os
import secrets
import sys
with os.fdopen(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
    f.write("dvrun_" + secrets.token_urlsafe(30))
PY

# Wait for both log readers before summarizing, even when the validator fails.
mkfifo "$work/out" "$work/err"
redact() { sed -u -E 's/(dvrun_|dvat_)[A-Za-z0-9_-]+/[redacted]/g'; }
redact < "$work/out" | tee results/validator.out &
out_pid=$!
redact < "$work/err" | tee results/validator.err >&2 &
err_pid=$!
start=$(date +%s%N)
status=0
/usr/bin/time -v registry-validator --origin "$origin" --tenant "$tenant" --runner "$runner" \
    --token-file "$work/runner-token" --pull --wait 120 > "$work/out" 2> "$work/err" || status=$?
seconds=$(elapsed "$start")
stop_monitors
wait "$out_pid" || echo 'Could not capture validator stdout' >&2
wait "$err_pid" || echo 'Could not capture validator stderr' >&2
printf 'validator_seconds=%s\nvalidator_exit=%s\n' "$seconds" "$status" | tee -a "$facts"
cat results/disk.csv
if [[ -f results/standin.json ]]; then cat results/standin.json; fi
summary_status=0
python summarize.py results || summary_status=$?
if (( status != 0 )); then exit "$status"; fi
exit "$summary_status"
