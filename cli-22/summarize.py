"""Summarize the validator interval and distinguish choices from transfer attempts."""
from __future__ import annotations

import csv
from html import escape
import io
import json
import os
from pathlib import Path
import sys


def read(path):
    return path.read_text(errors="replace") if path.is_file() else ""


def cell(value):
    return escape(str(value)).replace("|", "&#124;").replace("\n", " ")


def table(header, rows):
    def row(values):
        return "| " + " | ".join(map(cell, values)) + " |"

    return [row(header), row(["---"] * len(header)), *(row(values) for values in rows), ""]


def disk_rows(text, docker_root):
    samples = list(csv.DictReader(io.StringIO(text)))
    for mount, key in [("/", "root_available"), (docker_root, "docker_available")]:
        values = [int(row[key]) for row in samples if (row.get(key) or "").isdigit()]
        if values:
            yield mount, values[0], min(values), values[0] - min(values)
        else:
            yield mount, "unknown", "unknown", "unknown"


def key(file):
    return file["normalized_name"], file["filename"], file["sha256"]


def summarize(directory):
    facts = dict(line.split("=", 1) for line in read(directory / "facts.txt").splitlines() if "=" in line)
    data = json.loads(read(directory / "standin.json") or "{}")
    report = data.get("report") or {}
    outcome = report.get("outcome", "missing report")
    failure = report.get("failure_code") or (data.get("failure") or {}).get("reason")
    checks = ", ".join(f"{name} {result}" for name, result in sorted(report.get("checks", {}).items()))
    selected = (data.get("resolve") or {}).get("files", [])
    selection = {key(file) for file in selected}
    versions = {f["normalized_name"]: f["version"] for f in selected}
    inventories = data.get("inventories", {})
    downloads = data.get("downloads", [])
    # A retry consumes bytes again. Count each selected file exactly once.
    completed = {key(d): d["bytes_sent"] for d in downloads if d["completed"]}
    received = {key(d) for d in downloads if d["bytes_sent"] or d["completed"]}
    total = sum(d["bytes_sent"] for d in downloads)
    selected_bytes = (sum(completed[k] for k in selection)
                      if selection and selection <= completed.keys() else "unknown")
    extra = {f"{d['normalized_name']}=={d['version']}" for d in downloads
             if key(d) in received and versions.get(d["normalized_name"]) != d["version"]}
    beats = data.get("heartbeats", {})
    gap = beats.get("largest_gap_seconds")
    metrics = [
        ("Requirement", facts.get("requirement", "unknown")),
        ("Report", outcome if not failure else f"{outcome} ({failure})"),
        ("Checks", checks or "unavailable"),
        ("Validator seconds / exit", f"{facts.get('validator_seconds', '?')} / {facts.get('validator_exit', '?')}"),
        ("Image build / push seconds", f"{facts.get('build_seconds', '?')} / {facts.get('push_seconds', '?')}"),
        ("Selected bytes, including probe", selected_bytes),
        ("Downloaded bytes, including retries and partial GETs", total if data else "unknown"),
        ("Files with bytes outside selection", len(received - selection) if selection else "no selection"),
        ("Other versions with bytes", (", ".join(sorted(extra)) or "none") if selection else "no selection"),
        ("Heartbeats", beats.get("count", "unknown")),
        ("Largest gap between heartbeats (s)", "n/a" if gap is None else f"{gap:.3f}"),
    ]
    lines = ["## CLI-22 validation", ""]
    lines += table(["Measurement", "Result"], metrics)
    lines += table(["Filesystem", "Start free (B)", "Lowest free (B)", "Sampled peak use (B)"],
                   disk_rows(read(directory / "disk.csv"), facts.get("docker_root", "Docker root")))

    names = (set(data.get("externals", [])) | set(read(directory / "externals.txt").splitlines())
             | set(inventories) | set(versions) | {d["normalized_name"] for d in downloads})
    rows = []
    for name in sorted(names):
        inventory = inventories.get(name, {})
        label = f"{name}=={versions[name]}" if name in versions else f"{name} (unselected)"
        count = sum(k[0] == name for k in completed)
        gets = [d for d in downloads if d["normalized_name"] == name]
        partial = sum(not d["completed"] for d in gets)
        rows.append((label, f"{count} / {inventory.get('files', 'unlisted')}",
                     inventory.get("versions", "unlisted"), len(gets), partial,
                     sum(d["bytes_sent"] for d in gets)))
    lines += table(["Selection", "Distinct complete files / listed", "Versions listed",
                    "GETs", "Incomplete", "Bytes sent"], rows)

    stdout = read(directory / "validator.out").strip().splitlines()
    stderr = read(directory / "validator.err").splitlines()
    for title, content in [("Validator stdout (last line)", stdout[-1:]), ("Validator stderr", stderr)]:
        if content:
            lines += [f"### {title}", "", *("    " + line for line in content), ""]
    return "\n".join(lines) + "\n", outcome == "passed"


def main():
    summary, passed = summarize(Path(sys.argv[1]))
    print(summary, end="")
    if path := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as step:
            step.write(summary)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
