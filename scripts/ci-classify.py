#!/usr/bin/env python3
"""Decide how much CI a change needs. Anything uncertain is `full`.

Writes `mode` and `snapshot` to GITHUB_OUTPUT. CI runs the base branch's copy of this file, so a
change cannot reclassify itself.

  docs      only documentation changed
  full      verify the current tree
  private   the tree needs component source that is not public: audit here, verify privately
  verified  a push to main whose tree the pull request already verified
  audit     the weekly dependency audit
"""

import hashlib
import json
import os
import subprocess
import tomllib
from pathlib import PurePosixPath

# Directories whose Markdown can be a build or test input.
CODE_DIRECTORIES = ("crates/", "scripts/", "integration/", ".github/", ".cargo/", "examples/",
                    "fixtures/", "tests/", "programs/", "demo/", "fuzz/")
SNAPSHOT_INPUTS = ("integration/", "Dockerfile", ".dockerignore", "scripts/check-container.py",
                   "scripts/package-evaluation.py", "scripts/test-evaluation.py",
                   ".github/workflows/")


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def included_by_source(path):
    name = PurePosixPath(path).name
    pattern = rf"include_(str|bytes)!\([^)]*{name.replace('.', '[.]')}"
    return subprocess.run(["git", "grep", "-qE", pattern, "--", "*.rs"]).returncode != 1


def is_documentation(path, modes):
    if any(mode not in ("000000", "100644") for mode in modes):
        return False  # executable, symlink or submodule
    if path.startswith("assets/") and path.endswith(".svg"):
        return True
    if not path.endswith(".md") or path.startswith(CODE_DIRECTORIES):
        return False
    return not included_by_source(path)


def changes():
    fields = git("diff", "--raw", "--no-renames", "-z", "HEAD^1", "HEAD").split("\0")
    out = []
    for meta, path in zip(fields[::2], fields[1::2]):
        old_mode, new_mode = meta.lstrip(":").split()[:2]
        out.append((path, (old_mode, new_mode)))
    return out


def verified_by_pull_request():
    """A merge whose tree equals its head, where that head passed the gate."""
    try:
        head = git("rev-parse", "--verify", "HEAD^2").strip()
    except subprocess.CalledProcessError:
        return False
    if git("rev-parse", "HEAD^{tree}") != git("rev-parse", "HEAD^2^{tree}"):
        return False
    runs = json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/commits/{head}/check-runs?check_name=gate"],
        text=True))["check_runs"]
    return bool(runs) and all(run["conclusion"] == "success" and run["app"]["id"] == 15368
                              for run in runs)


def public_inputs_match():
    """Whether the public snapshot can supply every component source this tree needs."""
    try:
        with open("integration/public-snapshot.toml", "rb") as file:
            snapshot = tomllib.load(file)
    except FileNotFoundError:
        return True  # a component repository: no snapshot route
    with open("integration/components.toml", "rb") as file:
        pins = tomllib.load(file)
    with open("Cargo.lock", "rb") as file:
        lock = hashlib.sha256(file.read()).hexdigest()
    return (lock == snapshot["cargo_lock_sha256"]
            and pins["framework"]["rev"] == snapshot["framework_rev"]
            and pins["scan"]["rev"] == snapshot["scan_rev"])


def classify(event):
    if event == "schedule":
        return "audit", False
    if event not in ("pull_request", "push"):
        return "full", True
    changed = changes()
    if not changed:
        return "full", True
    if all(is_documentation(path, modes) for path, modes in changed):
        return "docs", False
    if event == "push" and verified_by_pull_request():
        return "verified", False
    snapshot = any(path.startswith(SNAPSHOT_INPUTS) for path, _ in changed)
    return ("full" if public_inputs_match() else "private"), snapshot


def main():
    try:
        mode, snapshot = classify(os.environ.get("GITHUB_EVENT_NAME", ""))
    except Exception as error:  # fail closed
        print(f"::warning::classification failed, running everything: {error}")
        mode, snapshot = "full", True
    print(f"mode={mode} snapshot={str(snapshot).lower()}")
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        output.write(f"mode={mode}\nsnapshot={str(snapshot).lower()}\n")


if __name__ == "__main__":
    main()
