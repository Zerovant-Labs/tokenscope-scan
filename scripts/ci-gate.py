#!/usr/bin/env python3
"""The one required check. Passes only if every job that had to run succeeded."""

import json
import os
import subprocess
import sys

MAINTAINERS = {"integral-830", "Dimank92"}


def private_verification():
    """A maintainer's `private-verification` status on the exact reviewed commit."""
    sha = os.environ["REVIEWED_SHA"]
    statuses = json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/commits/{sha}/statuses"], text=True))
    latest = next((s for s in statuses if s["context"] == "private-verification"), None)
    return bool(latest) and latest["state"] == "success" and latest["creator"]["login"] in MAINTAINERS


def main():
    needs = json.loads(os.environ["NEEDS"])
    classify = needs.pop("classify")
    mode = classify["outputs"].get("mode")
    results = {name: job["result"] for name, job in needs.items()}
    print(f"mode={mode} results={results}")
    if classify["result"] != "success" or mode not in ("docs", "full", "private", "verified", "audit"):
        sys.exit("classification did not succeed")
    required = set()
    if mode == "full":
        required = set(results)
        if "snapshot" in required and classify["outputs"].get("snapshot") != "true":
            required.discard("snapshot")
    elif mode in ("private", "audit"):
        required = {"audit"}
    bad = {name: result for name, result in results.items()
           if result != "success" and (name in required or result != "skipped")}
    if bad:
        sys.exit(f"required verification did not succeed: {bad}")
    if mode == "private" and not private_verification():
        sys.exit("this revision needs a maintainer's private-verification status (see docs/distribution-policy.md)")
    print("gate passed")


if __name__ == "__main__":
    main()
