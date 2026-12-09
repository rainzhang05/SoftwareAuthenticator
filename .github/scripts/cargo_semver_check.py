#!/usr/bin/env python3
"""Compare two Cargo.lock files and fail on changes that need review.

Usage: cargo_semver_check.py BASE_LOCK HEAD_LOCK

Exits 1 and lists the incompatible changes on stderr if any package gained a
version that is not Cargo-compatible with a version it already had. Otherwise
exits 3 and lists the new packages on stdout if HEAD_LOCK has a package name
BASE_LOCK does not: a new package needs review, however compatible the update
that pulled it in. Otherwise exits 4 and says why on stdout if a version
HEAD_LOCK gains was published on crates.io less than 7 days ago, or its age
cannot be established: Dependabot's cooldown covers only the dependencies it
names, not the newer versions of other packages that an update pulls in.
Otherwise prints a one-line summary of the compatible changes on stdout and
exits 0. (Python itself exits 1 on an uncaught error, and 2 when it cannot run
the script.)

The publish times come from the crates.io sparse index, or from the index at
the URL in CRATES_INDEX_URL (the tests point it at local files).

Cargo's rule is that the leftmost non-zero component must match, so
0.12.4 -> 0.13.0 is breaking even though generic semver tooling (including
Dependabot's `update-type`) calls it a minor bump.
"""

import json
import os
import re
import sys
import tomllib
import urllib.request
from datetime import datetime, timezone

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# Dependabot's cooldown arithmetic, so a version it let through is not held.
MIN_AGE_SECONDS = 7 * 86400


def parse(version):
    core = version.split("+", 1)[0].split("-", 1)[0]
    return [int(part) for part in core.split(".")]


def compatible(old, new):
    # Never auto-accept a pre-release: they carry no compatibility promise.
    if "-" in new.split("+", 1)[0]:
        return False
    a, b = parse(old), parse(new)
    if a[0] != 0 or b[0] != 0:
        return a[0] == b[0] and b >= a
    if a[1] != 0 or b[1] != 0:
        return a[1] == b[1] and b >= a
    return a == b


def versions(path):
    """{name: {version: source}}; source is None for local packages."""
    with open(path, "rb") as handle:
        packages = tomllib.load(handle).get("package", [])
    found = {}
    for package in packages:
        found.setdefault(package["name"], {})[package["version"]] = package.get("source")
    return found


def index_path(name):
    """Where Cargo's registry-index layout keeps a package's file."""
    name = name.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def too_young(name, version, source, now):
    """Why this version may not merge by itself yet, or None if it may."""
    if source != CRATES_IO:
        return f"{name} {version} is not from crates.io, so its age is unknown"
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        return f"{name!r} is not a crate name, so its age is unknown"
    index = os.environ.get("CRATES_INDEX_URL", "https://index.crates.io").rstrip("/")
    request = urllib.request.Request(
        f"{index}/{index_path(name)}", headers={"User-Agent": "cargo-lock-age-check"}
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            lines = response.read().decode().splitlines()
        entry = next((e for e in map(json.loads, lines) if e.get("vers") == version), None)
    except Exception as error:  # Fail closed: any failure holds the update.
        return f"the crates.io index lookup for {name} {version} failed: {error}"
    if entry is None:
        return f"{name} {version} is not in the crates.io index"
    pubtime = entry.get("pubtime")
    try:
        published = datetime.strptime(pubtime, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return f"the crates.io index has no publish time for {name} {version}"
    age = (now - published).total_seconds()
    if age < MIN_AGE_SECONDS:
        return f"{name} {version} was published {age // 8640 / 10:.1f} days ago ({pubtime})"
    return None


def main(base_path, head_path):
    before, after = versions(base_path), versions(head_path)
    changes, added, breaking, gained = [], [], [], []
    for name in sorted(after):
        old = before.get(name)
        for new in sorted(after[name].keys() - (old or {})):
            if not old:
                added.append(f"+{name} {new}")
            elif any(compatible(o, new) for o in old):
                changes.append(f"{name} {'/'.join(sorted(old))} -> {new}")
                gained.append((name, new, after[name][new]))
            else:
                breaking.append(f"{name} {'/'.join(sorted(old))} -> {new}")
    if breaking:
        print("incompatible: " + "; ".join(breaking), file=sys.stderr)
        return 1
    if added:
        print(", ".join(added))
        return 3
    now = datetime.now(timezone.utc)
    for name, version, source in gained:
        # Stop at the first held version: one is enough, and an unreachable
        # index then costs one timeout, not one per package.
        reason = too_young(name, version, source, now)
        if reason:
            print(reason)
            return 4
    print("; ".join(changes) or "no version changes")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
