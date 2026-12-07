"""Block unpinned GitHub Actions in .github/workflows.

Every job-level and step-level `uses:` must be a local path (`./...`), an
IronCityIT reusable workflow/action, or `owner/repo[/path]@<40-hex commit SHA>`.
Tags and branches are mutable; a SHA is not.

Run: python3 -m pytest tests/  (needs pytest and PyYAML)
"""

import re
from pathlib import Path

import pytest
import yaml

WORKFLOW_DIR = Path(__file__).resolve().parent.parent / ".github" / "workflows"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

# IronCityIT refs are allowed unpinned on purpose: they are our own org's reusable
# workflows (e.g. consensus-engine's analyze.yml@main), which are the single source
# of truth for shared logic and are meant to be consumed at their branch head. They
# sit behind our own branch protection, unlike third-party code. GitHub owner names
# are case-insensitive, so the comparison is too.
TRUSTED_OWNER_PREFIX = "ironcityit/"


def workflow_files():
    return sorted(WORKFLOW_DIR.glob("*.yml")) + sorted(WORKFLOW_DIR.glob("*.yaml"))


def collect_uses(path):
    """Return [(location, ref)] for every job-level and step-level `uses:`."""
    doc = yaml.safe_load(path.read_text()) or {}
    found = []
    for job_name, job in (doc.get("jobs") or {}).items():
        if "uses" in job:
            found.append((f"{path.name}:jobs.{job_name}", job["uses"]))
        for i, step in enumerate(job.get("steps") or []):
            if "uses" in step:
                found.append((f"{path.name}:jobs.{job_name}.steps[{i}]", step["uses"]))
    return found


def is_pinned(ref):
    if ref.startswith("./"):
        return True
    if ref.lower().startswith(TRUSTED_OWNER_PREFIX):
        return True
    _, sep, version = ref.rpartition("@")
    return bool(sep) and bool(SHA_RE.match(version))


def all_uses():
    return [u for f in workflow_files() for u in collect_uses(f)]


def test_workflows_are_found():
    # Guard against the pin test passing vacuously (wrong path, renamed dir).
    assert workflow_files(), f"no workflows found under {WORKFLOW_DIR}"
    assert all_uses(), "no `uses:` refs found; the collector is broken"


def test_every_external_action_is_pinned_to_a_commit_sha():
    unpinned = [f"{loc}: {ref}" for loc, ref in all_uses() if not is_pinned(ref)]
    assert not unpinned, (
        "Pin these to a full 40-hex commit SHA (`owner/repo@<sha> # vX.Y.Z`):\n  "
        + "\n  ".join(unpinned)
    )


def test_each_action_uses_one_sha_across_workflows():
    shas = {}
    for _, ref in all_uses():
        if ref.startswith("./") or ref.lower().startswith(TRUSTED_OWNER_PREFIX):
            continue
        action, _, version = ref.rpartition("@")
        shas.setdefault(action, set()).add(version)
    drift = {a: sorted(v) for a, v in shas.items() if len(v) > 1}
    assert not drift, f"same action pinned to different refs: {drift}"


@pytest.mark.parametrize(
    "ref, expected",
    [
        ("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", True),
        ("org/repo/sub/path@3d3c42e5aac5ba805825da76410c181273ba90b1", True),
        ("./.github/actions/local", True),
        ("IronCityIT/consensus-engine/.github/workflows/analyze.yml@main", True),
        ("actions/checkout@v4", False),
        ("actions/checkout@main", False),
        ("actions/checkout@3d3c42e", False),  # short SHA
        ("actions/checkout@3D3C42E5AAC5BA805825DA76410C181273BA90B1", False),
        ("actions/checkout", False),  # no ref at all
        ("evil/IronCityIT-lookalike@v1", False),
    ],
)
def test_is_pinned(ref, expected):
    assert is_pinned(ref) is expected
