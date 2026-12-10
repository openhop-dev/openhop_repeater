"""Publication defaults must not depend on an individual contributor account."""

import os
from pathlib import Path
import re
import subprocess

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/docker-publish.yml"
UPSTREAM_IMAGE = "openhop/openhop-repeater"


def workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def image_repository(tmp_path, *, owner, event="push", override=""):
    steps = workflow()["jobs"]["docker"]["steps"]
    scripts = [step["run"] for step in steps if step.get("id") == "image_repo"]
    assert len(scripts) == 1
    script = scripts[0]
    for expression, value in {
        "github.repository_owner": owner,
        "github.event_name": event,
        "inputs.image_repository": override,
    }.items():
        script = script.replace("${{ " + expression + " }}", value)
    assert "${{" not in script
    output = tmp_path / "github-output"
    output.write_text("", encoding="utf-8")
    subprocess.run(
        ["bash", "-e", "-c", script],
        env={"PATH": os.defpath, "GITHUB_OUTPUT": str(output)},
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    rows = [
        line.partition("=")[2]
        for line in output.read_text().splitlines()
        if line.startswith("image_repository=")
    ]
    assert len(rows) == 1
    return rows[0]


def test_default_image_destination_is_independent_of_contributor_account(tmp_path):
    # Include any account-specific branches in the existing producer, without
    # encoding a real contributor identity into the regression itself.
    identities = {"openhop-dev", "example-contributor"}
    identities.update(
        re.findall(r"github\.repository_owner[^\n]*?=\s*[\"']([^\"']+)", WORKFLOW.read_text())
    )
    for owner in sorted(identities):
        assert image_repository(tmp_path, owner=owner) == UPSTREAM_IMAGE


@pytest.mark.parametrize("override", ["example/custom-image", "registry.example/team/repeater"])
def test_explicit_manual_image_destination_is_preserved(tmp_path, override):
    assert (
        image_repository(
            tmp_path, owner="example-contributor", event="workflow_dispatch", override=override
        )
        == override
    )


def test_automatic_publication_admission_is_upstream_scoped():
    condition = " ".join(workflow()["jobs"]["docker"]["if"].split())
    assert condition == (
        "github.event_name == 'workflow_dispatch' || "
        "github.repository == 'openhop-dev/openhop_repeater'"
    )
