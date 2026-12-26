"""The release workflow keeps installing, signing and publishing apart."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
LOCK = (ROOT / "requirements-release.txt").read_text(encoding="utf-8")
VERSION = "9.9.9"
WHEEL = f"keel_verifier-{VERSION}-py3-none-any.whl"
SDIST = f"keel_verifier-{VERSION}.tar.gz"


def _jobs() -> dict[str, str]:
    parts = re.split(r"^  ([a-z-]+):\n", WORKFLOW.split("\njobs:\n", 1)[1], flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


JOBS = _jobs()


def _permissions(job: str) -> dict[str, str]:
    block = re.search(r"^    permissions:\n((?:      .+\n)+)", JOBS[job], re.M)
    assert block, f"{job} does not limit its permissions"
    return dict(re.findall(r"^      ([a-z-]+): ([a-z]+)$", block.group(1), re.M))


def _scripts(job: str) -> dict[str, str]:
    """The ``run`` text of every named step of a job."""
    scripts = {}
    for step in re.split(r"^      - ", JOBS[job], flags=re.M)[1:]:
        name = re.match(r"name: (.+)", step)
        block = re.search(r"^        run: \|\n((?:          .*\n|\n)+)", step, re.M)
        inline = re.search(r"^        run: ([^|>\n].*)$", step, re.M)
        if name and (block or inline):
            text = re.sub(r"^ {10}", "", block.group(1), flags=re.M) if block else inline.group(1)
            scripts[name.group(1)] = text
    return scripts


def test_no_job_can_both_install_packages_and_sign_or_publish() -> None:
    assert "\npermissions:\n  contents: read\n\njobs:" in WORKFLOW
    for job, text in JOBS.items():
        permissions = _permissions(job)
        if re.search(r"\bpip\b|setup-python|\bnpm\b|\bapt", text):
            assert set(permissions.items()) == {("contents", "read")}, job
        if permissions.get("id-token") == "write":
            assert permissions.get("contents") != "write", job
            assert "actions/checkout" not in text, f"{job} runs repository code"


def test_signing_happens_only_in_jobs_that_install_nothing() -> None:
    signing = {job for job, text in JOBS.items() if re.search(r"cosign (sign|attest)-blob", text)}
    assert signing == {"sign", "sign-manifest"}
    for job in signing:
        assert _permissions(job) == {"id-token": "write"}


def test_every_package_that_can_shape_the_release_is_locked_by_hash() -> None:
    # A job without outputs hands nothing on, so only the others make the release.
    producing = [text for text in JOBS.values() if "\n    outputs:\n" in f"\n{text}"]
    installs = [found for text in producing for found in re.findall(r"pip install (.+)", text)]
    assert installs
    for arguments in installs:
        assert (
            "--require-hashes" in arguments and "-r requirements-release.txt" in arguments
        ) or arguments == "--no-deps --no-build-isolation -e ."
    # An isolated build would download its build tools unlocked.
    assert "python -m build --no-isolation" in WORKFLOW
    entries = re.split(r"^(?=[a-z0-9])", LOCK, flags=re.M | re.I)[1:]
    assert len(entries) > 50
    for entry in entries:
        assert re.match(r"[\w.\-\[\]]+==\S+ ", entry), entry
        assert "--hash=sha256:" in entry, entry


def test_the_lock_holds_the_versions_the_project_requires() -> None:
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    locked = {
        canonicalize_name(name): version
        for name, version in re.findall(r"^([\w.\-]+)==(\S+)", LOCK, re.M)
    }
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        requirement = Requirement(line)
        assert requirement.specifier.contains(locked[canonicalize_name(requirement.name)]), line


def test_every_job_that_takes_files_checks_them_against_a_job_output() -> None:
    for job, text in JOBS.items():
        for name in re.findall(r"actions/download-artifact@.*\n        with:\n          name: (.+)", text):
            assert any(f"Check the {name} files against" in step for step in _scripts(job)), job
    pypi = JOBS["publish-to-pypi"]
    assert "needs: [release, publish-release]" in pypi
    assert pypi.index("sha256sum --check") < pypi.index("pypa/gh-action-pypi-publish")


# ── The steps themselves, run in a shell ────────────────────────────


pytestmark_shell = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("bash", "sha256sum", "jq", "base64")),
    reason="needs the shell tools of the release runner",
)


class Runner:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.output = path.parent / "github-output"
        path.mkdir()

    def step(self, job: str, name: str, **env: str) -> subprocess.CompletedProcess[str]:
        self.output.write_text("")
        return subprocess.run(
            ["bash", "-e", "-c", _scripts(job)[name]],
            cwd=self.path,
            env={
                **os.environ,
                "GITHUB_REF_NAME": f"v{VERSION}",
                "GITHUB_OUTPUT": str(self.output),
                **env,
            },
            capture_output=True,
            text=True,
        )

    def digests(self) -> str:
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())["digests"]


CHECK_BUILD = "Check the build files against the digests of the release job"


@pytest.fixture
def built(tmp_path: Path) -> tuple[Runner, str]:
    runner = Runner(tmp_path / "work")
    for name in (f"dist/{WHEEL}", f"dist/{SDIST}", "sbom.cyclonedx.json",
                 "keel_verifier/_release_manifest.json"):
        path = runner.path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(name)
    result = runner.step("release", "Collect the build and its digests")
    assert result.returncode == 0, result.stderr
    return runner, runner.digests()


@pytestmark_shell
def test_unchanged_files_pass_the_digest_check(built) -> None:
    runner, digests = built
    result = runner.step("sign", CHECK_BUILD, DIGESTS=digests)
    assert result.returncode == 0, result.stderr


@pytestmark_shell
@pytest.mark.parametrize("change", ["edited", "added", "removed", "no digests"])
def test_changed_files_fail_the_digest_check(built, change: str) -> None:
    runner, digests = built
    wheel = runner.path / "build" / "dist" / WHEEL
    if change == "edited":
        wheel.write_text("other bytes")
    elif change == "added":
        (wheel.parent / "extra.whl").write_text("extra")
    elif change == "removed":
        wheel.unlink()
    else:
        digests = ""
    assert runner.step("sign", CHECK_BUILD, DIGESTS=digests).returncode != 0


@pytestmark_shell
def test_only_a_manifest_that_names_the_built_files_is_signed(built) -> None:
    import hashlib

    runner, digests = built

    def entry(name: str) -> dict[str, str]:
        data = (runner.path / "build" / name).read_bytes()
        return {"filename": Path(name).name, "sha256": hashlib.sha256(data).hexdigest()}

    manifest = {
        "artifacts": [entry(f"dist/{WHEEL}"), entry(f"dist/{SDIST}")],
        "sbom": entry("sbom.cyclonedx.json"),
    }
    path = runner.path / "manifest" / "manifest.json"
    path.parent.mkdir()
    step = "Require the manifest to name the files that were built"
    path.write_text(json.dumps(manifest))
    result = runner.step("sign-manifest", step, DIGESTS=digests)
    assert result.returncode == 0, result.stdout + result.stderr
    manifest["artifacts"][0]["sha256"] = "0" * 64
    path.write_text(json.dumps(manifest))
    assert runner.step("sign-manifest", step, DIGESTS=digests).returncode != 0


@pytestmark_shell
def test_pypi_gets_only_the_built_distributions(built) -> None:
    runner, digests = built
    step = "Check the distributions against the digests of the release job"
    result = runner.step("publish-to-pypi", step, DIGESTS=digests)
    assert result.returncode == 0, result.stdout + result.stderr
    (runner.path / "dist" / WHEEL).write_text("other bytes")
    assert runner.step("publish-to-pypi", step, DIGESTS=digests).returncode != 0
