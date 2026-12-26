import re
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


ROOT = Path(__file__).resolve().parents[1]
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"


def test_release_checks_out_pinned_permit_contract_before_compatibility_gate() -> None:
    workflow = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    checkout = workflow.index("- name: Checkout released Permit contract")
    commit_gate = workflow.index("- name: Verify released Permit commit")
    compatibility_gate = workflow.index("- name: Gate historical compatibility corpus")

    assert checkout < commit_gate < compatibility_gate
    checkout_block = workflow[checkout:compatibility_gate]
    assert "repository: keelapi/keel-permit" in checkout_block
    assert "path: keel-permit" in checkout_block
    assert "ref: v1.24.0" in checkout_block
    assert "e6c12a1c82bce85e1a906b031dbb30d61a9c2c26" in checkout_block
    assert '["git", "-C", "keel-permit", "rev-parse", "HEAD"]' in checkout_block


def test_release_pins_the_qualification_corpus_to_the_vendored_permit_commit() -> None:
    """The corpus parity gate must compare against the commit the bytes came from.

    keel-permit 5c3b7e80 (Generate Text v2: selector v26, fact profiles v23,
    presentation registry v28 and the v2 exact-facts schema) sits on top of
    8e4a8450 (live v2 notices and HubSpot portals carry real
    jurisdiction and account-type values) on top of e0ae1c48 (live-capable
    v2 exact contracts: selector v25,
    fact profiles v22, consequence registry v14, presentation registry v27,
    review document templates v4 and 11 v2 exact-facts schemas) sits on top
    of 188540f0 (PR #71: presentation registry v26),
    b137704c (PR #70: selector v24, fact profiles v21 and the Stripe
    payout-account-change exact-facts schema), fcf1176d (PR #68:
    presentation registry v25 and review document templates v2 and v3),
    9d72119f (PR #67: review document templates v1) and 8016036f (PR #65:
    selector v23, fact profiles v20 and the Aidbox exact-facts schema);
    v1.24.0 contains none of them.
    """

    workflow = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    checkout = workflow.index("- name: Checkout coordinated Permit qualification corpus")
    commit_gate = workflow.index("- name: Verify qualification corpus commit")
    corpus_gate = workflow.index("- name: Gate historical compatibility corpus")

    assert checkout < commit_gate < corpus_gate
    block = workflow[checkout:corpus_gate]
    assert "path: keel-permit-corpus" in block
    assert block.count("5c3b7e806717ba9ad16913a90c558f350103be9d") == 2
    assert "8e4a8450cbd88267a92c910cfb6d2d21fcdba929" not in block
    assert "188540f04ef8a996af1a3c22fba89cedcfb173f2" not in block
    assert "e0ae1c48102460998d4c1abba4a060f8587dedb3" not in block
    assert "b137704cf72bf25ed4a23804dfe967df0970f32b" not in block
    assert "fcf1176d11d78099c474543ce615993eb5ecff3b" not in block
    assert "9d72119f661b33351da64d967da0b252b0384cbc" not in block
    assert "8016036f6d8da968a02de47179e4dbc7975b988b" not in block
    assert "f0af32228f9b7a9c61d575d7cbf3716462b9fe87" not in block


def test_pypi_receives_only_files_whose_release_signature_was_checked() -> None:
    workflow = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    job = workflow[workflow.index("  publish-to-pypi:") :]
    download = job.index("gh release download")
    install = job.index("uses: sigstore/cosign-installer@")
    verify = job.index("cosign verify-blob")
    publish = job.index("uses: pypa/gh-action-pypi-publish@")

    assert download < install < verify < publish
    # The download folder is not the one that is published.
    assert "--dir downloaded" in job
    assert "--dir dist" not in job
    step = job[job.index("- name: Verify release signatures before publishing") : publish]
    assert "set -euo pipefail" in step
    assert '--certificate-identity "${IDENTITY}"' in step
    assert "/.github/workflows/release.yml@refs/tags/${GITHUB_REF_NAME}" in step
    assert '--certificate-oidc-issuer "https://token.actions.githubusercontent.com"' in step
    assert step.index("cosign verify-blob") < step.index('cp "downloaded/${FILE}" dist/')
    for name in ("*.whl.sigstore", "*.tar.gz.sigstore"):
        assert f'--pattern "{name}"' in job[download:install]


def test_every_release_action_is_pinned_to_a_commit() -> None:
    uses = re.findall(r"uses:\s*(\S+)", RELEASE_WORKFLOW.read_text(encoding="utf-8"))
    assert uses
    assert all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", item) for item in uses), uses


def test_a_tag_publishes_only_from_main_and_after_the_tests_pass() -> None:
    workflow = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    verify, release = workflow.split("\n  release:\n")

    assert release.startswith("    needs: verify\n")
    assert "contents: read" in verify.split("jobs:")[1]
    ancestry = verify.index("git merge-base --is-ancestor")
    assert ancestry < verify.index("run: pytest -q")
    assert "continue-on-error" not in workflow


# --- What stands between a tag and PyPI --------------------------------------


def _jobs() -> dict[str, str]:
    """The text of each job, keyed by its id."""

    body = RELEASE_WORKFLOW.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([a-z-]+):\n", body)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def test_only_the_signing_and_publishing_jobs_can_obtain_an_identity() -> None:
    workflow = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    assert "\npermissions:\n  contents: read\n" in workflow
    jobs = _jobs()
    signing = {name for name, job in jobs.items() if "id-token: write" in job}
    assert signing == {"sign", "sign-manifest", "publish-to-pypi"}
    assert list(jobs) == [
        "verify", "release", "sign", "manifest", "sign-manifest", "publish-release", "publish-to-pypi"
    ]
    for name in ("verify", "release", "manifest"):
        assert "contents: write" not in jobs[name]
    for tool in ("pip install --no-deps --no-build-isolation -e", "python -m build", "pytest"):
        assert tool in jobs["release"]
        for name in signing:
            assert tool not in jobs[name] and "pip install" not in jobs[name]


def test_the_tagged_commit_must_be_on_main_before_anything_else_runs() -> None:
    jobs = _jobs()
    verify = jobs["verify"]
    gate = verify.index('git merge-base --is-ancestor "${COMMIT}" refs/remotes/origin/main')
    assert gate < verify.index("pip install")
    assert "+refs/heads/main:refs/remotes/origin/main" in verify[:gate]
    assert "needs: verify\n" in jobs["release"]
    assert "needs: release\n" in jobs["sign"]
    assert "needs: [release, publish-release]\n" in jobs["publish-to-pypi"]
    assert "name: pypi" in jobs["publish-to-pypi"]


def test_every_release_tool_is_installed_from_a_hash_pinned_list() -> None:
    workflow = "".join(job for name, job in _jobs().items() if name != "verify")
    installs = re.findall(r"pip install [^\n]*(?:\\\n[^\n]*)?(?:\n +-r [^\n]*)?", workflow)
    assert len(installs) == 3
    for command in installs:
        assert "--require-hashes" in command or command.endswith("--no-build-isolation -e .")
    assert "python -m build --no-isolation" in workflow
    assert "cache:" not in workflow
    text = (ROOT / "requirements-release.txt").read_text(encoding="utf-8")
    pins = [line for line in text.splitlines() if line and not line.startswith(("#", " "))]
    assert pins and all(re.fullmatch(r"[a-z0-9.-]+==\S+ \\", pin) for pin in pins)
    assert text.count("--hash=sha256:") >= len(pins)


def test_release_pins_match_the_runtime_requirements() -> None:
    lock = (ROOT / "requirements-release.txt").read_text(encoding="utf-8")
    locked = dict(re.findall(r"(?m)^(\S+)==(\S+) ", lock))
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        need = Requirement(line)
        version = locked[canonicalize_name(need.name)]
        assert need.specifier.contains(version), (line, version)


def test_later_jobs_check_the_digests_the_build_recorded() -> None:
    jobs = _jobs()
    assert "digests: ${{ steps.collect.outputs.digests }}" in jobs["release"]
    for name, use in (("sign", "cosign sign-blob"), ("publish-to-pypi", "gh-action-pypi-publish")):
        job = jobs[name]
        assert "DIGESTS: ${{ needs.release.outputs.digests }}" in job
        assert job.index("sha256sum --check --strict") < job.index(use)


def test_every_action_is_pinned_to_a_commit() -> None:
    for path in RELEASE_WORKFLOW.parent.glob("*.yml"):
        for used in re.findall(r"uses: (\S+)", path.read_text(encoding="utf-8")):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", used), (path.name, used)
