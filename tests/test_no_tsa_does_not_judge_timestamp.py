"""``--no-tsa`` leaves the timestamp unjudged; without it a bad timestamp fails."""

from pathlib import Path

from keel_verifier.verifier import verify_checkpoint

SAMPLE = Path(__file__).resolve().parents[1] / "sample" / "tsa_tampered.json"


def test_a_tampered_timestamp_fails_the_checkpoint() -> None:
    result = verify_checkpoint(SAMPLE, self_attested=True)
    assert result.ok is False
    assert result.exit_code == 1


def test_no_tsa_does_not_judge_the_timestamp() -> None:
    result = verify_checkpoint(SAMPLE, self_attested=True, check_tsa=False)
    assert result.ok is True
    assert result.exit_code == 0
    assert result.error is None
