"""Run a small demo of the trust score calculator with tracing enabled."""

from trust_score import calculate_trust_score
from trust_score.calculator import provider


if __name__ == "__main__":
    result = calculate_trust_score(
        scores=[82, 74, 91, 66, 58, 79],
        weights=[0.25, 0.2, 0.15, 0.15, 0.1, 0.15],
        metadata={"source": "demo", "request_id": "req-001"},
    )
    print("Calculated trust score:", result["weighted_score"])
    print("Risk level:", result["risk_level_str"])
    print("Evidence hash:", result["evidence_hash"])

    if provider is not None:
        provider.force_flush()
        provider.shutdown()
