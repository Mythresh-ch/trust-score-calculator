import hashlib
import json
import os
import time
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional

from opentelemetry import trace

from .validator import validate_evidence


provider = None
exporter = None

try:
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create({"service.name": "trust-score-calculator"})
    provider = TracerProvider(resource=resource)
    endpoint = os.getenv(
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4318/v1/traces"),
    )
    exporter = OTLPSpanExporter(endpoint=endpoint)
    provider.add_span_processor(BatchSpanProcessor(exporter))
    try:
        trace.set_tracer_provider(provider)
    except Exception:
        pass
except Exception:
    provider = None
    exporter = None

tracer = trace.get_tracer("trust_score.calculator")


class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TrustScoreCalculator:
    """
    Calculates a weighted trust score from 6 inputs,
    assigns a risk level, and produces a tamper-evident evidence JSON.
    """

    THRESHOLDS = {
        RiskLevel.LOW: (0, 30),
        RiskLevel.MEDIUM: (30, 70),
        RiskLevel.HIGH: (70, 90),
        RiskLevel.CRITICAL: (90, 100),
    }

    def __init__(self, normalize_weights: bool = True, version: str = "1.0.0"):
        self.normalize_weights = normalize_weights
        self.version = version

    def calculate(
        self,
        scores: List[float],
        weights: List[float],
        metadata: Optional[Dict] = None
    ) -> Dict:
        """
        Calculate trust score and generate evidence.

        Args:
            scores: List of 6 numeric scores (0-100)
            weights: List of 6 weights (should sum to 1.0)
            metadata: Optional extra context

        Returns:
            Dict with weighted_score, risk_level, evidence, hash
        """
        with tracer.start_as_current_span("calculate_trust_score") as parent_span:
            parent_span.set_attribute("score_count", len(scores))
            parent_span.set_attribute("calculator_version", self.version)

            normalization_applied = False

            with tracer.start_as_current_span("validate_inputs") as span:
                time.sleep(0.002)
                if len(scores) != 6 or len(weights) != 6:
                    raise ValueError("Exactly 6 scores and 6 weights required")

                if any(not isinstance(s, (int, float)) for s in scores):
                    raise TypeError("All scores must be numeric")

                if any(not isinstance(w, (int, float)) for w in weights):
                    raise TypeError("All weights must be numeric")

                if any(s < 0 or s > 100 for s in scores):
                    raise ValueError("All scores must be between 0 and 100")

                if any(w < 0 for w in weights):
                    raise ValueError("All weights must be non-negative")

                weight_sum = sum(weights)
                span.set_attribute("score_count", len(scores))
                span.set_attribute("weight_sum", weight_sum)

            with tracer.start_as_current_span("normalize_weights") as span:
                time.sleep(0.002)
                original_sum = sum(weights)
                normalized_flag = False
                if abs(weight_sum - 1.0) > 0.0001:
                    if self.normalize_weights:
                        weights = [w / weight_sum for w in weights]
                        normalized_flag = True
                    else:
                        raise ValueError(f"Weights must sum to 1.0, got {weight_sum:.4f}")

                normalization_applied = normalized_flag
                span.set_attribute("original_sum", original_sum)
                span.set_attribute("normalized_flag", normalized_flag)

            with tracer.start_as_current_span("calculate_weighted_score") as span:
                time.sleep(0.002)
                raw_score = sum(s * w for s, w in zip(scores, weights))
                weighted_score = round(raw_score, 2)
                weighted_score = max(0, min(100, weighted_score))
                span.set_attribute("raw_score", raw_score)
                span.set_attribute("final_score", weighted_score)

            with tracer.start_as_current_span("determine_risk_level") as span:
                time.sleep(0.002)
                risk_level = self._get_risk_level(weighted_score)
                span.set_attribute("score", weighted_score)
                span.set_attribute("risk_level", risk_level.value)

            with tracer.start_as_current_span("generate_evidence_hash") as span:
                time.sleep(0.002)
                evidence = {
                    "version": self.version,
                    "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    "inputs": {
                        "scores": scores,
                        "weights": [round(w, 6) for w in weights],
                        "metadata": metadata or {}
                    },
                    "outputs": {
                        "weighted_score": weighted_score,
                        "risk_level": risk_level.value,
                        "risk_category": risk_level.name
                    }
                }
                evidence_hash = self._hash_evidence(evidence)
                span.set_attribute("hash_algorithm", "SHA-256")
                span.set_attribute("hash_length", len(evidence_hash))
                parent_span.set_attribute("final_weighted_score", weighted_score)
                parent_span.set_attribute("final_risk_level", risk_level.value)
                parent_span.set_attribute("normalization_applied", normalization_applied)

        evidence["integrity"] = {
            "algorithm": "SHA-256",
            "hash": evidence_hash
        }

        validate_evidence(evidence)

        return {
            "weighted_score": weighted_score,
            "risk_level": risk_level,
            "risk_level_str": risk_level.value,
            "evidence": evidence,
            "evidence_hash": evidence_hash
        }

    def _get_risk_level(self, score: float) -> RiskLevel:
        for level, (low, high) in self.THRESHOLDS.items():
            if low <= score <= high:
                return level
        return RiskLevel.CRITICAL if score > 100 else RiskLevel.LOW

    def _hash_evidence(self, evidence: Dict) -> str:
        canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def verify_integrity(self, evidence: Dict) -> bool:
        stored_hash = evidence.get("integrity", {}).get("hash")
        if not stored_hash:
            return False

        evidence_copy = {k: v for k, v in evidence.items() if k != "integrity"}
        recalculated = self._hash_evidence(evidence_copy)
        return recalculated == stored_hash


def calculate_trust_score(
    scores: List[float],
    weights: List[float],
    normalize: bool = True,
    metadata: Optional[Dict] = None
) -> Dict:
    calc = TrustScoreCalculator(normalize_weights=normalize)
    return calc.calculate(scores, weights, metadata)