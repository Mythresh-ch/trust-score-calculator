import pytest
from trust_score import TrustScoreCalculator, RiskLevel, calculate_trust_score


class TestTrustScoreCalculator:
    
    @pytest.fixture
    def calc(self):
        return TrustScoreCalculator(normalize_weights=True)
    
    @pytest.fixture
    def strict_calc(self):
        return TrustScoreCalculator(normalize_weights=False)
    
    # TEST 1: Happy path — perfect weights, expected output
    def test_happy_path(self, calc):
        scores = [80, 90, 70, 85, 60, 75]
        weights = [0.3, 0.25, 0.2, 0.15, 0.05, 0.05]
        result = calc.calculate(scores, weights)
        
        expected = 80*0.3 + 90*0.25 + 70*0.2 + 85*0.15 + 60*0.05 + 75*0.05
        assert result["weighted_score"] == round(expected, 2)
        assert result["risk_level"] == RiskLevel.HIGH
        assert result["risk_level_str"] == "high"
        assert "evidence" in result
        assert "evidence_hash" in result
        assert len(result["evidence_hash"]) == 64
    
    # TEST 2: Weights sum < 1.0 — auto-normalization
    def test_weights_less_than_one_normalize(self, calc):
        scores = [50, 50, 50, 50, 50, 50]
        weights = [0.1, 0.1, 0.1, 0.1, 0.1, 0.1]
        result = calc.calculate(scores, weights)
        assert result["weighted_score"] == 50.0
    
    # TEST 3: Weights sum > 1.0 — strict mode raises error
    def test_weights_greater_than_one_strict(self, strict_calc):
        scores = [50, 50, 50, 50, 50, 50]
        weights = [0.3, 0.3, 0.3, 0.3, 0.3, 0.3]
        with pytest.raises(ValueError, match="Weights must sum to 1.0"):
            strict_calc.calculate(scores, weights)
    
    # TEST 4: Weights sum > 1.0 — normalize mode handles it
    def test_weights_greater_than_one_normalize(self, calc):
        scores = [100, 0, 0, 0, 0, 0]
        weights = [0.5, 0.5, 0.5, 0.5, 0.5, 0.5]
        result = calc.calculate(scores, weights)
        assert result["weighted_score"] == 16.67
        assert result["risk_level"] == RiskLevel.LOW
    
    # TEST 5: Boundary test — exact threshold at 30.0
    def test_boundary_30(self, calc):
        scores = [30, 0, 0, 0, 0, 0]
        weights = [1.0, 0, 0, 0, 0, 0]
        result = calc.calculate(scores, weights)
        assert result["risk_level"] == RiskLevel.LOW
    
    # TEST 6: Zero weights — some scores ignored
    def test_zero_weights(self, calc):
        scores = [100, 50, 0, 0, 0, 0]
        weights = [1.0, 0, 0, 0, 0, 0]
        result = calc.calculate(scores, weights)
        assert result["weighted_score"] == 100.0
        assert result["risk_level"] == RiskLevel.CRITICAL
    
    # TEST 7: SHA-256 integrity verification
    def test_hash_integrity(self, calc):
        scores = [75, 80, 65, 90, 70, 85]
        weights = [0.2, 0.2, 0.2, 0.2, 0.1, 0.1]
        result = calc.calculate(scores, weights)
        
        assert calc.verify_integrity(result["evidence"]) is True
        
        tampered = result["evidence"].copy()
        tampered["outputs"] = {"weighted_score": 99.9, "risk_level": "critical"}
        assert calc.verify_integrity(tampered) is False
    
    # TEST 8: Invalid input — wrong count
    def test_wrong_count_raises(self, calc):
        with pytest.raises(ValueError, match="Exactly 6"):
            calc.calculate([1, 2, 3], [0.3, 0.3, 0.4])
    
    # TEST 9: Convenience function works
    def test_convenience_function(self):
        result = calculate_trust_score(
            [50, 50, 50, 50, 50, 50],
            [0.2, 0.2, 0.2, 0.2, 0.1, 0.1]
        )
        assert "weighted_score" in result
    
    # TEST 10: JSON Schema validation
    def test_evidence_schema_valid(self, calc):
        scores = [60, 70, 80, 90, 50, 40]
        weights = [0.2, 0.2, 0.2, 0.2, 0.1, 0.1]
        result = calc.calculate(scores, weights)
        evidence = result["evidence"]
        
        assert "version" in evidence
        assert "timestamp" in evidence
        assert "inputs" in evidence
        assert "outputs" in evidence
        assert "integrity" in evidence
        assert evidence["integrity"]["algorithm"] == "SHA-256"
        assert len(evidence["integrity"]["hash"]) == 64
    
    # TEST 11: Metadata passthrough
    def test_metadata_passthrough(self, calc):
        meta = {"user_id": "u123", "source": "api", "request_id": "req-456"}
        result = calc.calculate(
            [50, 50, 50, 50, 50, 50],
            [0.2, 0.2, 0.2, 0.2, 0.1, 0.1],
            metadata=meta
        )
        assert result["evidence"]["inputs"]["metadata"] == meta
    
    # TEST 12: Non-numeric input raises TypeError
    def test_non_numeric_scores(self, calc):
        with pytest.raises(TypeError, match="numeric"):
            calc.calculate(["bad", 50, 50, 50, 50, 50], [0.2, 0.2, 0.2, 0.2, 0.1, 0.1])
