from security.risk_engine import calculate_risk


def test_high_risk_calculation():
    result = calculate_risk(90, 80, 70)
    assert result.score == 83.0
    assert result.level == "high"
    assert result.recommended_action == "request_admin_approved_isolation"


def test_rejects_invalid_input():
    try:
        calculate_risk(120, 20, 20)
    except ValueError:
        return
    raise AssertionError("Expected ValueError for out-of-range input")
