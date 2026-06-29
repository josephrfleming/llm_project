from soc_llm_prototype.evaluation import precision_at_alert_level


def test_precision_at_alert_level():
    expected = ["high", "low", "high"]
    predicted = ["high", "high", "low"]

    assert precision_at_alert_level(expected, predicted) == 0.5
