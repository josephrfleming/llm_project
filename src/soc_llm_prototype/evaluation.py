from collections.abc import Sequence


def precision_at_alert_level(expected: Sequence[str], predicted: Sequence[str], positive: str = "high") -> float:
    positive_predictions = [index for index, value in enumerate(predicted) if value == positive]
    if not positive_predictions:
        return 0.0

    true_positives = sum(1 for index in positive_predictions if expected[index] == positive)
    return true_positives / len(positive_predictions)
