from collections.abc import Iterable

from app.extraction.llm_schema import LLMExtraction


def extraction_metrics(
    gold: Iterable[dict[str, object]],
    predictions: Iterable[LLMExtraction],
) -> dict[str, float]:
    gold_rows = list(gold)
    predicted_rows = list(predictions)
    exact = 0
    hallucinations = 0
    total = 0
    for expected, actual in zip(gold_rows, predicted_rows, strict=True):
        expected_os = expected.get("affected_os")
        actual_os = actual.affected_os
        if expected_os == actual_os:
            exact += 1
        if actual.confidence < 0.5:
            hallucinations += 1
        total += 1
    return {
        "exact_match": exact / total if total else 1.0,
        "hallucination_rate": hallucinations / total if total else 0.0,
    }
