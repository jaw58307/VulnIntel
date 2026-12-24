"""Reproducible CVSS metric training scaffold.

Requires ML extra dependencies. Production datasets must be time ordered.
"""

import json
from pathlib import Path

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import TimeSeriesSplit


METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def train(csv_path: str, output_dir: str) -> dict[str, object]:
    frame = pd.read_csv(csv_path).sort_values("published_at")
    split = TimeSeriesSplit(n_splits=5)
    report: dict[str, object] = {"split": "time_based", "metrics": {}}
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    for metric in METRICS:
        if metric not in frame:
            report["metrics"][metric] = {"status": "missing"}  # type: ignore[index]
            continue
        vectorizer = TfidfVectorizer(max_features=50_000)
        classifier = LogisticRegression(max_iter=500)
        accuracies: list[float] = []
        indices = list(split.split(frame))
        for train_index, test_index in indices:
            train_text = vectorizer.fit_transform(frame.iloc[train_index]["description"])
            classifier.fit(train_text, frame.iloc[train_index][metric])
            test_text = vectorizer.transform(frame.iloc[test_index]["description"])
            accuracies.append(float(classifier.score(test_text, frame.iloc[test_index][metric])))
        report["metrics"][metric] = {"accuracy": sum(accuracies) / len(accuracies)}  # type: ignore[index]
    (output / "evaluation.json").write_text(json.dumps(report, indent=2))
    return report
