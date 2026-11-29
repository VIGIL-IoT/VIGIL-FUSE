"""Shared conditional classification metrics. Undefined ratios remain unknown."""

from __future__ import annotations

import math


def classification_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, int | float | None]:
    if any(type(n) is not int or n < 0 for n in (tp, fp, tn, fn)):
        raise ValueError("Confusion counts must be nonnegative integers")

    def ratio(a: int, b: int) -> float | None:
        return a / b if b else None

    recall, specificity = ratio(tp, tp + fn), ratio(tn, tn + fp)
    product = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "denominator": tp + fp + tn + fn,
        "positive_denominator": tp + fn,
        "negative_denominator": tn + fp,
        "precision": ratio(tp, tp + fp),
        "recall": recall,
        "specificity": specificity,
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, fn + tp),
        "mcc": (tp * tn - fp * fn) / math.sqrt(product) if product else None,
        "youden": recall + specificity - 1
        if recall is not None and specificity is not None
        else None,
    }
