"""Controlled comparative experiment generator and multi-seed evaluator."""

from __future__ import annotations

from typing import Sequence

import numpy as np
import pandas as pd

from dbtrace.anomaly import METHODS, analyse_with_timings

ANOMALY_TYPE_LABELS = ("extreme_amount", "combination_mismatch", "extreme_both")


def generate_synthetic_dataset(
    n: int = 1000,
    anomaly_pct: int = 5,
    seed: int = 17,
    include_rare_legit: bool = True,
) -> tuple[pd.DataFrame, np.ndarray, np.ndarray]:
    """Create reproducible normal, rare-legitimate, and multi-type anomalous records."""
    rng = np.random.default_rng(int(seed))
    count = int(n)
    amount = rng.normal(2000.0, 400.0, count).clip(100.0, 5000.0)
    quantity = rng.poisson(2.5, count).astype(float).clip(1.0, 8.0)

    truth = np.zeros(count, dtype=bool)
    record_types = np.full(count, "normal", dtype=object)

    anomaly_count = max(1, count * int(anomaly_pct) // 100)
    anomaly_ids = rng.choice(count, anomaly_count, replace=False)

    if include_rare_legit and count - anomaly_count >= 10:
        remaining = np.setdiff1d(np.arange(count), anomaly_ids)
        rare_count = max(1, int(len(remaining) * 0.02))
        rare_ids = rng.choice(remaining, rare_count, replace=False)
        for idx in rare_ids:
            qty = float(rng.integers(9, 15))
            quantity[idx] = qty
            amount[idx] = round(qty * float(rng.uniform(550.0, 820.0)), 2)
            record_types[idx] = "rare_normal"

    for pos, idx in enumerate(anomaly_ids):
        kind = pos % 3
        if kind == 0:
            # Extreme single-column spike (high amount, ordinary quantity)
            amount[idx] = float(rng.uniform(12000.0, 30000.0))
            quantity[idx] = float(rng.integers(1, 6))
            record_types[idx] = "extreme_amount"
        elif kind == 1:
            # Unusual multi-column combination (very low amount, unusually high quantity)
            amount[idx] = float(rng.uniform(80.0, 450.0))
            quantity[idx] = float(rng.integers(25, 85))
            record_types[idx] = "combination_mismatch"
        else:
            # Extreme multivariate anomaly
            amount[idx] = float(rng.uniform(15000.0, 32000.0))
            quantity[idx] = float(rng.integers(30, 95))
            record_types[idx] = "extreme_both"

    truth[anomaly_ids] = True
    sample = pd.DataFrame(
        {"order_amount": np.round(amount, 2), "item_quantity": quantity}
    )
    return sample, truth, record_types


def inject_table_anomalies(
    df: pd.DataFrame,
    columns: Sequence[str],
    anomaly_pct: int = 5,
    seed: int = 17,
) -> tuple[pd.DataFrame, np.ndarray, np.ndarray]:
    """Inject controlled perturbations into a copy of real numeric table columns."""
    rng = np.random.default_rng(int(seed))
    work = df[list(columns)].apply(pd.to_numeric, errors="coerce").dropna().copy()
    if len(work) < 20:
        raise ValueError("At least 20 complete numeric rows are needed to inject table anomalies.")

    work = work.reset_index(drop=True)
    count = len(work)
    anomaly_count = max(1, count * int(anomaly_pct) // 100)
    anomaly_ids = rng.choice(count, anomaly_count, replace=False)

    truth = np.zeros(count, dtype=bool)
    record_types = np.full(count, "normal", dtype=object)

    medians = work.median()
    stds = work.std(ddof=0).replace(0, 1.0)
    cols = list(work.columns)

    for pos, idx in enumerate(anomaly_ids):
        if len(cols) >= 2 and pos % 2 == 1:
            # Break correlation between the first two selected columns.
            c1, c2 = cols[0], cols[1]
            work.loc[idx, c1] = float(medians[c1] - 3.5 * stds[c1])
            work.loc[idx, c2] = float(medians[c2] + 5.5 * stds[c2])
            record_types[idx] = "combination_mismatch"
        else:
            target_col = cols[pos % len(cols)]
            sign = 1.0 if pos % 4 == 0 else -1.0
            work.loc[idx, target_col] = float(
                medians[target_col] + sign * float(rng.uniform(4.5, 8.0)) * stds[target_col]
            )
            record_types[idx] = "extreme_amount"

    truth[anomaly_ids] = True
    return work, truth, record_types


def _compute_metrics(
    pred: np.ndarray, truth: np.ndarray, runtime_ms: float
) -> dict[str, float | int]:
    tp = int((pred & truth).sum())
    fp = int((pred & ~truth).sum())
    tn = int((~pred & ~truth).sum())
    fn = int((~pred & truth).sum())
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2.0 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(truth) if len(truth) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "Precision": precision,
        "Recall": recall,
        "F1-score": f1,
        "Accuracy": accuracy,
        "FPR": fpr,
        "Runtime (ms)": runtime_ms,
    }


def run_comparative_experiment(
    seeds: Sequence[int],
    n: int = 1000,
    anomaly_pct: int = 5,
    z_threshold: float = 2.5,
    contamination: float = 0.05,
    dbscan_eps: float = 0.9,
    dbscan_min_samples: int = 10,
    include_rare_legit: bool = True,
    base_df: pd.DataFrame | None = None,
    base_columns: Sequence[str] | None = None,
) -> dict[str, object]:
    """Run one or more seeded trials and return per-run, summary, and type breakdowns."""
    per_run_rows: list[dict[str, object]] = []
    type_recall_rows: list[dict[str, object]] = []
    last_sample: pd.DataFrame | None = None
    last_truth: np.ndarray | None = None
    last_types: np.ndarray | None = None
    last_res: pd.DataFrame | None = None

    for seed in seeds:
        if base_df is not None and base_columns:
            sample, truth, record_types = inject_table_anomalies(
                base_df, base_columns, anomaly_pct=anomaly_pct, seed=int(seed)
            )
            cols = list(base_columns)
        else:
            sample, truth, record_types = generate_synthetic_dataset(
                n=n,
                anomaly_pct=anomaly_pct,
                seed=int(seed),
                include_rare_legit=include_rare_legit,
            )
            cols = ["order_amount", "item_quantity"]

        res, timings_ms = analyse_with_timings(
            sample,
            cols,
            z_threshold=z_threshold,
            contamination=contamination,
            dbscan_eps=dbscan_eps,
            dbscan_min_samples=dbscan_min_samples,
            random_state=int(seed),
        )
        last_sample, last_truth, last_types, last_res = sample, truth, record_types, res

        votes = res["votes"].to_numpy(dtype=int)
        prediction_map: dict[str, tuple[np.ndarray, float]] = {
            m: (res[f"{m}_flag"].fillna(False).to_numpy(dtype=bool), timings_ms[m])
            for m in METHODS
        }
        combined_ms = timings_ms["Combined (2+ votes)"]
        prediction_map["Combined (1+ votes)"] = (votes >= 1, combined_ms)
        prediction_map["Combined (2+ votes)"] = (votes >= 2, combined_ms)
        prediction_map["Combined (3+ votes)"] = (votes >= 3, combined_ms)
        prediction_map["Combined (4/4 votes)"] = (votes >= 4, combined_ms)

        for method, (pred, rt_ms) in prediction_map.items():
            metrics = _compute_metrics(pred, truth, rt_ms)
            per_run_rows.append({"seed": int(seed), "method": method, **metrics})

            for rtype in np.unique(record_types):
                if rtype == "normal":
                    continue
                mask = record_types == rtype
                rate = float(pred[mask].mean()) if mask.any() else 0.0
                type_recall_rows.append(
                    {
                        "seed": int(seed),
                        "method": method,
                        "record_type": str(rtype),
                        "flag_rate": rate,
                    }
                )

    per_run_df = pd.DataFrame(per_run_rows)
    method_order = list(METHODS) + [
        "Combined (1+ votes)",
        "Combined (2+ votes)",
        "Combined (3+ votes)",
        "Combined (4/4 votes)",
    ]

    summary_rows: list[dict[str, object]] = []
    metric_cols = ["Precision", "Recall", "F1-score", "Accuracy", "FPR", "Runtime (ms)"]
    count_cols = ["TP", "FP", "TN", "FN"]

    for method in method_order:
        sub = per_run_df[per_run_df["method"] == method]
        row: dict[str, object] = {"method": method, "seeds": len(seeds)}
        for col in count_cols:
            row[col] = round(float(sub[col].mean()), 1)
        for col in metric_cols:
            row[f"{col} (mean)"] = float(sub[col].mean())
            row[f"{col} (std)"] = float(sub[col].std(ddof=0)) if len(sub) > 1 else 0.0
        summary_rows.append(row)

    summary_df = pd.DataFrame(summary_rows)
    type_df = (
        pd.DataFrame(type_recall_rows)
        .groupby(["method", "record_type"], as_index=False)["flag_rate"]
        .mean()
        .pivot(index="method", columns="record_type", values="flag_rate")
        .reindex(method_order)
        .reset_index()
        if type_recall_rows
        else pd.DataFrame()
    )

    return {
        "per_run": per_run_df,
        "summary": summary_df,
        "by_type": type_df,
        "last_sample": last_sample,
        "last_truth": last_truth,
        "last_types": last_types,
        "last_results": last_res,
    }


def run_sensitivity_sweep(
    n: int = 1000,
    anomaly_pct: int = 5,
    seed: int = 17,
    include_rare_legit: bool = True,
    base_df: pd.DataFrame | None = None,
    base_columns: Sequence[str] | None = None,
) -> dict[str, pd.DataFrame]:
    """Sweep Z-score thresholds and Isolation Forest contamination levels."""
    if base_df is not None and base_columns:
        sample, truth, _ = inject_table_anomalies(
            base_df, base_columns, anomaly_pct=anomaly_pct, seed=int(seed)
        )
        cols = list(base_columns)
    else:
        sample, truth, _ = generate_synthetic_dataset(
            n=n,
            anomaly_pct=anomaly_pct,
            seed=int(seed),
            include_rare_legit=include_rare_legit,
        )
        cols = ["order_amount", "item_quantity"]

    z_rows: list[dict[str, float]] = []
    for z_val in (1.5, 2.0, 2.5, 3.0, 3.5, 4.0):
        res, timings = analyse_with_timings(
            sample, cols, z_threshold=z_val, contamination=0.05, random_state=int(seed)
        )
        pred = res["Z-score_flag"].fillna(False).to_numpy(dtype=bool)
        m = _compute_metrics(pred, truth, timings["Z-score"])
        z_rows.append(
            {
                "Z-score threshold": z_val,
                "Precision": float(m["Precision"]),
                "Recall": float(m["Recall"]),
                "F1-score": float(m["F1-score"]),
                "FPR": float(m["FPR"]),
            }
        )

    iso_rows: list[dict[str, float]] = []
    for contam in (0.01, 0.03, 0.05, 0.08, 0.10, 0.15, 0.20):
        res, timings = analyse_with_timings(
            sample, cols, z_threshold=2.5, contamination=contam, random_state=int(seed)
        )
        pred = res["Isolation Forest_flag"].fillna(False).to_numpy(dtype=bool)
        m = _compute_metrics(pred, truth, timings["Isolation Forest"])
        iso_rows.append(
            {
                "Contamination": contam,
                "Precision": float(m["Precision"]),
                "Recall": float(m["Recall"]),
                "F1-score": float(m["F1-score"]),
                "FPR": float(m["FPR"]),
            }
        )

    return {
        "z_sweep": pd.DataFrame(z_rows),
        "iso_sweep": pd.DataFrame(iso_rows),
    }
