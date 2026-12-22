"""Multi-method anomaly screening, timing, overlap analysis, and 2D projection."""

from __future__ import annotations

import time
from typing import Sequence

import numpy as np
import pandas as pd
from sklearn.cluster import DBSCAN
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

METHODS = ["Z-score", "IQR", "DBSCAN", "Isolation Forest"]


def _prepare(df: pd.DataFrame, columns: Sequence[str]) -> tuple[pd.DataFrame, pd.Series]:
    """Coerce selected columns to numeric and impute missing values with column medians."""
    clean = df[list(columns)].apply(pd.to_numeric, errors="coerce")
    valid = clean.notna().any(axis=1)
    clean = clean.loc[valid].copy()
    clean = clean.fillna(clean.median()).replace([np.inf, -np.inf], np.nan)
    clean = clean.fillna(0.0)
    return clean, valid


def _row_explanation(
    row: pd.Series,
    z_df: pd.DataFrame,
    iqr_df: pd.DataFrame,
    z_threshold: float,
) -> str:
    """Build a concise per-row human-readable explanation of why detectors fired."""
    idx = row.name
    reasons: list[str] = []

    if bool(row["Z-score_flag"]) and idx in z_df.index:
        z_row = z_df.loc[idx]
        hits = [f"{col}={val:.2f}σ" for col, val in z_row.items() if val >= z_threshold]
        if hits:
            reasons.append("Z-score (" + ", ".join(hits[:3]) + ")")

    if bool(row["IQR_flag"]) and idx in iqr_df.index:
        iqr_row = iqr_df.loc[idx]
        hits = [str(col) for col, flagged in iqr_row.items() if bool(flagged)]
        if hits:
            reasons.append("IQR fence (" + ", ".join(hits[:3]) + ")")

    if bool(row["DBSCAN_flag"]):
        reasons.append("DBSCAN density noise")

    if bool(row["Isolation Forest_flag"]):
        score = row["Isolation Forest_score"]
        reasons.append(f"Isolation Forest (score={score:.3f})")

    return "; ".join(reasons) if reasons else "Within normal range across all methods"


def analyse_with_timings(
    df: pd.DataFrame,
    columns: Sequence[str],
    z_threshold: float = 2.5,
    iqr_multiplier: float = 1.5,
    contamination: float = 0.05,
    dbscan_eps: float = 0.9,
    dbscan_min_samples: int = 10,
    random_state: int = 42,
) -> tuple[pd.DataFrame, dict[str, float]]:
    """Run all four anomaly detectors and return `(results_df, timings_ms)`."""
    if not columns:
        raise ValueError("Select at least one numeric column.")

    clean, _ = _prepare(df, columns)
    if len(clean) < max(10, int(dbscan_min_samples) + 1):
        raise ValueError(
            "At least 10 usable rows are required; DBSCAN also needs enough rows for min_samples."
        )
    if len(clean.columns) == 0:
        raise ValueError("No usable numeric columns were found.")

    out = pd.DataFrame(index=df.index)
    for name in METHODS:
        out[f"{name}_flag"] = False
        out[f"{name}_score"] = np.nan

    timings_ms: dict[str, float] = {}

    # 1. Z-score (column-wise distance from mean in standard deviations)
    t0 = time.perf_counter()
    means = clean.mean()
    stds = clean.std(ddof=0).replace(0, np.nan)
    z_df = ((clean - means) / stds).abs().replace([np.inf, -np.inf], np.nan).fillna(0.0)
    z_row = z_df.max(axis=1)
    out.loc[clean.index, "Z-score_flag"] = z_row >= float(z_threshold)
    out.loc[clean.index, "Z-score_score"] = z_row
    timings_ms["Z-score"] = (time.perf_counter() - t0) * 1000.0

    # 2. IQR (column-wise quartile fences)
    t0 = time.perf_counter()
    q1 = clean.quantile(0.25)
    q3 = clean.quantile(0.75)
    spread = q3 - q1
    low = q1 - float(iqr_multiplier) * spread
    high = q3 + float(iqr_multiplier) * spread
    iqr_flags = clean.lt(low) | clean.gt(high)
    denom = spread.replace(0, np.nan)
    iqr_score = (
        pd.DataFrame(
            {
                col: np.maximum(
                    (low[col] - clean[col]) / denom[col],
                    (clean[col] - high[col]) / denom[col],
                )
                for col in clean.columns
            },
            index=clean.index,
        )
        .clip(lower=0.0)
        .fillna(0.0)
    )
    out.loc[clean.index, "IQR_flag"] = iqr_flags.any(axis=1)
    out.loc[clean.index, "IQR_score"] = iqr_score.max(axis=1)
    timings_ms["IQR"] = (time.perf_counter() - t0) * 1000.0

    t_scale_start = time.perf_counter()
    scaled = StandardScaler().fit_transform(clean.to_numpy(dtype=float))
    scale_ms = (time.perf_counter() - t_scale_start) * 1000.0

    # 3. DBSCAN (multivariate density clustering)
    t0 = time.perf_counter()
    labels = DBSCAN(
        eps=float(dbscan_eps), min_samples=int(dbscan_min_samples)
    ).fit_predict(scaled)
    db_flag = labels == -1
    out.loc[clean.index, "DBSCAN_flag"] = db_flag
    out.loc[clean.index, "DBSCAN_score"] = db_flag.astype(float)
    timings_ms["DBSCAN"] = scale_ms + (time.perf_counter() - t0) * 1000.0

    # 4. Isolation Forest (multivariate random tree isolation)
    t0 = time.perf_counter()
    iso = IsolationForest(
        contamination=float(contamination),
        random_state=random_state,
        n_estimators=150,
    )
    iso_pred = iso.fit_predict(scaled)
    iso_score = -iso.decision_function(scaled)
    out.loc[clean.index, "Isolation Forest_flag"] = iso_pred == -1
    out.loc[clean.index, "Isolation Forest_score"] = iso_score
    timings_ms["Isolation Forest"] = scale_ms + (time.perf_counter() - t0) * 1000.0

    t_vote = time.perf_counter()
    flag_cols = [f"{m}_flag" for m in METHODS]
    out["votes"] = out[flag_cols].fillna(False).astype(bool).sum(axis=1)
    out["combined_flag"] = out["votes"] >= 2
    out["detection_summary"] = out.apply(
        lambda r: ", ".join(m for m in METHODS if bool(r[f"{m}_flag"]))
        or "No method flagged this row",
        axis=1,
    )
    out["explanation"] = out.apply(
        lambda r: _row_explanation(r, z_df, iqr_flags, float(z_threshold)), axis=1
    )
    vote_ms = (time.perf_counter() - t_vote) * 1000.0
    timings_ms["Combined (2+ votes)"] = sum(timings_ms.values()) + vote_ms
    return out, timings_ms


def analyse(
    df: pd.DataFrame,
    columns: Sequence[str],
    z_threshold: float = 2.5,
    iqr_multiplier: float = 1.5,
    contamination: float = 0.05,
    dbscan_eps: float = 0.9,
    dbscan_min_samples: int = 10,
    random_state: int = 42,
) -> pd.DataFrame:
    """Return per-row flags/scores/explanations for all four methods and majority vote."""
    results, _ = analyse_with_timings(
        df,
        columns,
        z_threshold=z_threshold,
        iqr_multiplier=iqr_multiplier,
        contamination=contamination,
        dbscan_eps=dbscan_eps,
        dbscan_min_samples=dbscan_min_samples,
        random_state=random_state,
    )
    return results


def method_agreement_matrix(results_df: pd.DataFrame) -> pd.DataFrame:
    """Compute pairwise count of rows flagged simultaneously by each pair of methods."""
    matrix = pd.DataFrame(index=METHODS, columns=METHODS, dtype=int)
    for m1 in METHODS:
        f1 = results_df[f"{m1}_flag"].fillna(False).to_numpy(dtype=bool)
        for m2 in METHODS:
            f2 = results_df[f"{m2}_flag"].fillna(False).to_numpy(dtype=bool)
            matrix.loc[m1, m2] = int((f1 & f2).sum())
    return matrix


def pca_projection(
    df: pd.DataFrame, columns: Sequence[str]
) -> tuple[pd.DataFrame, list[float]]:
    """Return a 2D representation (`x`, `y`) for plotting 1, 2, or N numeric columns."""
    clean, _ = _prepare(df, columns)
    if len(clean.columns) == 1:
        col = clean.columns[0]
        proj = pd.DataFrame(
            {"x": np.arange(len(clean)), "y": clean[col].to_numpy()},
            index=clean.index,
        )
        return proj, [1.0, 0.0]

    if len(clean.columns) == 2:
        c1, c2 = clean.columns[0], clean.columns[1]
        proj = pd.DataFrame(
            {"x": clean[c1].to_numpy(), "y": clean[c2].to_numpy()},
            index=clean.index,
        )
        return proj, [1.0, 0.0]

    scaled = StandardScaler().fit_transform(clean.to_numpy(dtype=float))
    pca = PCA(n_components=2, random_state=42)
    coords = pca.fit_transform(scaled)
    proj = pd.DataFrame({"x": coords[:, 0], "y": coords[:, 1]}, index=clean.index)
    return proj, [float(v) for v in pca.explained_variance_ratio_]
