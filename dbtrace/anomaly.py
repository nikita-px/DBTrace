"""Multi-method anomaly screening used by DBTrace.

Z-score and IQR are applied column-wise. DBSCAN and Isolation Forest analyse
all selected numeric columns together after standardisation. Results are
screening signals, not proof of malicious or unauthorised activity.
"""
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import DBSCAN
from sklearn.ensemble import IsolationForest

METHODS = ["Z-score", "IQR", "DBSCAN", "Isolation Forest"]


def _prepare(df, columns):
    clean = df[columns].apply(pd.to_numeric, errors="coerce")
    # Keep rows with at least one value; fill remaining gaps with column medians.
    valid = clean.notna().any(axis=1)
    clean = clean.loc[valid].copy()
    clean = clean.fillna(clean.median()).replace([np.inf, -np.inf], np.nan)
    clean = clean.fillna(0.0)
    return clean, valid


def analyse(df, columns, z_threshold=2.5, iqr_multiplier=1.5,
            contamination=0.05, dbscan_eps=0.9, dbscan_min_samples=10,
            random_state=42):
    """Return per-row flags/scores for four methods and a majority vote.

    The returned dataframe preserves original row indexes. Z-score/IQR flag a
    row when any selected column crosses its threshold. DBSCAN and Isolation
    Forest use the selected columns together after standard scaling.
    """
    if not columns:
        raise ValueError("Select at least one numeric column.")
    clean, valid = _prepare(df, columns)
    if len(clean) < max(10, dbscan_min_samples + 1):
        raise ValueError("At least 10 usable rows are recommended; DBSCAN also needs enough rows for min_samples.")
    if len(clean.columns) == 0:
        raise ValueError("No usable numeric columns were found.")

    out = pd.DataFrame(index=df.index)
    for name in METHODS:
        out[f"{name}_flag"] = False
        out[f"{name}_score"] = np.nan

    # Z-score: distance from each column's mean in standard deviations.
    means, stds = clean.mean(), clean.std(ddof=0).replace(0, np.nan)
    z = ((clean - means) / stds).abs().replace([np.inf, -np.inf], np.nan).fillna(0)
    z_row = z.max(axis=1)
    out.loc[clean.index, "Z-score_flag"] = z_row >= float(z_threshold)
    out.loc[clean.index, "Z-score_score"] = z_row

    # IQR: outside Q1 - 1.5*IQR or Q3 + 1.5*IQR for any selected column.
    q1, q3 = clean.quantile(.25), clean.quantile(.75)
    spread = q3 - q1
    low, high = q1 - iqr_multiplier * spread, q3 + iqr_multiplier * spread
    iqr_flags = (clean.lt(low) | clean.gt(high))
    # A scaled distance beyond the nearest fence, for inspection only.
    denom = spread.replace(0, np.nan)
    iqr_score = pd.DataFrame({c: np.maximum((low[c]-clean[c])/denom[c], (clean[c]-high[c])/denom[c]) for c in clean.columns}).clip(lower=0).fillna(0)
    out.loc[clean.index, "IQR_flag"] = iqr_flags.any(axis=1)
    out.loc[clean.index, "IQR_score"] = iqr_score.max(axis=1)

    scaled = StandardScaler().fit_transform(clean.to_numpy(dtype=float))
    # DBSCAN marks density-noise observations with label -1.
    labels = DBSCAN(eps=float(dbscan_eps), min_samples=int(dbscan_min_samples)).fit_predict(scaled)
    db_flag = labels == -1
    out.loc[clean.index, "DBSCAN_flag"] = db_flag
    out.loc[clean.index, "DBSCAN_score"] = db_flag.astype(float)

    # Isolation Forest returns -1 for anomalies. Score is oriented so larger
    # values are more anomalous (negative decision_function).
    iso = IsolationForest(contamination=float(contamination), random_state=random_state, n_estimators=150)
    iso_pred = iso.fit_predict(scaled)
    iso_score = -iso.decision_function(scaled)
    out.loc[clean.index, "Isolation Forest_flag"] = iso_pred == -1
    out.loc[clean.index, "Isolation Forest_score"] = iso_score

    flag_cols = [f"{m}_flag" for m in METHODS]
    out["votes"] = out[flag_cols].fillna(False).astype(bool).sum(axis=1)
    out["combined_flag"] = out["votes"] >= 2
    out["detection_summary"] = out.apply(
        lambda r: ", ".join(m for m in METHODS if bool(r[f"{m}_flag"])) or "No method flagged this row", axis=1
    )
    return out
