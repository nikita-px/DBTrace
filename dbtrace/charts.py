"""Theme-aware Matplotlib visualisations and custom graph builder for DBTrace."""

from __future__ import annotations

import io
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

THEMES: dict[str, dict[str, Any]] = {
    "Midnight Navy": {
        "app_bg": "#0b1220",
        "sidebar_bg": "#101a2b",
        "panel_bg": "#142238",
        "border": "#29405d",
        "text": "#e5edf7",
        "muted": "#bdd0e2",
        "accent": "#75ded1",
        "button_border": "#2d8f9d",
        "hero_bg": "linear-gradient(120deg,#14253c,#12333e)",
        "hero_border": "#245064",
        "grid": "#263b59",
        "cmap": "YlGnBu",
        "is_light": False,
        "palette": ["#4ea8de", "#a78bfa", "#f4b942", "#75ded1", "#ff6b6b"],
    },
    "Emerald Slate": {
        "app_bg": "#091513",
        "sidebar_bg": "#0d1f1c",
        "panel_bg": "#122925",
        "border": "#244e46",
        "text": "#e7f6f2",
        "muted": "#b2d8cf",
        "accent": "#34d399",
        "button_border": "#10b981",
        "hero_bg": "linear-gradient(120deg,#102a25,#153b32)",
        "hero_border": "#1f6152",
        "grid": "#224a42",
        "cmap": "viridis",
        "is_light": False,
        "palette": ["#34d399", "#38bdf8", "#fbbf24", "#a78bfa", "#fb7185"],
    },
    "High-Contrast Carbon": {
        "app_bg": "#09090b",
        "sidebar_bg": "#121217",
        "panel_bg": "#18181f",
        "border": "#323242",
        "text": "#fafafa",
        "muted": "#cbd5e1",
        "accent": "#38bdf8",
        "button_border": "#0ea5e9",
        "hero_bg": "linear-gradient(120deg,#181822,#1a2638)",
        "hero_border": "#334155",
        "grid": "#2e2e3d",
        "cmap": "plasma",
        "is_light": False,
        "palette": ["#38bdf8", "#c084fc", "#facc15", "#4ade80", "#f87171"],
    },
    "Clean Light": {
        "app_bg": "#f5f7fb",
        "sidebar_bg": "#eaf0f7",
        "panel_bg": "#ffffff",
        "border": "#cbd5e1",
        "text": "#0f172a",
        "muted": "#475569",
        "accent": "#0f766e",
        "button_border": "#0d9488",
        "hero_bg": "linear-gradient(120deg,#e0f2fe,#ccfbf1)",
        "hero_border": "#99f6e4",
        "grid": "#cbd5e1",
        "cmap": "Blues",
        "is_light": True,
        "palette": ["#2563eb", "#7c3aed", "#d97706", "#0d9488", "#dc2626"],
    },
}


def get_theme(theme_name: str = "Midnight Navy") -> dict[str, Any]:
    """Return theme styling tokens by name, falling back to Midnight Navy."""
    return THEMES.get(theme_name, THEMES["Midnight Navy"])


def figure_to_png_bytes(fig: plt.Figure) -> bytes:
    """Render a Matplotlib figure to PNG bytes for download buttons."""
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=160, bbox_inches="tight", facecolor=fig.get_facecolor())
    buf.seek(0)
    return buf.getvalue()


def _style_ax(ax: plt.Axes, fig: plt.Figure, theme_name: str = "Midnight Navy") -> dict[str, Any]:
    t = get_theme(theme_name)
    fig.patch.set_facecolor(t["app_bg"])
    ax.set_facecolor(t["panel_bg"])
    ax.tick_params(colors=t["text"], labelsize=9)
    ax.xaxis.label.set_color(t["text"])
    ax.yaxis.label.set_color(t["text"])
    ax.title.set_color(t["text"])
    for spine in ax.spines.values():
        spine.set_color(t["grid"])
    ax.grid(True, color=t["grid"], linestyle="--", linewidth=0.6, alpha=0.55)
    return t


def plot_change_summary(
    changes: pd.DataFrame, theme_name: str = "Midnight Navy"
) -> plt.Figure:
    """Plot counts of INSERTED, UPDATED, and DELETED records."""
    counts = changes["change_type"].value_counts().reindex(
        ["INSERTED", "UPDATED", "DELETED"], fill_value=0
    )
    fig, ax = plt.subplots(figsize=(6.2, 3.2))
    t = _style_ax(ax, fig, theme_name)
    colors = [t["palette"][3], t["palette"][2], t["palette"][4]]
    bars = ax.bar(counts.index, counts.values, color=colors, width=0.52, edgecolor=t["app_bg"])
    for bar, val in zip(bars, counts.values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + max(counts.max() * 0.03, 0.1),
            f"{int(val):,}",
            ha="center",
            va="bottom",
            color=t["text"],
            fontsize=9,
        )
    ax.set_title("Detected Record Modifications by Type", fontsize=11, pad=10)
    ax.set_ylabel("Row / Field Events")
    ax.set_ylim(0, max(int(counts.max()) * 1.2, 1))
    fig.tight_layout()
    return fig


def plot_method_counts(
    result: pd.DataFrame, methods: list[str], theme_name: str = "Midnight Navy"
) -> plt.Figure:
    """Plot number of flagged rows per method and for the combined 2+ rule."""
    labels = list(methods) + ["Combined (2+)"]
    values = [int(result[f"{m}_flag"].fillna(False).sum()) for m in methods] + [
        int(result["combined_flag"].fillna(False).sum())
    ]

    fig, ax = plt.subplots(figsize=(6.5, 3.5))
    t = _style_ax(ax, fig, theme_name)
    bars = ax.bar(labels, values, color=t["palette"], width=0.56)
    for bar, val in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + max(max(values) * 0.025, 0.2),
            f"{val:,}",
            ha="center",
            va="bottom",
            color=t["text"],
            fontsize=9,
        )
    ax.set_title("Flagged Records by Detector", fontsize=11, pad=10)
    ax.set_ylabel("Flagged Rows")
    ax.set_ylim(0, max(max(values) * 1.18, 1))
    plt.setp(ax.get_xticklabels(), rotation=15, ha="right")
    fig.tight_layout()
    return fig


def plot_agreement_heatmap(
    agreement: pd.DataFrame, theme_name: str = "Midnight Navy"
) -> plt.Figure:
    """Plot pairwise overlap heatmap across the four anomaly detectors."""
    fig, ax = plt.subplots(figsize=(5.5, 3.8))
    t = _style_ax(ax, fig, theme_name)
    ax.grid(False)

    data = agreement.to_numpy(dtype=float)
    im = ax.imshow(data, cmap=t["cmap"])
    ax.set_xticks(np.arange(len(agreement.columns)))
    ax.set_yticks(np.arange(len(agreement.index)))
    ax.set_xticklabels(agreement.columns, rotation=20, ha="right", fontsize=8.5)
    ax.set_yticklabels(agreement.index, fontsize=8.5)

    threshold = data.max() * 0.55 if data.size else 0.0
    for i in range(data.shape[0]):
        for j in range(data.shape[1]):
            val = int(data[i, j])
            if t["is_light"]:
                txt_color = "#ffffff" if data[i, j] > threshold else t["text"]
            else:
                txt_color = "#0b1220" if data[i, j] > threshold else t["text"]
            ax.text(
                j, i, f"{val:,}", ha="center", va="center",
                color=txt_color, fontsize=9, fontweight="bold",
            )

    ax.set_title("Pairwise Detector Agreement (Co-flagged Rows)", fontsize=10.5, pad=10)
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.ax.tick_params(colors=t["text"], labelsize=8)
    fig.tight_layout()
    return fig


def plot_anomaly_scatter(
    proj: pd.DataFrame,
    result: pd.DataFrame,
    x_label: str,
    y_label: str,
    theme_name: str = "Midnight Navy",
) -> plt.Figure:
    """Scatter plot showing normal, single-vote, combined, and changed+anomalous points."""
    fig, ax = plt.subplots(figsize=(8.0, 4.4))
    t = _style_ax(ax, fig, theme_name)
    blue, _, amber, teal, coral = t["palette"]

    aligned = proj.join(
        result[["votes", "combined_flag", "changed_and_anomalous"]], how="inner"
    )
    if len(aligned) > 6000:
        normal_pts = aligned[aligned["votes"] == 0].sample(4000, random_state=42)
        flagged_pts = aligned[aligned["votes"] > 0]
        aligned = pd.concat([normal_pts, flagged_pts])

    normal = aligned[aligned["votes"] == 0]
    single = aligned[aligned["votes"] == 1]
    combined = aligned[(aligned["combined_flag"]) & (~aligned["changed_and_anomalous"])]
    changed = aligned[aligned["changed_and_anomalous"]]

    if len(normal):
        ax.scatter(normal["x"], normal["y"], s=14, alpha=0.45, color=blue, label="Normal (0 votes)")
    if len(single):
        ax.scatter(single["x"], single["y"], s=24, alpha=0.75, color=amber, label=f"1 vote ({len(single)})")
    if len(combined):
        ax.scatter(combined["x"], combined["y"], s=36, alpha=0.9, color=coral, label=f"Combined 2+ ({len(combined)})")
    if len(changed):
        ax.scatter(
            changed["x"],
            changed["y"],
            s=85,
            facecolors="none",
            edgecolors=teal,
            linewidths=1.8,
            marker="D",
            label=f"Changed & Anomalous ({len(changed)})",
        )

    ax.set_xlabel(x_label)
    ax.set_ylabel(y_label)
    ax.set_title("Anomaly Distribution & Baseline Modification Overlay", fontsize=11, pad=10)
    leg = ax.legend(facecolor=t["panel_bg"], edgecolor=t["grid"], labelcolor=t["text"], fontsize=8.5)
    for text in leg.get_texts():
        text.set_color(t["text"])
    fig.tight_layout()
    return fig


def plot_experiment_metrics(
    summary: pd.DataFrame, theme_name: str = "Midnight Navy"
) -> plt.Figure:
    """Plot Precision, Recall, F1-score, and FPR across evaluated methods."""
    methods = summary["method"].tolist()
    x = np.arange(len(methods))
    width = 0.2

    fig, ax = plt.subplots(figsize=(9.5, 4.2))
    t = _style_ax(ax, fig, theme_name)
    blue, _, amber, teal, coral = t["palette"]

    metrics = [
        ("Precision", blue),
        ("Recall", teal),
        ("F1-score", amber),
        ("FPR", coral),
    ]

    for offset_idx, (metric, color) in enumerate(metrics):
        means = summary[f"{metric} (mean)"].to_numpy(dtype=float)
        stds = summary[f"{metric} (std)"].to_numpy(dtype=float)
        pos = x + (offset_idx - 1.5) * width
        show_err = np.any(stds > 0)
        ax.bar(
            pos,
            means,
            width=width,
            color=color,
            label=metric,
            yerr=stds if show_err else None,
            capsize=3 if show_err else 0,
            error_kw={"ecolor": t["text"], "elinewidth": 0.9},
        )

    ax.set_xticks(x)
    ax.set_xticklabels(methods, rotation=18, ha="right", fontsize=8.5)
    ax.set_ylim(0.0, 1.12)
    ax.set_ylabel("Score")
    ax.set_title("Comparative Evaluation Across Methods & Voting Thresholds", fontsize=11, pad=10)
    leg = ax.legend(facecolor=t["panel_bg"], edgecolor=t["grid"], labelcolor=t["text"], ncol=4, fontsize=8.5)
    for text in leg.get_texts():
        text.set_color(t["text"])
    fig.tight_layout()
    return fig


def plot_experiment_runtime(
    summary: pd.DataFrame, theme_name: str = "Midnight Navy"
) -> plt.Figure:
    """Plot average execution time (ms) per method."""
    fig, ax = plt.subplots(figsize=(7.5, 3.0))
    t = _style_ax(ax, fig, theme_name)

    methods = summary["method"].tolist()
    runtimes = summary["Runtime (ms) (mean)"].to_numpy(dtype=float)
    bars = ax.barh(methods[::-1], runtimes[::-1], color=t["accent"], height=0.55)
    max_rt = max(float(runtimes.max()), 0.1)
    for bar, val in zip(bars, runtimes[::-1]):
        ax.text(
            bar.get_width() + max_rt * 0.02,
            bar.get_y() + bar.get_height() / 2,
            f"{val:.2f} ms",
            va="center",
            color=t["text"],
            fontsize=8.5,
        )
    ax.set_xlim(0, max_rt * 1.22)
    ax.set_xlabel("Mean Runtime (ms)")
    ax.set_title("Detector Execution Time Comparison", fontsize=10.5, pad=8)
    fig.tight_layout()
    return fig


def plot_sensitivity_sweep(
    sweep_df: pd.DataFrame,
    param_col: str,
    title: str,
    theme_name: str = "Midnight Navy",
) -> plt.Figure:
    """Plot Precision, Recall, and F1-score curves across a swept parameter."""
    fig, ax = plt.subplots(figsize=(6.8, 3.6))
    t = _style_ax(ax, fig, theme_name)
    blue, _, amber, teal, _ = t["palette"]

    for metric, color, marker in [
        ("Precision", blue, "o"),
        ("Recall", teal, "s"),
        ("F1-score", amber, "^"),
    ]:
        ax.plot(
            sweep_df[param_col],
            sweep_df[metric],
            color=color,
            marker=marker,
            linewidth=2.0,
            markersize=5.5,
            label=metric,
        )

    ax.set_ylim(-0.02, 1.05)
    ax.set_xlabel(param_col)
    ax.set_ylabel("Score")
    ax.set_title(title, fontsize=10.5, pad=10)
    leg = ax.legend(facecolor=t["panel_bg"], edgecolor=t["grid"], labelcolor=t["text"], fontsize=8.5)
    for text in leg.get_texts():
        text.set_color(t["text"])
    fig.tight_layout()
    return fig


def plot_custom_graph(
    df: pd.DataFrame,
    chart_type: str,
    x_col: str | None = None,
    y_col: str | None = None,
    color_col: str | None = None,
    bins: int = 25,
    agg_func: str = "mean",
    title: str | None = None,
    theme_name: str = "Midnight Navy",
) -> plt.Figure:
    """Render an exploratory graph (`Bar`, `Line`, `Scatter`, `Histogram`, `Box Plot`, `Correlation Heatmap`)."""
    fig, ax = plt.subplots(figsize=(8.6, 4.6))
    t = _style_ax(ax, fig, theme_name)
    palette = t["palette"]

    if chart_type == "Correlation Heatmap":
        num_df = df.select_dtypes(include=[np.number])
        if num_df.shape[1] < 2:
            raise ValueError("At least two numeric columns are required for a correlation heatmap.")
        corr = num_df.corr().fillna(0.0)
        ax.grid(False)
        im = ax.imshow(corr.to_numpy(dtype=float), cmap="coolwarm", vmin=-1.0, vmax=1.0)
        ax.set_xticks(np.arange(len(corr.columns)))
        ax.set_yticks(np.arange(len(corr.index)))
        ax.set_xticklabels(corr.columns, rotation=25, ha="right", fontsize=8.5)
        ax.set_yticklabels(corr.index, fontsize=8.5)
        for i in range(len(corr.index)):
            for j in range(len(corr.columns)):
                val = corr.iloc[i, j]
                txt_col = "#0f172a" if abs(val) < 0.5 else "#ffffff"
                ax.text(j, i, f"{val:.2f}", ha="center", va="center", color=txt_col, fontsize=8)
        cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
        cbar.ax.tick_params(colors=t["text"], labelsize=8)
        ax.set_title(title or "Numeric Correlation Heatmap", fontsize=11, pad=10)
        fig.tight_layout()
        return fig

    if not x_col or x_col not in df.columns:
        raise ValueError("Select a valid X-axis column.")

    if chart_type == "Histogram":
        series = pd.to_numeric(df[x_col], errors="coerce").dropna()
        if series.empty:
            raise ValueError(f"Column '{x_col}' has no numeric values for a histogram.")
        ax.hist(series, bins=int(bins), color=palette[0], edgecolor=t["app_bg"], alpha=0.88)
        ax.set_xlabel(x_col)
        ax.set_ylabel("Frequency")
        ax.set_title(title or f"Distribution of {x_col}", fontsize=11, pad=10)

    elif chart_type == "Bar":
        if y_col and y_col != "(Count)" and y_col in df.columns:
            work = df[[x_col, y_col]].copy()
            work[y_col] = pd.to_numeric(work[y_col], errors="coerce")
            work = work.dropna()
            grouped = getattr(work.groupby(x_col)[y_col], agg_func)().sort_values(ascending=False).head(20)
            ax.bar(grouped.index.astype(str), grouped.values, color=palette[0], width=0.58)
            ax.set_ylabel(f"{agg_func.title()} of {y_col}")
            ax.set_title(title or f"{agg_func.title()} {y_col} by {x_col}", fontsize=11, pad=10)
        else:
            counts = df[x_col].astype(str).value_counts().head(20)
            ax.bar(counts.index, counts.values, color=palette[3], width=0.58)
            ax.set_ylabel("Record Count")
            ax.set_title(title or f"Top Categories in {x_col}", fontsize=11, pad=10)
        ax.set_xlabel(x_col)
        plt.setp(ax.get_xticklabels(), rotation=25, ha="right", fontsize=8.5)

    elif chart_type == "Line":
        if not y_col or y_col not in df.columns:
            raise ValueError("Select a numeric Y-axis column for a Line chart.")
        work = df[[x_col, y_col] + ([color_col] if color_col and color_col != "(None)" else [])].copy()
        work[y_col] = pd.to_numeric(work[y_col], errors="coerce")
        work = work.dropna(subset=[x_col, y_col]).sort_values(x_col)
        if len(work) > 2000:
            work = work.iloc[:: max(1, len(work) // 2000)]

        if color_col and color_col != "(None)" and color_col in work.columns:
            for idx, (grp, sub) in enumerate(work.groupby(color_col)):
                if idx >= 6:
                    break
                ax.plot(
                    sub[x_col],
                    sub[y_col],
                    color=palette[idx % len(palette)],
                    linewidth=1.8,
                    label=str(grp),
                )
            leg = ax.legend(facecolor=t["panel_bg"], edgecolor=t["grid"], labelcolor=t["text"], fontsize=8)
            for text in leg.get_texts():
                text.set_color(t["text"])
        else:
            ax.plot(work[x_col], work[y_col], color=palette[0], linewidth=2.0)

        ax.set_xlabel(x_col)
        ax.set_ylabel(y_col)
        ax.set_title(title or f"{y_col} over {x_col}", fontsize=11, pad=10)
        plt.setp(ax.get_xticklabels(), rotation=20, ha="right", fontsize=8.5)

    elif chart_type == "Scatter":
        if not y_col or y_col not in df.columns:
            raise ValueError("Select a numeric Y-axis column for a Scatter plot.")
        cols = [x_col, y_col] + ([color_col] if color_col and color_col != "(None)" else [])
        work = df[cols].copy()
        work[x_col] = pd.to_numeric(work[x_col], errors="coerce")
        work[y_col] = pd.to_numeric(work[y_col], errors="coerce")
        work = work.dropna(subset=[x_col, y_col])
        if len(work) > 4000:
            work = work.sample(4000, random_state=42)

        if color_col and color_col != "(None)" and color_col in work.columns:
            if pd.api.types.is_numeric_dtype(work[color_col]):
                sc = ax.scatter(
                    work[x_col], work[y_col], c=work[color_col], cmap=t["cmap"], s=22, alpha=0.75
                )
                cbar = fig.colorbar(sc, ax=ax, fraction=0.046, pad=0.04)
                cbar.set_label(color_col, color=t["text"])
                cbar.ax.tick_params(colors=t["text"], labelsize=8)
            else:
                for idx, (grp, sub) in enumerate(work.groupby(work[color_col].astype(str))):
                    if idx >= 8:
                        break
                    ax.scatter(
                        sub[x_col], sub[y_col], s=22, alpha=0.75,
                        color=palette[idx % len(palette)], label=str(grp),
                    )
                leg = ax.legend(facecolor=t["panel_bg"], edgecolor=t["grid"], labelcolor=t["text"], fontsize=8)
                for text in leg.get_texts():
                    text.set_color(t["text"])
        else:
            ax.scatter(work[x_col], work[y_col], s=22, alpha=0.72, color=palette[0])

        ax.set_xlabel(x_col)
        ax.set_ylabel(y_col)
        ax.set_title(title or f"{y_col} vs {x_col}", fontsize=11, pad=10)

    elif chart_type == "Box Plot":
        if y_col and y_col != "(None)" and y_col in df.columns:
            work = df[[x_col, y_col]].copy()
            work[y_col] = pd.to_numeric(work[y_col], errors="coerce")
            work = work.dropna()
            top_cats = work[x_col].astype(str).value_counts().head(10).index.tolist()
            groups = [work.loc[work[x_col].astype(str) == cat, y_col].to_numpy() for cat in top_cats]
            bp = ax.boxplot(groups, patch_artist=True)
            ax.set_xticklabels(top_cats)
            for idx, box in enumerate(bp["boxes"]):
                box.set_facecolor(palette[idx % len(palette)])
                box.set_alpha(0.7)
            for elem in ("whiskers", "caps", "medians"):
                for item in bp[elem]:
                    item.set_color(t["text"])
            ax.set_xlabel(x_col)
            ax.set_ylabel(y_col)
            ax.set_title(title or f"{y_col} Distribution by {x_col}", fontsize=11, pad=10)
            plt.setp(ax.get_xticklabels(), rotation=20, ha="right", fontsize=8.5)
        else:
            series = pd.to_numeric(df[x_col], errors="coerce").dropna()
            bp = ax.boxplot([series.to_numpy()], patch_artist=True)
            ax.set_xticklabels([x_col])
            bp["boxes"][0].set_facecolor(palette[0])
            for elem in ("whiskers", "caps", "medians"):
                for item in bp[elem]:
                    item.set_color(t["text"])
            ax.set_title(title or f"Box Plot of {x_col}", fontsize=11, pad=10)
    else:
        raise ValueError(f"Unsupported chart type: {chart_type}")

    fig.tight_layout()
    return fig
