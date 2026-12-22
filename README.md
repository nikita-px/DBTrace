# DBTrace – Statistical Analysis and Detection of Database Modification

A Streamlit academic prototype and headless CLI for relational database inspection, custom visual exploration, exact modification tracking, multi-method statistical & machine-learning anomaly screening, relational consistency verification, comparative multi-seed experiments, and SHA-256 audit-chain verification.

## Architecture

```mermaid
flowchart LR
    A[SQLite / CSV / Excel Source] --> B[Database Explorer & Read-Only SQL]
    B --> G2[Graph Builder & Theme Engine]
    B --> C[Baseline Change Detection\nINSERT / UPDATE / DELETE]
    B --> D[Anomaly Screening\nZ-score · IQR · DBSCAN · Isolation Forest]
    B --> E[Relational & Business-Rule Checks\nPRAGMA foreign_key_check + Cross-Table Rules]
    F[Controlled Editor] --> G[SHA-256 Hash-Chained Audit Log]
    G --> H[Integrity Verification & Tamper Demo]
    C --> D
    D --> I[Multi-Seed Experiment Centre & Sensitivity Sweep]
```

## What is included

- **Relational e-commerce demonstration database** (created on first launch): `customers`, `products`, `orders`, `order_items`, `payments`, plus an `order_summary` analytical SQLite view exposing `total_amount` and `item_count`, and a one-click reset control.
- **Bring your own data:** upload a SQLite database (`.db`, `.sqlite`, `.sqlite3`) or import CSV/Excel as a working SQLite table with automatic column sanitisation.
- **Read-Only SQL Console:** safely run `SELECT`, `WITH`, `PRAGMA`, or `EXPLAIN` queries via SQLite read-only mode, with investigative query presets.
- **Interactive Graph Builder & Theme Switcher:** draw `Scatter`, `Bar`, `Line`, `Histogram`, `Box Plot`, and `Correlation Heatmap` graphs on any table/view, switch across four live UI/chart themes (`Midnight Navy`, `Emerald Slate`, `High-Contrast Carbon`, `Clean Light`), and export figures as PNG.
- **Exact baseline diffing & external edit simulator:** capture a point-in-time snapshot, simulate unlogged external SQL modifications for live demos, and detect inserted, deleted, and updated records with summary charts.
- **Four complementary anomaly-detection methods:**
  1. **Z-score** – column-wise distance from the mean in standard deviations.
  2. **IQR** – quartile-based fences; less affected by extreme values.
  3. **DBSCAN** – density-based clustering in scaled multi-column space.
  4. **Isolation Forest** – random tree splits to isolate unusual points.
- **Visual analytics & explainability:** detector count comparisons, pairwise method agreement heatmap, 2D/PCA scatter plot with baseline-change overlay, and per-row explanations.
- **Relational & business-rule integrity checks:** `PRAGMA foreign_key_check` plus cross-table consistency verification (order totals vs. payments, returned/cancelled order payment states, and line-item arithmetic).
- **Controlled edits & SHA-256 audit chain:** record edits with actor, reason, timestamp, and chained hashes, plus a non-destructive tamper-detection simulator.
- **Multi-seed Experiment Centre & sensitivity sweeps:** compare all four methods and voting rules (`1+`, `2+`, `3+`, `4/4` votes) across repeated random seeds with mean ± std Precision, Recall, F1-score, FPR, Accuracy, runtime (ms), per-anomaly-type breakdown, and Z-score / Isolation Forest threshold sensitivity curves.
- **Consolidated Reports & Headless CLI:** export combined Markdown/HTML forensic reports alongside CSV/JSON exports, or run headless checks via `python -m dbtrace`.

## Project structure

```text
DBTrace_Professional/
├── app.py                     # Streamlit multi-page application
├── requirements.txt           # Runtime Python dependencies
├── README.md                  # Project overview and usage
├── RESEARCH_GUIDE.md          # Methodology & experimental design guide
├── data/                      # Optional user dataset directory
├── dbtrace/
│   ├── __init__.py
│   ├── __main__.py            # Headless CLI (summary, verify, experiment, report)
│   ├── anomaly.py             # 4-method screening, timings, overlap matrix, PCA
│   ├── charts.py              # Theme-aware Matplotlib charts & custom graph builder
│   ├── core.py                # SQLite inspection, read-only SQL, diffing, audit, reports
│   ├── demo_data.py           # Relational demo schema + order_summary view
│   └── experiments.py         # Multi-seed benchmark & threshold sensitivity sweeps
├── tests/
│   └── test_dbtrace.py        # Pytest suite covering core, charts, CLI, and experiments
└── .github/workflows/ci.yml   # GitHub Actions CI workflow
```

## Run locally

1. Install Python 3.10 or newer.
2. Open a terminal in this folder.
3. Install dependencies: `pip install -r requirements.txt`.
4. Start the web dashboard:
   ```bash
   streamlit run app.py
   ```
5. Or run headless CLI commands:
   ```bash
   python -m dbtrace summary
   python -m dbtrace verify
   python -m dbtrace experiment --n 1000 --pct 5 --seeds 5
   python -m dbtrace report --out dbtrace_report.html
   ```
6. Run the automated test suite:
   ```bash
   pip install pytest
   pytest -v
   ```

## Important limitations

- A baseline is a point-in-time snapshot and is not automatically refreshed.
- Changes made through DBTrace's editor are attributed in the audit log. External edits can be detected by comparison, but DBTrace cannot infer who made them.
- Statistical outliers and machine-learning anomaly flags are review signals, not proof of malicious or unauthorised activity.
- The combined detector uses configurable voting rules (`1+`, `2+`, `3+`, `4/4` votes) as experimental heuristics, not validated universal thresholds.
- A local hash chain is tamper-evident, not immutable. Stronger protection requires access controls, protected backups, and external signed checkpoints.
- Academic prototype, not a production database-security product.
