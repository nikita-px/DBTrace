# DBTrace – Statistical Analysis and Detection of Database Modification

A Streamlit academic prototype for database inspection, exact modification tracking, statistical anomaly screening, comparative machine-learning experiments and audit-chain verification.

## What is included

- Relational e-commerce demonstration database (created on first launch): customers, products, orders, order items and payments.
- Upload a SQLite database (`.db`, `.sqlite`, `.sqlite3`) or import CSV/Excel as a working SQLite table.
- Explore schemas, columns, types, primary keys and records.
- Capture a point-in-time baseline and identify inserted, deleted and updated records, including changed fields and old/new values.
- Four anomaly-detection methods:
  1. **Z-score** – measures distance from a column's mean in standard deviations.
  2. **IQR** – flags values outside quartile-based fences; less affected by extreme values than mean/standard-deviation methods.
  3. **DBSCAN** – groups nearby records and treats points outside dense groups as noise.
  4. **Isolation Forest** – uses random splits; unusual records tend to be isolated sooner.
- Multi-method comparison: Z-score/IQR analyse selected columns individually; DBSCAN/Isolation Forest analyse the selected columns together after scaling.
- Combined review signal: a row is flagged when at least two of the four methods flag it. This is an experimental voting rule, not a proven optimal threshold.
- Controlled experiment with known injected anomalies, per-method confusion matrices, precision, recall, F1-score and accuracy.
- Controlled record edits with actor, reason, timestamp and SHA-256 hash chaining; audit-chain integrity verification.
- CSV exports for changes, anomaly comparisons and experiment results.

## Why these four methods?

They represent different detection ideas rather than four copies of the same calculation. Z-score uses the mean and standard deviation; IQR uses quartiles; DBSCAN uses neighbourhood density; Isolation Forest uses ease of isolation. This allows the study to compare statistical baselines with two multi-attribute machine-learning approaches and to examine when their findings agree or disagree.

## Run locally

1. Install Python 3.10 or newer.
2. Open a terminal in this folder.
3. Create/activate a virtual environment if desired.
4. Install dependencies: `pip install -r requirements.txt`.
5. Start the app: `streamlit run app.py`.

The first launch creates the demonstration database in `workspace/`.

## Suggested demonstration

1. Overview: introduce the database and tables.
2. Database Explorer: inspect the relational tables.
3. Change Detection: capture a baseline for `orders`, using `order_id` as its unique key.
4. Audit Trail: edit a field through DBTrace and provide an actor and reason.
5. Change Detection: rescan and show the exact old/new values.
6. Anomaly Analysis: select `total_amount` and `item_count` (or suitable numeric fields) and compare all four methods.
7. Explain the combined review signal and why methods may disagree.
8. Integrity Verification: verify the SHA-256 audit chain.
9. Experiment Centre: run a controlled comparison and export the measured metrics.

## Research design guidance

A suitable research question is: **How do statistical and machine-learning techniques differ in identifying unusual records associated with database modifications, and does a multi-method review signal improve detection in controlled experiments?**

Use the same prepared test records for all methods. Keep ground-truth labels separate from detector inputs. Include multiple anomaly types (extreme single-column values, unusual combinations of columns, and relational/business-rule inconsistencies), as well as legitimate rare records. Repeat experiments with multiple random seeds and report mean results and variation. Compare precision, recall, F1-score, false-positive rate and execution time. Do not claim that the combined approach is better unless the measured results support that conclusion.

## Important limitations

- A baseline is a point-in-time snapshot and is not automatically refreshed.
- Changes made through DBTrace's editor are attributed in the audit log. External edits can be detected by comparison, but DBTrace cannot infer who made them.
- Statistical outliers and machine-learning anomaly flags are review signals, not proof of malicious or unauthorised activity.
- Z-score and IQR are applied column-wise; DBSCAN and Isolation Forest use selected numeric columns together. Feature selection, scaling and parameter choices affect results.
- DBSCAN may struggle when groups have different densities. Isolation Forest's contamination setting influences how many points it labels as anomalous.
- The combined detector currently uses a simple two-of-four vote. It is a proposed experimental rule, not a validated universal decision threshold.
- A local hash chain is tamper-evident, not immutable. Stronger protection requires access controls, protected backups and external signed checkpoints.
- SQLite uploads are copied to the local workspace; uploaded source files are not edited. CSV/Excel files are imported into SQLite.
- Academic prototype, not a production database-security product.
