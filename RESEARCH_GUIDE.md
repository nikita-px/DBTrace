# DBTrace research guide (plain-language companion)

## Final project title

**DBTrace – Statistical Analysis and Detection of Database Modification**

Keep this title exactly as finalised. The research methods below are the methodology under that title, not a replacement title.

## The central idea

DBTrace answers two related but different questions:

1. **Did the database record change?** Baseline comparison identifies inserted, deleted and updated records and shows old and new values.
2. **Does the record look unusual?** Four anomaly-detection methods screen numerical patterns. A statistical or machine-learning alert is not proof that a person acted without permission.

The SHA-256 audit chain checks whether recorded audit events still match their hash links. It is tamper-evident, not an absolute guarantee that nobody can alter the log.

## Why these four methods?

| Method | Simple explanation | Why it belongs in the comparison | Main limitation |
|---|---|---|---|
| Z-score | How many standard deviations is a value from its average? | A familiar statistical baseline for unusually high or low numerical values. | Mean and standard deviation can be distorted by extreme values; normality matters. |
| IQR | Is a value outside the range around the middle half of observations? | A quartile-based statistical baseline that is less sensitive to extreme values. | May flag legitimate rare values; separate columns are screened independently. |
| DBSCAN | Does a record sit outside dense groups of similar records? | Adds density-based, multi-column pattern detection without choosing a cluster count. | Sensitive to feature scaling and eps/min_samples; varying densities can be difficult. |
| Isolation Forest | Can a record be separated from the rest using relatively few random splits? | Adds a dedicated, multi-column anomaly detector based on isolation rather than distance from an average or density. | Results depend on contamination and model settings; legitimate rare records can be flagged. |

These four were chosen because they represent four different detection ideas: distribution distance, quartile spread, neighbourhood density and random isolation. The comparison is meaningful because the approaches can detect different patterns and can disagree. The choice does not guarantee that one method or the combined rule will perform best.

## What the combined signal means

The prototype marks a record as a combined anomaly when at least two of the four methods flag it. This two-of-four rule is an initial, understandable research rule. Test it against alternatives (for example, one-of-four, three-of-four) before claiming it is optimal. The app also shows whether a row changed since a compatible saved baseline and whether it is both changed and flagged by the combined rule.

## Suggested research question

How do statistical and machine-learning techniques differ in identifying unusual numerical records in a database, and does combining their outputs with baseline modification context improve the usefulness of DBTrace alerts in controlled experiments?

## Objectives

1. Detect inserted, deleted and updated records by comparing a current table with a saved baseline.
2. Apply and compare Z-score, IQR, DBSCAN and Isolation Forest.
3. Study cases where the four methods agree or disagree.
4. Examine whether combining detector votes with baseline-change context makes alerts more informative.
5. Measure precision, recall, F1-score, accuracy, false-positive rate and execution time.
6. Verify the integrity of DBTrace's recorded audit-event chain.

## Controlled experiment plan

1. Prepare a clean dataset and retain a separate ground-truth label for each record (normal or deliberately modified/anomalous).
2. Create more than one anomaly type: extreme amount, unusual quantity, unusual amount/quantity combination, and business-rule inconsistency.
3. Include legitimate but rare records so that the evaluation measures false alarms as well as detection.
4. Keep ground-truth labels out of the detector input. Give each method the same selected feature columns where applicable.
5. Run all four methods on the same test records. Z-score and IQR work column-by-column; DBSCAN and Isolation Forest work on selected columns together after standardisation.
6. Repeat with multiple random seeds and, where possible, a real or independently prepared dataset. Do not rely on one synthetic run.
7. Compare precision, recall, F1-score, accuracy, false-positive rate and execution time. Report the data size, anomaly rate and all algorithm settings.
8. Compare individual methods with the two-of-four combined rule. Only say the combined rule improves results if the measured results support that statement.

## Hypotheses to test

- H1: Baseline comparison identifies the inserted, deleted and updated records deliberately introduced into the test database.
- H2: The four anomaly-detection methods produce different detection results across anomaly types.
- H3: The combined two-of-four rule has different precision/recall trade-offs from individual methods; whether it improves overall performance must be determined experimentally.
- H4: Detection runtime changes as the number of records and selected features increase.

## Explain the evaluation metrics

- **True positive (TP):** an injected anomaly correctly flagged.
- **False positive (FP):** a normal record incorrectly flagged.
- **True negative (TN):** a normal record correctly left unflagged.
- **False negative (FN):** an injected anomaly that the method missed.
- **Precision:** among flagged records, how many were truly anomalies?
- **Recall:** among true anomalies, how many did the method find?
- **F1-score:** a combined measure balancing precision and recall.
- **Accuracy:** the fraction of all records classified correctly. It can be misleading when anomalies are rare, so report precision, recall and F1 as well.

## Important academic honesty note

The project implements established methods. The potential contribution is the DBTrace workflow that brings exact baseline change tracking, audit-chain verification, four contrasting anomaly perspectives, a simple combined review signal and change-context reporting into one explainable prototype, then evaluates it experimentally. Do not claim that the algorithms themselves are new. Before claiming research novelty, review related academic work and identify precisely what existing systems do not cover. No sample percentages or expected winning method in the interface should be presented as measured research results.
