"""Automated unit and integration tests for DBTrace."""

from __future__ import annotations

import io
import sqlite3

import numpy as np
import pandas as pd
import pytest

from dbtrace.anomaly import analyse_with_timings, method_agreement_matrix, pca_projection
from dbtrace.core import (
    build_forensic_report,
    check_relational_integrity,
    compare,
    import_file,
    init_meta,
    list_baselines,
    list_tables,
    object_type,
    read_table,
    row_count,
    run_readonly_sql,
    simulate_external_modification,
    simulate_tamper_demo,
    snapshot,
    update_record,
    verify,
    verify_detailed,
)
from dbtrace.demo_data import create_demo_database
from dbtrace.experiments import (
    generate_synthetic_dataset,
    inject_table_anomalies,
    run_comparative_experiment,
    run_sensitivity_sweep,
)


def test_demo_database_and_order_summary_view(tmp_path):
    db = tmp_path / "demo.sqlite"
    counts = create_demo_database(db, orders=60, seed=42)
    assert counts["orders"] == 60
    assert row_count(db, "orders") == 60

    tables = list_tables(db, include_views=False)
    assert {"customers", "products", "orders", "order_items", "payments"}.issubset(tables)
    assert "order_summary" not in tables

    all_objs = list_tables(db, include_views=True)
    assert "order_summary" in all_objs
    assert object_type(db, "order_summary") == "view"

    summary_df = read_table(db, "order_summary")
    assert {"order_id", "item_count", "total_amount", "payment_amount"}.issubset(summary_df.columns)
    assert len(summary_df) == 60

    rel = check_relational_integrity(db)
    assert rel["issues"].empty
    assert (rel["checks"]["status"] == "Pass").all()


def test_relational_integrity_catches_business_rule_violations(tmp_path):
    db = tmp_path / "demo.sqlite"
    create_demo_database(db, orders=30, seed=7)

    with sqlite3.connect(db) as con:
        con.execute("UPDATE payments SET payment_amount = payment_amount + 750.0 WHERE order_id = 1")
        con.execute("UPDATE orders SET order_status = 'Returned' WHERE order_id = 2")
        con.execute("UPDATE payments SET payment_status = 'Paid' WHERE order_id = 2")

    rel = check_relational_integrity(db)
    rules = set(rel["issues"]["rule"])
    assert "Payment Total Mismatch" in rules
    assert "Returned Order Not Refunded" in rules


def test_snapshot_and_compare_detects_all_change_types(tmp_path):
    db = tmp_path / "demo.sqlite"
    create_demo_database(db, orders=20, seed=3)

    before, _ = snapshot(db, "payments", "payment_id")
    with sqlite3.connect(db) as con:
        con.execute("UPDATE payments SET payment_amount = 9999.99 WHERE payment_id = 1")
        con.execute("DELETE FROM payments WHERE payment_id = 2")
        con.execute(
            "INSERT INTO payments VALUES (999, 1, 'UPI', 100.0, 'Paid', 'TXN99999999')"
        )

    after, _ = snapshot(db, "payments", "payment_id")
    diff = compare(before, after)
    assert set(diff["change_type"]) == {"UPDATED", "DELETED", "INSERTED"}
    updated = diff[diff["change_type"] == "UPDATED"].iloc[0]
    assert updated["field"] == "payment_amount"
    assert updated["new_value"] == "9999.99"

    # Historical baseline selection preserves older snapshot even after a newer one is saved.
    import json
    from dbtrace.core import save_baseline

    meta = tmp_path / "meta.sqlite"
    init_meta(meta)
    save_baseline(meta, "demo", "payments", "payment_id", before, ["payment_id", "payment_amount"])
    save_baseline(meta, "demo", "payments", "payment_id", after, ["payment_id", "payment_amount"])
    saved = list_baselines(meta, "payments", "demo")
    assert len(saved) == 2
    older_diff = compare(json.loads(saved[1]["snapshot_json"]), after)
    assert len(older_diff) == 3


def test_audit_chain_verification_and_tamper_demo(tmp_path):
    db = tmp_path / "demo.sqlite"
    meta = tmp_path / "meta.sqlite"
    create_demo_database(db, orders=15, seed=5)
    init_meta(meta)

    old_val, new_val = update_record(
        db, meta, "orders", "order_id", np.int64(1), "shipping_fee", "150", "op_01", "Rush delivery"
    )
    assert new_val == 150.0
    assert old_val != new_val

    update_record(
        db, meta, "orders", "order_id", 2, "order_status", "Shipped", "op_02", "Dispatched"
    )

    ok, msg, details = verify_detailed(meta)
    assert ok is True
    assert "Verified 2 audit events" in msg
    assert len(details) == 2
    assert all(d["status"] == "Valid" for d in details)

    # Non-destructive tamper simulation must fail on copy while real chain remains valid.
    tampered_id, sim_ok, _, sim_details = simulate_tamper_demo(meta, tamper_position=0)
    assert tampered_id == 1
    assert sim_ok is False
    assert sim_details[0]["hash_ok"] is False

    assert verify(meta)[0] is True

    # Editing a SQLite view must raise ValueError.
    with pytest.raises(ValueError, match="read-only"):
        update_record(
            db, meta, "order_summary", "order_id", 1, "shipping_fee", "10", "op_01", "Invalid"
        )


def test_anomaly_detection_agreement_and_pca():
    df, truth, _ = generate_synthetic_dataset(n=200, anomaly_pct=5, seed=17)
    res, timings = analyse_with_timings(df, ["order_amount", "item_quantity"])
    assert len(res) == 200
    assert {
        "Z-score_flag",
        "IQR_flag",
        "DBSCAN_flag",
        "Isolation Forest_flag",
        "votes",
        "combined_flag",
        "explanation",
    }.issubset(res.columns)
    assert all(t >= 0.0 for t in timings.values())
    assert res.loc[truth, "combined_flag"].sum() > 0

    agree = method_agreement_matrix(res)
    assert agree.shape == (4, 4)

    proj2, _ = pca_projection(df, ["order_amount", "item_quantity"])
    assert proj2.shape == (200, 2)

    df3 = df.assign(unit_est=df["order_amount"] / df["item_quantity"])
    proj3, var_ratio = pca_projection(df3, ["order_amount", "item_quantity", "unit_est"])
    assert proj3.shape == (200, 2)
    assert 0.0 < sum(var_ratio) <= 1.0 + 1e-6


def test_multi_seed_experiment_and_table_injection():
    out = run_comparative_experiment(seeds=[17, 18], n=250, anomaly_pct=5)
    summary = out["summary"]
    assert len(summary) == 8
    assert "Combined (4/4 votes)" in set(summary["method"])
    assert (summary["FPR (mean)"] >= 0.0).all()
    assert (summary["FPR (mean)"] <= 1.0).all()
    assert not out["by_type"].empty

    sw = run_sensitivity_sweep(n=200, anomaly_pct=5, seed=17)
    assert len(sw["z_sweep"]) == 6
    assert len(sw["iso_sweep"]) == 7

    rng = np.random.default_rng(1)
    tbl = pd.DataFrame(
        {"a": rng.normal(100, 10, 60), "b": rng.normal(50, 5, 60)}
    )
    perturbed, truth, _ = inject_table_anomalies(tbl, ["a", "b"], anomaly_pct=10, seed=1)
    assert len(perturbed) == 60
    assert int(truth.sum()) == 6


def test_import_csv_sanitizes_headers(tmp_path):
    db = tmp_path / "import.sqlite"
    csv_bytes = io.BytesIO(b"Total Amount,Total Amount,1st Col\n10,20,30\n40,50,60\n")
    csv_bytes.name = "99 sales report.csv"

    tbl_name, count = import_file(csv_bytes, db)
    assert tbl_name.startswith("tbl_")
    assert count == 2
    df = read_table(db, tbl_name)
    assert list(df.columns) == ["Total_Amount", "Total_Amount_1", "col_1st_Col"]


def test_charts_render_cleanly():
    import matplotlib.pyplot as plt
    from dbtrace.anomaly import METHODS
    from dbtrace.charts import (
        plot_agreement_heatmap,
        plot_anomaly_scatter,
        plot_change_summary,
        plot_experiment_metrics,
        plot_experiment_runtime,
        plot_method_counts,
    )

    changes = pd.DataFrame(
        [
            {"change_type": "INSERTED", "record_key": "1", "field": "—", "old_value": "—", "new_value": "{}"},
            {"change_type": "UPDATED", "record_key": "2", "field": "shipping_fee", "old_value": "0", "new_value": "50"},
        ]
    )
    fig1 = plot_change_summary(changes)
    plt.close(fig1)

    df, _, _ = generate_synthetic_dataset(n=120, anomaly_pct=5, seed=9)
    res, _ = analyse_with_timings(df, ["order_amount", "item_quantity"])
    res["changed_and_anomalous"] = False
    proj, _ = pca_projection(df, ["order_amount", "item_quantity"])
    agree = method_agreement_matrix(res)

    for fig in (
        plot_method_counts(res, METHODS),
        plot_agreement_heatmap(agree),
        plot_anomaly_scatter(proj, res, "order_amount", "item_quantity"),
    ):
        plt.close(fig)

    exp = run_comparative_experiment(seeds=[11, 12], n=150, anomaly_pct=5)
    for fig in (
        plot_experiment_metrics(exp["summary"]),
        plot_experiment_runtime(exp["summary"]),
    ):
        plt.close(fig)


def test_custom_graphs_and_themes():
    import matplotlib.pyplot as plt
    from dbtrace.charts import (
        THEMES,
        figure_to_png_bytes,
        plot_custom_graph,
        plot_sensitivity_sweep,
    )

    df = pd.DataFrame(
        {
            "category": ["A", "B", "A", "C", "B", "A"] * 5,
            "amount": np.linspace(100, 1500, 30),
            "qty": np.arange(1, 31),
        }
    )
    for theme in THEMES:
        fig_s = plot_custom_graph(df, "Scatter", "qty", "amount", color_col="category", theme_name=theme)
        png = figure_to_png_bytes(fig_s)
        assert png.startswith(b"\x89PNG")
        plt.close(fig_s)

    for ctype, x_c, y_c in [
        ("Bar", "category", "amount"),
        ("Bar", "category", "(Count)"),
        ("Line", "qty", "amount"),
        ("Histogram", "amount", None),
        ("Box Plot", "category", "amount"),
        ("Correlation Heatmap", None, None),
    ]:
        fig = plot_custom_graph(df, ctype, x_c, y_c, theme_name="Clean Light")
        plt.close(fig)

    sw = run_sensitivity_sweep(n=120, anomaly_pct=5, seed=7)
    fig_sw = plot_sensitivity_sweep(sw["z_sweep"], "Z-score threshold", "Z Sweep", theme_name="Emerald Slate")
    plt.close(fig_sw)


def test_readonly_sql_simulator_report_and_cli(tmp_path):
    from dbtrace.__main__ import main as cli_main

    db = tmp_path / "demo.sqlite"
    meta = tmp_path / "meta.sqlite"
    create_demo_database(db, orders=25, seed=11)
    init_meta(meta)

    res_df = run_readonly_sql(db, "SELECT order_id, total_amount FROM order_summary LIMIT 5")
    assert len(res_df) == 5

    with pytest.raises(ValueError, match="read-only"):
        run_readonly_sql(db, "DELETE FROM orders")
    with pytest.raises(ValueError, match="single"):
        run_readonly_sql(db, "SELECT 1; SELECT 2")

    msg = simulate_external_modification(db, "inflate_payment")
    assert "External UPDATE" in msg
    rel = check_relational_integrity(db)
    assert not rel["issues"].empty

    before_cust, _ = snapshot(db, "customers", "customer_id")
    msg_cust = simulate_external_modification(db, "modify_selected", target_table="customers")
    assert "customers" in msg_cust
    after_cust, _ = snapshot(db, "customers", "customer_id")
    assert len(compare(before_cust, after_cust)) == 1

    md_text, html_text = build_forensic_report(db, meta, "Test DB")
    assert "# DBTrace Forensic & Integrity Report" in md_text
    assert "<title>DBTrace Forensic Report</title>" in html_text

    assert cli_main(["verify", "--meta", str(meta)]) == 0
    assert cli_main(["summary", "--db", str(db)]) == 2  # mismatched payment detected
    rep_file = tmp_path / "report.html"
    assert cli_main(["report", "--db", str(db), "--meta", str(meta), "--out", str(rep_file)]) == 0
    assert rep_file.exists()
