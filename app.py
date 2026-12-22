"""DBTrace Streamlit application for database modification tracking and anomaly screening."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from dbtrace.anomaly import METHODS, analyse, method_agreement_matrix, pca_projection
from dbtrace.charts import (
    THEMES,
    figure_to_png_bytes,
    get_theme,
    plot_agreement_heatmap,
    plot_anomaly_scatter,
    plot_change_summary,
    plot_custom_graph,
    plot_experiment_metrics,
    plot_experiment_runtime,
    plot_method_counts,
    plot_sensitivity_sweep,
)
from dbtrace.core import (
    audit_df,
    baseline_df,
    build_forensic_report,
    check_relational_integrity,
    compare,
    get_baseline,
    import_file,
    init_meta,
    list_baselines,
    list_objects,
    list_tables,
    norm,
    numeric_columns,
    object_type,
    primary_key,
    read_table,
    row_count,
    run_readonly_sql,
    save_baseline,
    simulate_external_modification,
    simulate_tamper_demo,
    snapshot,
    table_info,
    update_record,
    verify,
    verify_detailed,
)
from dbtrace.demo_data import create_demo_database, ensure_demo_views
from dbtrace.experiments import run_comparative_experiment, run_sensitivity_sweep

st.set_page_config(page_title="DBTrace | Integrity Monitor", page_icon="🛡️", layout="wide")

if "theme_name" not in st.session_state:
    st.session_state.theme_name = "Midnight Navy"

ROOT = Path(__file__).parent
WORK = ROOT / "workspace"
WORK.mkdir(exist_ok=True)
META = str(WORK / "dbtrace_metadata.sqlite")
init_meta(META)
DEMO = str(WORK / "commerce_demo.sqlite")

if "db_path" not in st.session_state:
    if not Path(DEMO).exists():
        create_demo_database(DEMO, orders=5000)
    else:
        ensure_demo_views(DEMO)
    st.session_state.db_path = DEMO
    st.session_state.db_label = "DBTrace Commerce Demonstration"

if "db_label" not in st.session_state:
    st.session_state.db_label = "DBTrace Commerce Demonstration"
if "active_table" not in st.session_state:
    st.session_state.active_table = "orders"

db = st.session_state.db_path
if db == DEMO:
    ensure_demo_views(db)

objects = list_objects(db, include_views=True)
all_names = [obj["name"] for obj in objects]
base_tables = list_tables(db, include_views=False)

if st.session_state.active_table not in all_names and all_names:
    st.session_state.active_table = all_names[0]

with st.sidebar:
    st.markdown("## 🛡️ DBTrace")
    st.caption("Database Integrity & Anomaly Monitoring")
    st.divider()
    page = st.radio(
        "WORKSPACE",
        [
            "Overview",
            "Database Explorer",
            "Graph Builder",
            "Change Detection",
            "Anomaly Analysis",
            "Audit Trail",
            "Integrity Verification",
            "Experiment Centre",
            "Reports",
        ],
    )
    st.divider()
    theme_choice = st.selectbox(
        "Theme",
        list(THEMES.keys()),
        index=list(THEMES.keys()).index(st.session_state.theme_name)
        if st.session_state.theme_name in THEMES
        else 0,
        key="theme_selector",
    )
    st.session_state.theme_name = theme_choice
    st.divider()
    st.markdown("**Active data source**")
    st.caption(st.session_state.db_label)
    view_count = sum(1 for obj in objects if obj["type"] == "view")
    st.caption(f"{len(base_tables)} tables · {view_count} views")

theme_name = st.session_state.theme_name
t_style = get_theme(theme_name)
st.markdown(
    f"""<style>
    .stApp {{ background:{t_style['app_bg']}; color:{t_style['text']}; }}
    .stApp h1, .stApp h2, .stApp h3, .stApp h4, .stApp p, .stApp label,
    .stApp [data-testid="stMarkdownContainer"] {{ color:{t_style['text']}; }}
    [data-testid="stSidebar"] {{ background:{t_style['sidebar_bg']}; color:{t_style['text']}; }}
    [data-testid="stSidebar"] * {{ color:{t_style['text']}; }}
    .block-container {{ padding-top:1.4rem; max-width:1500px; }}
    [data-testid="stMetric"] {{
        background:{t_style['panel_bg']};
        border:1px solid {t_style['border']};
        padding:13px;
        border-radius:12px;
    }}
    [data-testid="stMetric"] * {{ color:{t_style['text']}; }}
    .hero {{
        background:{t_style['hero_bg']};
        padding:23px;
        border-radius:15px;
        border:1px solid {t_style['hero_border']};
    }}
    .hero p {{ color:{t_style['muted']}; margin-bottom:0; }}
    .stButton>button {{ border-radius:8px; border:1px solid {t_style['button_border']}; }}
    </style>""",
    unsafe_allow_html=True,
)

st.markdown(
    f'<div class="hero"><span style="color:{t_style["accent"]};font-weight:600">'
    "STATISTICAL DATABASE MONITORING</span>"
    '<h1 style="margin:4px 0">DBTrace</h1>'
    "<p>Statistical Analysis and Detection of Database Modification</p></div>",
    unsafe_allow_html=True,
)
st.write("")


def _default_key_index(table_name: str, col_names: list[str]) -> int:
    pk = primary_key(db, table_name)
    if pk in col_names:
        return col_names.index(pk)
    if "order_id" in col_names:
        return col_names.index("order_id")
    return 0


if page == "Overview":
    st.subheader("Control Center")
    st.write(
        "Inspect database structure, draw custom exploratory graphs, compare records against a "
        "baseline, evaluate four anomaly-detection methods, check relational consistency, and verify "
        "the SHA-256 audit chain."
    )
    total_rows = sum(row_count(db, t) for t in base_tables)
    baselines = baseline_df(META)
    audits = audit_df(META)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Database tables", len(base_tables))
    c2.metric("Total records", f"{total_rows:,}")
    c3.metric("Saved baselines", len(baselines))
    c4.metric("Audit events", len(audits))

    left, right = st.columns(2)
    with left:
        st.info(
            f"**Active source:** {st.session_state.db_label}\n\n"
            f"**Database file:** `{Path(db).name}`"
        )
        st.markdown("**Demonstration database**")
        st.write(
            "Relational e-commerce dataset with 800 customers, 250 products, 5,000 orders, "
            "~12,500 order items, 5,000 payments, and an `order_summary` analytical view "
            "exposing `total_amount` and `item_count`."
        )
        if st.button("Reset / switch to clean demo database"):
            create_demo_database(DEMO, orders=5000, seed=42)
            st.session_state.db_path = DEMO
            st.session_state.db_label = "DBTrace Commerce Demonstration"
            st.session_state.active_table = "orders"
            st.session_state.pop("anomaly_results", None)
            st.success("Restored clean 5,000-order demonstration database.")
            st.rerun()

    with right:
        st.markdown("**Load your own data**")
        up = st.file_uploader(
            "SQLite database (.db, .sqlite, .sqlite3)", type=["db", "sqlite", "sqlite3"]
        )
        if up and st.button("Load SQLite database"):
            dest = WORK / ("upload_" + hashlib.sha256(up.getvalue()).hexdigest()[:12] + ".sqlite")
            dest.write_bytes(up.getvalue())
            uploaded_objs = list_tables(str(dest), include_views=True)
            if uploaded_objs:
                st.session_state.db_path = str(dest)
                st.session_state.db_label = up.name
                st.session_state.active_table = uploaded_objs[0]
                st.rerun()
            else:
                st.error("No user tables found in this SQLite file.")

        tab = st.file_uploader(
            "Import CSV or Excel as a working table", type=["csv", "xlsx", "xls"]
        )
        if tab and st.button("Import tabular file"):
            try:
                name, count = import_file(tab, db)
                st.session_state.active_table = name
                st.success(f"Imported {count:,} records into `{name}`.")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))

    st.markdown("### Monitoring workflow")
    cols = st.columns(4)
    steps = [
        ("01", "Select", "Choose a table/view and unique record key"),
        ("02", "Baseline", "Capture its point-in-time snapshot"),
        ("03", "Detect", "Find diffs, relational errors, and statistical outliers"),
        ("04", "Verify", "Verify the SHA-256 audit chain and export evidence"),
    ]
    for col_box, (num, title, desc) in zip(cols, steps):
        with col_box:
            st.markdown(f"**{num} · {title}**")
            st.caption(desc)

    st.warning(
        "A statistical outlier is a review signal, not proof of fraud. External edits are "
        "detected by rescanning against the baseline; only edits made through DBTrace are "
        "attributed in its audit log."
    )


elif page == "Database Explorer":
    st.subheader("Database Explorer & Read-Only SQL Console")
    tab_schema, tab_sql = st.tabs(["Schema & Record Preview", "Read-Only SQL Console"])

    with tab_schema:
        if all_names:
            default_idx = (
                all_names.index(st.session_state.active_table)
                if st.session_state.active_table in all_names
                else 0
            )
            selected_obj = st.selectbox("Select table or view", all_names, index=default_idx)
            st.session_state.active_table = selected_obj
            obj_kind = (object_type(db, selected_obj) or "table").upper()
            df = read_table(db, selected_obj)
            info = table_info(db, selected_obj)

            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Object type", obj_kind)
            c2.metric("Rows", f"{len(df):,}")
            c3.metric("Columns", len(df.columns))
            c4.metric("Primary key", primary_key(db, selected_obj) or "Not defined")

            st.markdown("#### Schema")
            schema_df = pd.DataFrame(
                [
                    {
                        "Column": r["name"],
                        "Type": r["type"] or "INFERRED",
                        "Primary key": "Yes" if r["pk"] else "No",
                        "Nullable": "No" if r["notnull"] else "Yes",
                    }
                    for r in info
                ]
            )
            st.dataframe(schema_df, use_container_width=True, hide_index=True)

            num_cols = numeric_columns(db, selected_obj)
            if num_cols:
                with st.expander("Numeric summary statistics"):
                    st.dataframe(df[num_cols].describe().T, use_container_width=True)

            st.markdown("#### Record preview")
            st.dataframe(df.head(1000), use_container_width=True, hide_index=True)
            st.caption("Preview limited to 1,000 rows.")
        else:
            st.warning("No tables or views found.")

    with tab_sql:
        st.write(
            "Run safe, read-only SQL queries (`SELECT`, `WITH`, `PRAGMA`, `EXPLAIN`) against "
            "the active SQLite database."
        )
        presets = {
            "Custom query": f"SELECT * FROM {all_names[0]} LIMIT 25;" if all_names else "SELECT 1;",
            "Top 20 highest-value orders": (
                "SELECT order_id, order_status, item_count, total_amount, payment_amount, payment_status "
                "FROM order_summary ORDER BY total_amount DESC LIMIT 20;"
                if "order_summary" in all_names
                else f"SELECT * FROM {all_names[0]} LIMIT 20;"
            ),
            "Orders by status & payment status": (
                "SELECT order_status, payment_status, COUNT(*) AS orders, ROUND(AVG(total_amount), 2) AS avg_total "
                "FROM order_summary GROUP BY order_status, payment_status ORDER BY orders DESC;"
                if "order_summary" in all_names
                else "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view');"
            ),
            "Failed or mismatched payments": (
                "SELECT order_id, order_status, total_amount, payment_amount, payment_status "
                "FROM order_summary WHERE payment_status = 'Failed' OR ABS(total_amount - payment_amount) > 0.05 LIMIT 50;"
                if "order_summary" in all_names
                else "PRAGMA foreign_key_check;"
            ),
        }
        chosen_preset = st.selectbox("Preset investigative queries", list(presets.keys()))
        sql_text = st.text_area("SQL query", value=presets[chosen_preset], height=120)
        if st.button("Run read-only query", type="primary"):
            try:
                sql_df = run_readonly_sql(db, sql_text)
                st.session_state.sql_result = sql_df
            except Exception as exc:
                st.error(str(exc))

        if "sql_result" in st.session_state:
            res_df = st.session_state.sql_result
            st.caption(f"Returned {len(res_df):,} row(s) (capped at 500).")
            st.dataframe(res_df, use_container_width=True, hide_index=True)
            if len(res_df):
                st.download_button(
                    "Download query result CSV",
                    res_df.to_csv(index=False).encode("utf-8"),
                    "dbtrace_sql_result.csv",
                    "text/csv",
                )


elif page == "Graph Builder":
    st.subheader("Interactive Graph Builder")
    st.write(
        "Build custom exploratory charts from any table or view in your active database. "
        "Charts automatically follow your selected sidebar theme and can be downloaded as PNG."
    )
    if all_names:
        default_g_idx = (
            all_names.index("order_summary")
            if "order_summary" in all_names
            else (all_names.index(st.session_state.active_table) if st.session_state.active_table in all_names else 0)
        )
        g_table = st.selectbox("Table or view", all_names, index=default_g_idx, key="graph_tbl")
        gdf = read_table(db, g_table)
        all_cols = list(gdf.columns)
        num_cols = numeric_columns(db, g_table)

        c1, c2, c3 = st.columns(3)
        chart_type = c1.selectbox(
            "Chart type",
            ["Scatter", "Bar", "Line", "Histogram", "Box Plot", "Correlation Heatmap"],
        )

        x_col = None
        y_col = None
        color_col = None
        bins = 25
        agg_func = "mean"

        if chart_type == "Correlation Heatmap":
            c2.info("Uses all numeric columns automatically.")
        elif chart_type == "Histogram":
            x_col = c2.selectbox("Numeric column", num_cols or all_cols)
            bins = c3.slider("Bins", 5, 80, 25)
        elif chart_type == "Bar":
            x_col = c2.selectbox("Category / X-axis", all_cols)
            y_options = ["(Count)"] + num_cols
            y_col = c3.selectbox("Y-axis metric", y_options)
            if y_col != "(Count)":
                agg_func = st.selectbox("Aggregation", ["mean", "sum", "median", "max", "min"])
        elif chart_type == "Box Plot":
            x_col = c2.selectbox("Group by (or numeric column)", all_cols)
            y_col = c3.selectbox("Numeric value (optional)", ["(None)"] + num_cols)
        else:
            default_x = num_cols[0] if num_cols else all_cols[0]
            default_y = num_cols[1] if len(num_cols) > 1 else default_x
            x_col = c2.selectbox(
                "X-axis",
                all_cols,
                index=all_cols.index(default_x) if default_x in all_cols else 0,
            )
            y_col = c3.selectbox(
                "Y-axis",
                num_cols or all_cols,
                index=(num_cols or all_cols).index(default_y) if default_y in (num_cols or all_cols) else 0,
            )
            color_col = st.selectbox("Color / Group by (optional)", ["(None)"] + all_cols)

        custom_title = st.text_input("Chart title (optional)", value="")

        if st.button("Draw graph", type="primary"):
            try:
                fig = plot_custom_graph(
                    gdf,
                    chart_type=chart_type,
                    x_col=x_col,
                    y_col=y_col,
                    color_col=color_col,
                    bins=bins,
                    agg_func=agg_func,
                    title=custom_title.strip() or None,
                    theme_name=theme_name,
                )
                st.session_state.custom_graph_png = figure_to_png_bytes(fig)
                st.pyplot(fig)
                plt.close(fig)
                st.download_button(
                    "Download graph PNG",
                    st.session_state.custom_graph_png,
                    f"{g_table}_{chart_type.lower().replace(' ', '_')}.png",
                    "image/png",
                )
            except Exception as exc:
                st.error(str(exc))
    else:
        st.warning("No tables or views found.")


elif page == "Change Detection":
    st.subheader("Baseline & Change Detection")
    if all_names:
        default_diff_idx = (
            all_names.index("order_summary")
            if "order_summary" in all_names
            else (all_names.index("orders") if "orders" in all_names else 0)
        )
        t = st.selectbox(
            "Table or view to monitor",
            all_names,
            index=default_diff_idx,
            key="diff_t",
        )
        col_names = [r["name"] for r in table_info(db, t)]
        key_col = st.selectbox(
            "Unique record identifier",
            col_names,
            index=_default_key_index(t, col_names),
            help="Must uniquely identify every row.",
        )
        try:
            cur_snap, cols = snapshot(db, t, key_col)
            snap_error = None
        except Exception as exc:
            cur_snap, cols = {}, []
            snap_error = str(exc)

        if "baseline_saved_msg" in st.session_state:
            st.success(st.session_state.pop("baseline_saved_msg"))

        saved_baselines = list_baselines(META, t, st.session_state.db_label)
        old = saved_baselines[0] if saved_baselines else None
        left, right = st.columns(2)
        with left:
            st.metric("Current records", f"{len(cur_snap):,}")
            if snap_error:
                st.error(snap_error)
            if not saved_baselines:
                if st.button(
                    "Capture initial baseline",
                    type="primary",
                    disabled=bool(snap_error),
                ):
                    try:
                        save_baseline(META, st.session_state.db_label, t, key_col, cur_snap, cols)
                        st.session_state.baseline_saved_msg = (
                            f"Initial baseline saved for `{t}` ({len(cur_snap):,} records, key `{key_col}`). "
                            "Now make edits (via Audit Trail or Simulate external edit) and click Detect / rescan changes."
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
            else:
                b_col1, b_col2 = st.columns(2)
                if b_col1.button("Detect / rescan changes", type="primary"):
                    st.rerun()
                if b_col2.button(
                    "Save new baseline",
                    disabled=bool(snap_error),
                    help="Saves the CURRENT table state as a new baseline (do this BEFORE making new edits).",
                ):
                    try:
                        save_baseline(META, st.session_state.db_label, t, key_col, cur_snap, cols)
                        st.session_state.baseline_saved_msg = (
                            f"New baseline saved for `{t}` ({len(cur_snap):,} records, key `{key_col}`)."
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
        with right:
            if saved_baselines:
                baseline_options = {
                    f"#{b['id']} · {b['created_at']} · {b['row_count']:,} rows (key: {b['key_column']})": b
                    for b in saved_baselines
                }
                chosen_b_label = st.selectbox(
                    "Compare against saved baseline",
                    list(baseline_options.keys()),
                    key=f"baseline_pick_{t}",
                    help="Pick an earlier baseline if you saved a newer one after editing.",
                )
                old = baseline_options[chosen_b_label]
                st.metric("Selected baseline records", f"{old['row_count']:,}")
            else:
                st.info("No baseline exists for this table yet. Click 'Capture initial baseline' on the left.")

        with st.expander(
            "Simulate unlogged external SQL modification (for live demos)",
            expanded=bool(st.session_state.get("last_sim_msg")),
        ):
            st.write(
                "Simulate an unauthorized or external SQL change that bypasses DBTrace's audit log. "
                "Capture a baseline first, trigger a scenario, and watch Change Detection + Relational "
                "Checks + Anomaly Analysis uncover it."
            )
            scenarios = {
                "Inflate payment amount (+18,500) [affects payments, order_summary]": "inflate_payment",
                "Mark order Returned without refunding [affects orders, order_summary]": "unrefunded_return",
                "Insert suspicious high-value order [affects orders, payments, order_summary]": "insert_suspicious_order",
                "Delete last payment record [affects payments, order_summary]": "delete_last_payment",
                f"Modify currently selected table (`{t}`)": "modify_selected",
            }
            chosen_sc = st.selectbox("Simulation scenario", list(scenarios.keys()))
            s1, s2 = st.columns(2)
            if s1.button("Simulate external edit"):
                try:
                    sc_key = scenarios[chosen_sc]
                    msg_sim = simulate_external_modification(db, sc_key, target_table=t)
                    st.session_state.last_sim_msg = msg_sim
                    st.session_state.last_sim_scenario = sc_key
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
            if db == DEMO and s2.button("Restore clean demo DB"):
                create_demo_database(DEMO, orders=5000, seed=42)
                st.session_state.pop("last_sim_msg", None)
                st.session_state.pop("last_sim_scenario", None)
                st.session_state.baseline_saved_msg = "Clean demonstration database restored."
                st.rerun()
            if "last_sim_msg" in st.session_state:
                st.warning(st.session_state.last_sim_msg)
                sc_last = st.session_state.get("last_sim_scenario")
                affected_map = {
                    "inflate_payment": {"payments", "order_summary"},
                    "unrefunded_return": {"orders", "order_summary"},
                    "insert_suspicious_order": {"orders", "order_items", "payments", "order_summary"},
                    "delete_last_payment": {"payments", "order_summary"},
                }
                if sc_last in affected_map and t not in affected_map[sc_last]:
                    st.info(
                        f"You are currently viewing `{t}`, which was not modified by `{sc_last}`. "
                        f"Switch **Table or view to monitor** above to `{', '.join(sorted(affected_map[sc_last]))}` "
                        "(or capture a baseline there first) to see the detected change."
                    )

        if old and not snap_error:
            if old["key_column"] != key_col:
                st.warning(
                    f"This baseline uses `{old['key_column']}`. Select that key to compare."
                )
            else:
                changes = compare(json.loads(old["snapshot_json"]), cur_snap)
                st.markdown("### Comparison result")
                metrics = st.columns(4)
                metrics[0].metric("Total differences", len(changes))
                for idx, kind in enumerate(["INSERTED", "DELETED", "UPDATED"], 1):
                    count_kind = int((changes["change_type"] == kind).sum()) if len(changes) else 0
                    metrics[idx].metric(kind.title(), count_kind)

                if len(changes):
                    fig = plot_change_summary(changes, theme_name=theme_name)
                    st.pyplot(fig)
                    plt.close(fig)
                    st.dataframe(changes, use_container_width=True, hide_index=True)
                    st.download_button(
                        "Download change report",
                        changes.to_csv(index=False).encode("utf-8"),
                        f"{t}_changes.csv",
                        "text/csv",
                    )
                else:
                    st.success("No differences detected. Current records match the selected baseline.")
                    table_audits = audit_df(META)
                    table_audits = table_audits[table_audits["table_name"] == t]
                    prior_audits = table_audits[table_audits["event_time"] <= old["created_at"]]
                    if len(prior_audits):
                        latest_prior = prior_audits.iloc[0]
                        st.info(
                            f"Tip: {len(prior_audits)} audit edit(s) on `{t}` (e.g., `{latest_prior['field_name']}`: "
                            f"`{latest_prior['old_value']}` → `{latest_prior['new_value']}` at `{latest_prior['event_time']}`) "
                            f"happened BEFORE baseline #{old['id']} (`{old['created_at']}`) was captured. "
                            "Select an earlier baseline in **Compare against saved baseline** above to view those changes."
                        )


elif page == "Anomaly Analysis":
    st.subheader("Statistical, ML & Relational Anomaly Analysis")
    tab_stat, tab_rel = st.tabs(
        ["Statistical & ML Screening", "Relational & Business-Rule Integrity"]
    )

    with tab_stat:
        st.write(
            "Compare four complementary detectors. Z-score and IQR screen each column "
            "independently; DBSCAN and Isolation Forest analyse all selected columns together. "
            "Tip: try `order_summary` with `total_amount` and `item_count`."
        )
        if all_names:
            default_an_idx = (
                all_names.index("order_summary") if "order_summary" in all_names else 0
            )
            t = st.selectbox("Select table or view", all_names, index=default_an_idx, key="an_t")
            df = read_table(db, t)
            nums = numeric_columns(db, t)
            if nums:
                preferred = [c for c in ("total_amount", "item_count") if c in nums]
                default_cols = (
                    preferred
                    if len(preferred) == 2
                    else [c for c in nums if not c.lower().endswith("_id") and c.lower() != "id"][:2]
                    or nums[: min(2, len(nums))]
                )
                selected = st.multiselect(
                    "Numeric columns to analyse",
                    nums,
                    default=default_cols,
                    help="Use meaningful related metrics such as `total_amount` and `item_count`.",
                )
                c1, c2, c3 = st.columns(3)
                z_threshold = c1.slider("Z-score threshold", 1.5, 4.0, 2.5, 0.1)
                contamination = c2.slider("Expected anomaly proportion (%)", 1, 20, 5) / 100.0
                eps = c3.slider(
                    "DBSCAN neighbourhood size (eps)",
                    0.2,
                    3.0,
                    0.9,
                    0.1,
                    help="Smaller values form tighter groups; larger values connect more points.",
                )
                min_samples = st.slider("DBSCAN minimum neighbours", 3, 30, 10)

                if st.button("Analyse selected data", type="primary", disabled=not selected):
                    try:
                        results = analyse(
                            df,
                            selected,
                            z_threshold=z_threshold,
                            contamination=contamination,
                            dbscan_eps=eps,
                            dbscan_min_samples=min_samples,
                        )
                        view = df.copy()
                        for col in results.columns:
                            view[col] = results[col]

                        key_col = primary_key(db, t) or ("order_id" if "order_id" in df.columns else None)
                        baseline = get_baseline(META, t, st.session_state.db_label)
                        if key_col and baseline and baseline["key_column"] == key_col:
                            current_snapshot, _ = snapshot(db, t, key_col)
                            changes = compare(json.loads(baseline["snapshot_json"]), current_snapshot)
                            changed_keys = set(changes["record_key"].tolist()) if len(changes) else set()
                            view["baseline_changed"] = (
                                df[key_col]
                                .apply(lambda val: json.dumps(norm(val), sort_keys=True, ensure_ascii=False))
                                .isin(changed_keys)
                            )
                            view["changed_and_anomalous"] = view["baseline_changed"] & view["combined_flag"]
                        else:
                            view["baseline_changed"] = False
                            view["changed_and_anomalous"] = False

                        st.session_state.anomaly_results = view
                        st.session_state.anomaly_table = t
                        st.session_state.anomaly_cols = selected
                    except Exception as exc:
                        st.error(str(exc))

                if (
                    "anomaly_results" in st.session_state
                    and st.session_state.get("anomaly_table") == t
                ):
                    result = st.session_state.anomaly_results
                    used_cols = st.session_state.get("anomaly_cols", selected)
                    metrics = st.columns(5)
                    for idx, method_name in enumerate(METHODS):
                        metrics[idx].metric(
                            method_name, int(result[f"{method_name}_flag"].fillna(False).sum())
                        )
                    metrics[4].metric("Combined (2+ votes)", int(result["combined_flag"].sum()))

                    chart_l, chart_r = st.columns([1.1, 1.0])
                    with chart_l:
                        fig_counts = plot_method_counts(result, METHODS, theme_name=theme_name)
                        st.pyplot(fig_counts)
                        plt.close(fig_counts)
                    with chart_r:
                        agreement = method_agreement_matrix(result)
                        fig_heat = plot_agreement_heatmap(agreement, theme_name=theme_name)
                        st.pyplot(fig_heat)
                        plt.close(fig_heat)

                    if used_cols:
                        proj, var_ratio = pca_projection(result, used_cols)
                        if len(used_cols) == 1:
                            xl, yl = "Row index", used_cols[0]
                        elif len(used_cols) == 2:
                            xl, yl = used_cols[0], used_cols[1]
                        else:
                            xl = f"PCA 1 ({var_ratio[0] * 100:.1f}% var)"
                            yl = f"PCA 2 ({var_ratio[1] * 100:.1f}% var)"
                        fig_scatter = plot_anomaly_scatter(proj, result, xl, yl, theme_name=theme_name)
                        st.pyplot(fig_scatter)
                        plt.close(fig_scatter)

                    st.markdown("#### Flagged records & explanations")
                    flagged = result.loc[result["votes"] > 0].sort_values("votes", ascending=False)
                    st.dataframe(flagged, use_container_width=True, hide_index=True)
                    st.download_button(
                        "Download full comparison CSV",
                        result.to_csv(index=False).encode("utf-8"),
                        f"{t}_four_method_analysis.csv",
                        "text/csv",
                    )
                    with st.expander("Why are these four methods included?"):
                        st.markdown(
                            """
- **Z-score:** checks how far a value is from its column average, measured in standard deviations.
- **IQR:** checks whether a value falls outside the middle 50% range using quartiles.
- **DBSCAN:** groups nearby records and marks points outside dense groups as noise.
- **Isolation Forest:** repeatedly splits the data; unusual records are often isolated with fewer splits.

Z-score and IQR are useful statistical baselines. DBSCAN and Isolation Forest add two different multi-column machine-learning perspectives. Their outputs can disagree, and that disagreement is part of the comparison.
                            """
                        )
                    st.caption(
                        "Important: statistical anomalies are review signals. They do not establish "
                        "whether a database change was authorised."
                    )
            else:
                st.info("No numeric columns were found in this table or view.")

    with tab_rel:
        st.write(
            "Verify relational constraints (`PRAGMA foreign_key_check`) and cross-table "
            "business rules (e.g., payment totals matching order line totals, discounts, and shipping)."
        )
        rel = check_relational_integrity(db)
        st.markdown("#### Rule check summary")
        st.dataframe(rel["checks"], use_container_width=True, hide_index=True)
        if len(rel["issues"]):
            st.warning(f"Detected {len(rel['issues'])} relational/business-rule inconsistencies.")
            st.dataframe(rel["issues"], use_container_width=True, hide_index=True)
            st.download_button(
                "Download relational issues CSV",
                rel["issues"].to_csv(index=False).encode("utf-8"),
                "dbtrace_relational_issues.csv",
                "text/csv",
            )
        else:
            st.success("All checked relational and business-rule constraints passed.")


elif page == "Audit Trail":
    st.subheader("Controlled Record Modification & Audit Trail")
    st.write(
        "Apply a controlled edit to a base table. DBTrace records the actor, reason, timestamp, "
        "previous value, new value, and chained SHA-256 hash."
    )
    if base_tables:
        t = st.selectbox("Table (read-only views excluded)", base_tables, key="edit_t")
        col_names = [r["name"] for r in table_info(db, t)]
        key_col = st.selectbox(
            "Record identifier", col_names, index=_default_key_index(t, col_names)
        )
        df = read_table(db, t)
        if len(df):
            chosen = st.selectbox("Record", df[key_col].dropna().astype(str).tolist())
            record = df[df[key_col].astype(str) == chosen].iloc[0]
            st.dataframe(pd.DataFrame([record]), use_container_width=True, hide_index=True)

            fields = [x for x in col_names if x != key_col]
            field = st.selectbox("Field to modify", fields)
            st.caption(f"Current value: `{record[field]}`")
            new_val = st.text_input("New value")
            actor = st.text_input("Operator / employee ID", value="operator_01")
            reason = st.text_input("Reason for modification")

            if st.button("Apply change and write audit event", type="primary"):
                if not reason.strip():
                    st.error("A reason is required.")
                else:
                    try:
                        if get_baseline(META, t, st.session_state.db_label) is None:
                            pre_snap, pre_cols = snapshot(db, t, key_col)
                            save_baseline(META, st.session_state.db_label, t, key_col, pre_snap, pre_cols)
                        old_v, saved_v = update_record(
                            db, META, t, key_col, record[key_col], field, new_val, actor, reason
                        )
                        st.success(f"Updated `{field}`: `{old_v}` → `{saved_v}`. Audit event recorded.")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))

    events = audit_df(META)
    st.markdown("### Recent audit events")
    st.dataframe(events.head(100), use_container_width=True, hide_index=True)
    if len(events):
        st.download_button(
            "Export audit trail",
            events.to_csv(index=False).encode("utf-8"),
            "dbtrace_audit.csv",
            "text/csv",
        )


elif page == "Integrity Verification":
    st.subheader("Audit Chain Integrity Verification")
    ok, msg, detailed_events = verify_detailed(META)
    if ok:
        st.success("✓ " + msg)
    else:
        st.error("✕ " + msg)

    st.write(
        "Each event stores the SHA-256 hash of its contents and the preceding event hash. "
        "Verification recalculates every hash and checks every link from `GENESIS` onward."
    )
    st.code("event_hash = SHA256(event_data + previous_event_hash)")

    if detailed_events:
        chain_df = pd.DataFrame(
            [
                {
                    "id": e["id"],
                    "event_time": e["event_time"],
                    "actor": e["actor"],
                    "target": f"{e['table_name']}.{e['field_name']}[{e['record_key']}]",
                    "previous_hash": e["previous_hash"][:14] + ("..." if len(e["previous_hash"]) > 14 else ""),
                    "event_hash": e["event_hash"][:14] + "...",
                    "status": e["status"],
                }
                for e in detailed_events
            ]
        )
        st.markdown("#### Chain link status")
        st.dataframe(chain_df, use_container_width=True, hide_index=True)

    with st.expander("Interactive tamper-detection demo (non-destructive)"):
        st.write(
            "Simulate what happens if someone silently alters a historical record in an "
            "isolated in-memory copy of the audit log without recomputing the chain. "
            "Your real audit database is never modified."
        )
        if st.button("Simulate tampering on earliest event"):
            tampered_id, sim_ok, sim_msg, sim_details = simulate_tamper_demo(META, tamper_position=0)
            st.error(f"Simulated edit on event `id={tampered_id}` → {sim_msg}")
            sim_view = pd.DataFrame(
                [
                    {
                        "id": e["id"],
                        "target": f"{e['table_name']}.{e['field_name']}[{e['record_key']}]",
                        "new_value": e["new_value"],
                        "link_ok": e["link_ok"],
                        "hash_ok": e["hash_ok"],
                        "status": e["status"],
                    }
                    for e in sim_details
                ]
            )
            st.dataframe(sim_view, use_container_width=True, hide_index=True)

    st.warning(
        "Tamper-evident does not mean immutable. A privileged user who can rewrite the metadata "
        "database could rebuild the chain. Stronger protection requires external signed checkpoints, "
        "backups, and access controls."
    )
    st.markdown("### Baseline inventory")
    st.dataframe(baseline_df(META), use_container_width=True, hide_index=True)


elif page == "Experiment Centre":
    st.subheader("Controlled Comparative Experiment")
    st.write(
        "Evaluate all four methods and four voting rules (`1+`, `2+`, `3+`, `4/4` votes) across one or "
        "multiple random seeds, measuring Precision, Recall, F1-score, Accuracy, False Positive Rate, "
        "execution time, per-anomaly-type detection rates, and threshold sensitivity curves."
    )
    st.info(
        "Results depend on dataset distributions, parameter choices, and seed variation. "
        "Run multi-seed experiments and inspect both false positives and runtime before drawing conclusions."
    )

    source_mode = st.radio(
        "Experiment dataset source",
        ["Controlled synthetic (with rare legitimate orders)", "Inject anomalies into active table copy"],
        horizontal=True,
    )

    base_df_exp: pd.DataFrame | None = None
    base_cols_exp: list[str] = []
    if source_mode.startswith("Inject"):
        exp_table = st.selectbox("Source table/view", all_names, key="exp_tbl")
        nums_exp = numeric_columns(db, exp_table)
        default_exp_cols = [
            c for c in nums_exp if not c.lower().endswith("_id") and c.lower() != "id"
        ][:2] or nums_exp[:2]
        base_cols_exp = st.multiselect(
            "Numeric columns to perturb", nums_exp, default=default_exp_cols, key="exp_cols"
        )
        if base_cols_exp:
            base_df_exp = read_table(db, exp_table)

    c1, c2, c3, c4 = st.columns(4)
    n = c1.number_input(
        "Number of records",
        100,
        10000,
        1000,
        100,
        disabled=source_mode.startswith("Inject"),
    )
    pct = c2.slider("Injected anomaly rate (%)", 1, 20, 5)
    seed_start = c3.number_input("Starting random seed", 0, 999999, 17)
    seed_count = c4.slider("Number of seeds (repeats)", 1, 15, 5)

    p1, p2, p3, p4 = st.columns(4)
    z_thresh = p1.slider("Z-score threshold", 1.5, 4.0, 2.5, 0.1, key="exp_z")
    iso_contam = p2.slider("Isolation Forest contamination (%)", 1, 20, 5, key="exp_contam") / 100.0
    eps = p3.slider("DBSCAN eps", 0.2, 3.0, 0.9, 0.1, key="exp_eps")
    min_samples = p4.slider("DBSCAN min_samples", 3, 30, 10, key="exp_ms")

    include_rare = st.checkbox(
        "Include legitimate rare bulk orders (tests false-positive resilience)",
        value=True,
        disabled=source_mode.startswith("Inject"),
    )

    can_run = True if not source_mode.startswith("Inject") else bool(base_cols_exp)
    b1, b2 = st.columns(2)
    if b1.button("Run comparative experiment", type="primary", disabled=not can_run):
        seeds = [int(seed_start) + i for i in range(int(seed_count))]
        try:
            exp_out = run_comparative_experiment(
                seeds=seeds,
                n=int(n),
                anomaly_pct=int(pct),
                z_threshold=z_thresh,
                contamination=iso_contam,
                dbscan_eps=eps,
                dbscan_min_samples=min_samples,
                include_rare_legit=include_rare,
                base_df=base_df_exp,
                base_columns=base_cols_exp,
            )
            summary = exp_out["summary"]
            dataset_label = (
                f"table:{st.session_state.get('exp_tbl', 'active')}"
                if source_mode.startswith("Inject")
                else f"synthetic(n={int(n)}, rare={include_rare})"
            )
            with sqlite3.connect(META) as con:
                for _, row in summary.iterrows():
                    con.execute(
                        """
                        INSERT INTO experiments (
                            run_time, method, threshold, tp, fp, tn, fn,
                            precision, recall, f1, accuracy, fpr, runtime_ms,
                            seed_count, dataset_name
                        ) VALUES (datetime('now'), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            row["method"],
                            f"z={z_thresh}, contam={iso_contam:.2f}, eps={eps}, ms={min_samples}",
                            int(round(row["TP"])),
                            int(round(row["FP"])),
                            int(round(row["TN"])),
                            int(round(row["FN"])),
                            float(row["Precision (mean)"]),
                            float(row["Recall (mean)"]),
                            float(row["F1-score (mean)"]),
                            float(row["Accuracy (mean)"]),
                            float(row["FPR (mean)"]),
                            float(row["Runtime (ms) (mean)"]),
                            int(seed_count),
                            dataset_label,
                        ),
                    )
            st.session_state.experiment_bundle = exp_out
        except Exception as exc:
            st.error(f"Experiment could not run: {exc}")

    if b2.button("Run threshold sensitivity sweep", disabled=not can_run):
        try:
            st.session_state.sensitivity_bundle = run_sensitivity_sweep(
                n=int(n),
                anomaly_pct=int(pct),
                seed=int(seed_start),
                include_rare_legit=include_rare,
                base_df=base_df_exp,
                base_columns=base_cols_exp,
            )
        except Exception as exc:
            st.error(f"Sensitivity sweep failed: {exc}")

    if "experiment_bundle" in st.session_state:
        bundle = st.session_state.experiment_bundle
        summary = bundle["summary"]
        per_run = bundle["per_run"]
        by_type = bundle["by_type"]

        st.markdown("#### Aggregated metrics (mean across seeds)")
        display_df = pd.DataFrame(
            {
                "Method": summary["method"],
                "TP": summary["TP"],
                "FP": summary["FP"],
                "TN": summary["TN"],
                "FN": summary["FN"],
                "Precision": [
                    f"{m:.3f} ± {s:.3f}" if summary["seeds"].iloc[0] > 1 else f"{m:.3f}"
                    for m, s in zip(summary["Precision (mean)"], summary["Precision (std)"])
                ],
                "Recall": [
                    f"{m:.3f} ± {s:.3f}" if summary["seeds"].iloc[0] > 1 else f"{m:.3f}"
                    for m, s in zip(summary["Recall (mean)"], summary["Recall (std)"])
                ],
                "F1-score": [
                    f"{m:.3f} ± {s:.3f}" if summary["seeds"].iloc[0] > 1 else f"{m:.3f}"
                    for m, s in zip(summary["F1-score (mean)"], summary["F1-score (std)"])
                ],
                "FPR": [
                    f"{m:.3f} ± {s:.3f}" if summary["seeds"].iloc[0] > 1 else f"{m:.3f}"
                    for m, s in zip(summary["FPR (mean)"], summary["FPR (std)"])
                ],
                "Accuracy": [f"{m:.3f}" for m in summary["Accuracy (mean)"]],
                "Runtime (ms)": [f"{m:.2f}" for m in summary["Runtime (ms) (mean)"]],
            }
        )
        st.dataframe(display_df, use_container_width=True, hide_index=True)

        fig_metrics = plot_experiment_metrics(summary, theme_name=theme_name)
        st.pyplot(fig_metrics)
        plt.close(fig_metrics)

        fig_rt = plot_experiment_runtime(summary, theme_name=theme_name)
        st.pyplot(fig_rt)
        plt.close(fig_rt)

        if not by_type.empty:
            st.markdown("#### Flag rate by record category")
            st.caption(
                "Higher is better on injected anomaly columns (`extreme_amount`, `combination_mismatch`, "
                "`extreme_both`); lower is better on `rare_normal` (false-alarm rate on rare legitimate orders)."
            )
            num_type_cols = [c for c in by_type.columns if c != "method"]
            st.dataframe(
                by_type.style.format({c: "{:.3f}" for c in num_type_cols}),
                use_container_width=True,
                hide_index=True,
            )

        st.markdown("#### Confusion matrix – select a method (averaged across seeds)")
        chosen = st.selectbox("Method", summary["method"].tolist(), key="cm_method")
        r = summary[summary["method"] == chosen].iloc[0]
        cm_df = pd.DataFrame(
            [[r["TN"], r["FP"]], [r["FN"], r["TP"]]],
            index=["Actual normal", "Actual anomaly"],
            columns=["Predicted normal", "Predicted anomaly"],
        )
        st.dataframe(cm_df, use_container_width=True)

        st.download_button(
            "Download per-seed experiment results CSV",
            per_run.to_csv(index=False).encode("utf-8"),
            "dbtrace_comparative_experiment.csv",
            "text/csv",
        )

    if "sensitivity_bundle" in st.session_state:
        sw = st.session_state.sensitivity_bundle
        st.markdown("#### Threshold Sensitivity Sweep")
        sw_l, sw_r = st.columns(2)
        with sw_l:
            fig_z = plot_sensitivity_sweep(
                sw["z_sweep"],
                "Z-score threshold",
                "Z-score Threshold Sensitivity",
                theme_name=theme_name,
            )
            st.pyplot(fig_z)
            plt.close(fig_z)
        with sw_r:
            fig_iso = plot_sensitivity_sweep(
                sw["iso_sweep"],
                "Contamination",
                "Isolation Forest Contamination Sensitivity",
                theme_name=theme_name,
            )
            st.pyplot(fig_iso)
            plt.close(fig_iso)


elif page == "Reports":
    st.subheader("Reports & Exports")
    baselines = baseline_df(META)
    audits = audit_df(META)
    with sqlite3.connect(META) as con:
        exps = pd.read_sql_query("SELECT * FROM experiments ORDER BY id DESC", con)

    ok, msg = verify(META)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Baselines saved", len(baselines))
    c2.metric("Audit events", len(audits))
    c3.metric("Experiment rows", len(exps))
    c4.metric("Audit chain status", "Valid" if ok else "Broken")

    st.markdown("### Combined Forensic Report")
    st.write(
        "Export a consolidated investigation report containing database statistics, relational "
        "integrity checks, baseline inventory, SHA-256 audit verification, and benchmark history."
    )
    md_report, html_report = build_forensic_report(db, META, st.session_state.db_label)
    r1, r2, r3 = st.columns(3)
    r1.download_button(
        "Download Forensic Report (.md)",
        md_report.encode("utf-8"),
        "dbtrace_forensic_report.md",
        "text/markdown",
    )
    r2.download_button(
        "Download Forensic Report (.html)",
        html_report.encode("utf-8"),
        "dbtrace_forensic_report.html",
        "text/html",
    )
    cert = {
        "database_label": st.session_state.db_label,
        "audit_chain_valid": ok,
        "verification_message": msg,
        "baseline_count": len(baselines),
        "audit_event_count": len(audits),
        "experiment_record_count": len(exps),
    }
    r3.download_button(
        "Download Integrity Summary (.json)",
        json.dumps(cert, indent=2).encode("utf-8"),
        "dbtrace_integrity_summary.json",
        "application/json",
    )

    st.markdown("### Baseline inventory")
    st.dataframe(baselines, use_container_width=True, hide_index=True)
    if len(baselines):
        st.download_button(
            "Download baseline inventory",
            baselines.to_csv(index=False).encode("utf-8"),
            "dbtrace_baselines.csv",
            "text/csv",
        )

    st.markdown("### Audit history")
    st.dataframe(audits, use_container_width=True, hide_index=True)
    if len(audits):
        st.download_button(
            "Download audit history",
            audits.to_csv(index=False).encode("utf-8"),
            "dbtrace_audit.csv",
            "text/csv",
        )

    st.markdown("### Experiment history")
    st.dataframe(exps, use_container_width=True, hide_index=True)
    if len(exps):
        st.download_button(
            "Download experiment results",
            exps.to_csv(index=False).encode("utf-8"),
            "dbtrace_experiments.csv",
            "text/csv",
        )
