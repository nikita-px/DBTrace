"""Headless CLI entrypoint for DBTrace (`python -m dbtrace`)."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from dbtrace.core import (
    build_forensic_report,
    check_relational_integrity,
    init_meta,
    list_objects,
    row_count,
    verify,
)
from dbtrace.demo_data import create_demo_database, ensure_demo_views
from dbtrace.experiments import run_comparative_experiment


def _default_paths() -> tuple[Path, Path]:
    work = Path.cwd() / "workspace"
    return work / "commerce_demo.sqlite", work / "dbtrace_metadata.sqlite"


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and run DBTrace commands headlessly."""
    default_db, default_meta = _default_paths()
    parser = argparse.ArgumentParser(
        prog="python -m dbtrace",
        description="DBTrace headless CLI for integrity checks, experiments, and forensic reports.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sum = sub.add_parser("summary", help="Inspect database objects and relational rules.")
    p_sum.add_argument("--db", default=str(default_db), help="Path to SQLite database.")

    p_ver = sub.add_parser("verify", help="Verify the SHA-256 audit event chain.")
    p_ver.add_argument("--meta", default=str(default_meta), help="Path to metadata SQLite DB.")

    p_exp = sub.add_parser("experiment", help="Run a multi-seed comparative benchmark.")
    p_exp.add_argument("--n", type=int, default=1000, help="Number of synthetic records.")
    p_exp.add_argument("--pct", type=int, default=5, help="Injected anomaly percentage.")
    p_exp.add_argument("--seeds", type=int, default=5, help="Number of random seeds.")
    p_exp.add_argument("--start-seed", type=int, default=17, help="Initial random seed.")

    p_rep = sub.add_parser("report", help="Export a combined Markdown or HTML forensic report.")
    p_rep.add_argument("--db", default=str(default_db), help="Path to SQLite database.")
    p_rep.add_argument("--meta", default=str(default_meta), help="Path to metadata SQLite DB.")
    p_rep.add_argument("--out", default="dbtrace_report.md", help="Output .md or .html path.")

    args = parser.parse_args(argv)

    if args.command == "summary":
        db_path = Path(args.db)
        if not db_path.exists():
            create_demo_database(db_path)
        else:
            ensure_demo_views(db_path)
        print(f"Database: {db_path}")
        for obj in list_objects(db_path, include_views=True):
            cnt = row_count(db_path, obj["name"])
            print(f"  - [{obj['type'].upper()}] {obj['name']}: {cnt:,} rows")
        rel = check_relational_integrity(db_path)
        print("\nRelational Integrity Checks:")
        print(rel["checks"].to_string(index=False))
        return 0 if rel["issues"].empty else 2

    if args.command == "verify":
        meta_path = Path(args.meta)
        meta_path.parent.mkdir(parents=True, exist_ok=True)
        init_meta(meta_path)
        ok, msg = verify(meta_path)
        print(("PASS: " if ok else "FAIL: ") + msg)
        return 0 if ok else 1

    if args.command == "experiment":
        seeds = [args.start_seed + i for i in range(args.seeds)]
        res = run_comparative_experiment(seeds=seeds, n=args.n, anomaly_pct=args.pct)
        summary = res["summary"]
        cols = [
            "method",
            "Precision (mean)",
            "Recall (mean)",
            "F1-score (mean)",
            "FPR (mean)",
            "Runtime (ms) (mean)",
        ]
        print(summary[cols].to_string(index=False))
        return 0

    if args.command == "report":
        db_path = Path(args.db)
        meta_path = Path(args.meta)
        if not db_path.exists():
            create_demo_database(db_path)
        meta_path.parent.mkdir(parents=True, exist_ok=True)
        init_meta(meta_path)
        md_text, html_text = build_forensic_report(db_path, meta_path, db_path.name)
        out_path = Path(args.out)
        content = html_text if out_path.suffix.lower() in {".html", ".htm"} else md_text
        out_path.write_text(content, encoding="utf-8")
        print(f"Wrote forensic report to {out_path}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
