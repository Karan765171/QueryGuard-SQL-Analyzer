import sqlite3
import time

import pandas as pd
import streamlit as st

from analyzer import analyze_sql_query
from sample_db import (
    SAMPLE_QUERIES,
    create_demo_connection,
    get_schema_summary,
    load_csv_into_db,
)

st.set_page_config(page_title="QueryGuard — SQL Analyzer & Sandbox", layout="wide")


def get_connection() -> sqlite3.Connection:
    if "db_conn" not in st.session_state:
        st.session_state["db_conn"] = create_demo_connection()
    return st.session_state["db_conn"]


if "sql_input" not in st.session_state:
    st.session_state["sql_input"] = SAMPLE_QUERIES["Safe Analytical Join (Low Risk)"]

conn = get_connection()

st.title("QueryGuard — SQL Query Analyzer, Schema Explorer & Risk Scorer")
st.caption("Test SQL queries against a live SQLite sandbox, inspect table schemas, and audit queries for risk and performance anti-patterns.")

with st.sidebar:
    st.header("1. Sample Queries")
    chosen_sample = st.selectbox("Load a preset query", options=list(SAMPLE_QUERIES.keys()))
    if st.button("Load Query into Editor", use_container_width=True):
        st.session_state["sql_input"] = SAMPLE_QUERIES[chosen_sample]
        st.rerun()

    st.header("2. Upload CSV Table")
    uploaded_csv = st.file_uploader("Add CSV as a SQLite table", type=["csv"])
    if uploaded_csv is not None:
        try:
            csv_df = pd.read_csv(uploaded_csv)
            created_table = load_csv_into_db(conn, csv_df, uploaded_csv.name)
            st.success(f"Loaded `{created_table}` ({len(csv_df)} rows).")
        except Exception as exc:
            st.error(f"Could not load CSV: {exc}")

    if st.button("Reset Demo Database", use_container_width=True):
        st.session_state["db_conn"].close()
        st.session_state["db_conn"] = create_demo_connection()
        st.success("Demo database reset.")
        st.rerun()

    st.header("3. Execution Guardrail")
    block_mutating = st.checkbox("Block mutating/DDL statements (Safe Read-Only Mode)", value=True)

schema_list = get_schema_summary(conn)

with st.expander("Database Schema Explorer", expanded=True):
    if not schema_list:
        st.info("No tables available in database.")
    else:
        cols = st.columns(min(len(schema_list), 4))
        for idx, tbl in enumerate(schema_list):
            with cols[idx % len(cols)]:
                st.markdown(f"**`{tbl['table']}`** ({tbl['rows']} rows)")
                col_lines = "\n".join([f"- `{c_name}` ({c_type})" for c_name, c_type in tbl["columns"]])
                st.markdown(col_lines)

sql_query = st.text_area(
    "SQL Query Editor",
    key="sql_input",
    height=190,
    help="Write SQLite-compatible SQL queries and click Run & Audit Query.",
)

run_clicked = st.button("Run & Audit Query", type="primary")

report = analyze_sql_query(sql_query)

st.subheader("Static Risk & Anti-Pattern Audit")
m1, m2, m3 = st.columns(3)
m1.metric("Risk Score", f"{report.risk_score} / 100")
m2.metric("Risk Level", report.risk_level)
m3.metric("Statements Detected", ", ".join(report.statement_types) if report.statement_types else "None")

if report.issues:
    issues_df = pd.DataFrame(
        [
            {
                "Severity": item.severity,
                "Rule": item.rule,
                "Finding": item.detail,
                "Recommended Fix": item.suggestion,
            }
            for item in report.issues
        ]
    )
    st.dataframe(issues_df, use_container_width=True, hide_index=True)
else:
    st.success("No static risk or performance anti-patterns detected.")

if run_clicked:
    st.subheader("Query Execution Output")
    if not sql_query.strip():
        st.warning("Please enter a SQL query before executing.")
    elif block_mutating and report.is_mutating:
        st.error(
            "Execution blocked by Safe Read-Only Mode because the query contains a mutating or DDL statement. "
            "Uncheck **Block mutating/DDL statements** in the sidebar to allow writes."
        )
    else:
        start_t = time.perf_counter()
        try:
            cursor = conn.cursor()
            statements = [s.strip() for s in sql_query.strip().split(";") if s.strip()]
            last_result_df = None
            total_affected = 0

            for stmt in statements:
                cursor.execute(stmt)
                if cursor.description is not None:
                    rows = cursor.fetchall()
                    col_names = [desc[0] for desc in cursor.description]
                    last_result_df = pd.DataFrame(rows, columns=col_names)
                else:
                    total_affected += max(cursor.rowcount, 0)

            conn.commit()
            elapsed_ms = (time.perf_counter() - start_t) * 1000

            if last_result_df is not None:
                st.caption(f"Returned {len(last_result_df)} row(s) in {elapsed_ms:.2f} ms")
                st.dataframe(last_result_df, use_container_width=True, hide_index=True)
                csv_export = last_result_df.to_csv(index=False).encode("utf-8")
                st.download_button(
                    label="Download Query Results (CSV)",
                    data=csv_export,
                    file_name="queryguard_results.csv",
                    mime="text/csv",
                )
            else:
                st.success(f"Statement(s) executed in {elapsed_ms:.2f} ms. Rows affected: {total_affected}.")
        except Exception as exc:
            st.error(f"SQL execution error: {exc}")