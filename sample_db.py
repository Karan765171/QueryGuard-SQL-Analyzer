import re
import sqlite3
from typing import Dict, List, Tuple

import pandas as pd


SAMPLE_QUERIES: Dict[str, str] = {
    "Safe Analytical Join (Low Risk)": """
SELECT
    c.full_name,
    c.tier,
    COUNT(o.order_id) AS total_orders,
    ROUND(SUM(o.amount_inr), 2) AS total_spend_inr
FROM customers c
JOIN orders o ON c.customer_id = o.customer_id
WHERE o.status = 'COMPLETED'
GROUP BY c.customer_id, c.full_name, c.tier
ORDER BY total_spend_inr DESC
LIMIT 20;
""".strip(),
    "Broad Scan & Wildcard LIKE (Medium Risk)": """
SELECT *
FROM api_logs
WHERE endpoint LIKE '%/v1/auth%'
ORDER BY latency_ms DESC;
""".strip(),
    "Unfiltered DELETE & DROP (High Risk)": """
DELETE FROM api_logs;
DROP TABLE payments;
""".strip(),
}


def create_demo_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    cursor = conn.cursor()

    cursor.executescript(
        """
        CREATE TABLE customers (
            customer_id INTEGER PRIMARY KEY,
            full_name TEXT NOT NULL,
            city TEXT NOT NULL,
            tier TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE orders (
            order_id INTEGER PRIMARY KEY,
            customer_id INTEGER NOT NULL,
            amount_inr REAL NOT NULL,
            status TEXT NOT NULL,
            order_date TEXT NOT NULL,
            FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
        );

        CREATE TABLE payments (
            payment_id INTEGER PRIMARY KEY,
            order_id INTEGER NOT NULL,
            method TEXT NOT NULL,
            paid_amount_inr REAL NOT NULL,
            status TEXT NOT NULL,
            FOREIGN KEY (order_id) REFERENCES orders(order_id)
        );

        CREATE TABLE api_logs (
            log_id INTEGER PRIMARY KEY,
            endpoint TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            latency_ms INTEGER NOT NULL,
            recorded_at TEXT NOT NULL
        );

        INSERT INTO customers VALUES
            (1, 'Aarav Sharma', 'Mumbai', 'Enterprise', '2025-02-14'),
            (2, 'Neha Kulkarni', 'Pune', 'Growth', '2025-04-02'),
            (3, 'Rohan Verma', 'Bengaluru', 'Starter', '2025-06-19'),
            (4, 'Diya Nair', 'Hyderabad', 'Enterprise', '2025-08-11'),
            (5, 'Kabir Joshi', 'Delhi', 'Growth', '2025-10-27');

        INSERT INTO orders VALUES
            (101, 1, 48500.0, 'COMPLETED', '2026-01-10'),
            (102, 1, 31200.0, 'COMPLETED', '2026-02-18'),
            (103, 2, 14900.0, 'COMPLETED', '2026-02-25'),
            (104, 3, 4500.0, 'PENDING', '2026-03-04'),
            (105, 4, 92000.0, 'COMPLETED', '2026-03-15'),
            (106, 5, 18750.0, 'CANCELLED', '2026-04-01');

        INSERT INTO payments VALUES
            (501, 101, 'UPI', 48500.0, 'SETTLED'),
            (502, 102, 'Card', 31200.0, 'SETTLED'),
            (503, 103, 'NetBanking', 14900.0, 'SETTLED'),
            (504, 105, 'Card', 92000.0, 'SETTLED');

        INSERT INTO api_logs VALUES
            (1, '/v1/auth/login', 200, 85, '2026-11-28 08:10:00'),
            (2, '/v1/auth/refresh', 200, 62, '2026-11-28 08:12:00'),
            (3, '/v1/pricing/simulate', 200, 210, '2026-11-28 08:15:00'),
            (4, '/v1/redact/scan', 422, 340, '2026-11-28 08:18:00'),
            (5, '/v1/auth/login', 401, 115, '2026-11-28 08:20:00');
        """
    )
    conn.commit()
    return conn


def sanitize_table_name(raw_name: str) -> str:
    base = re.sub(r"\.[^.]+$", "", raw_name)
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", base).strip("_").lower()
    if not cleaned:
        cleaned = "uploaded_table"
    if cleaned[0].isdigit():
        cleaned = f"t_{cleaned}"
    return cleaned


def load_csv_into_db(conn: sqlite3.Connection, df: pd.DataFrame, table_name: str) -> str:
    safe_name = sanitize_table_name(table_name)
    df.to_sql(safe_name, conn, if_exists="replace", index=False)
    conn.commit()
    return safe_name


def get_schema_summary(conn: sqlite3.Connection) -> List[Dict[str, object]]:
    tables_df = pd.read_sql_query(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;",
        conn,
    )
    schema_info: List[Dict[str, object]] = []
    for t_name in tables_df["name"].tolist():
        cols_df = pd.read_sql_query(f'PRAGMA table_info("{t_name}");', conn)
        count_df = pd.read_sql_query(f'SELECT COUNT(*) AS cnt FROM "{t_name}";', conn)
        row_count = int(count_df["cnt"].iloc[0])
        columns: List[Tuple[str, str]] = [
            (str(r["name"]), str(r["type"] or "ANY")) for _, r in cols_df.iterrows()
        ]
        schema_info.append(
            {
                "table": t_name,
                "rows": row_count,
                "columns": columns,
            }
        )
    return schema_info