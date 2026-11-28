import re
from dataclasses import dataclass
from typing import List


@dataclass
class QueryIssue:
    severity: str  # "HIGH", "MEDIUM", "LOW"
    rule: str
    detail: str
    suggestion: str
    points: int


@dataclass
class AnalysisReport:
    risk_score: int  # 0 (safest) to 100 (highest risk)
    risk_level: str  # "Low", "Medium", "High"
    statement_types: List[str]
    issues: List[QueryIssue]
    is_mutating: bool


def _strip_sql_comments(sql: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", " ", sql, flags=re.DOTALL)
    no_line = re.sub(r"--[^\n]*", " ", no_block)
    return no_line


def analyze_sql_query(sql: str) -> AnalysisReport:
    cleaned = _strip_sql_comments(sql).strip()
    issues: List[QueryIssue] = []

    if not cleaned:
        return AnalysisReport(
            risk_score=0,
            risk_level="Low",
            statement_types=[],
            issues=[
                QueryIssue(
                    severity="LOW",
                    rule="Empty Query",
                    detail="No SQL statement was provided.",
                    suggestion="Enter a SELECT query or choose a sample query from the sidebar.",
                    points=0,
                )
            ],
            is_mutating=False,
        )

    statements = [s.strip() for s in cleaned.split(";") if s.strip()]
    statement_types: List[str] = []
    is_mutating = False

    for stmt in statements:
        first_match = re.match(r"^\s*([A-Za-z]+)", stmt)
        verb = first_match.group(1).upper() if first_match else "UNKNOWN"
        statement_types.append(verb)
        if verb in {"INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "TRUNCATE", "CREATE", "REPLACE"}:
            is_mutating = True

    if len(statements) > 1:
        issues.append(
            QueryIssue(
                severity="MEDIUM",
                rule="Multiple Statements in Batch",
                detail=f"Detected {len(statements)} SQL statements separated by semicolons.",
                suggestion="Run one statement at a time in production workflows to isolate side effects and errors.",
                points=15,
            )
        )

    for stmt in statements:
        upper = re.sub(r"\s+", " ", stmt).upper()

        if re.search(r"\b(DROP|TRUNCATE|ALTER)\b", upper):
            issues.append(
                QueryIssue(
                    severity="HIGH",
                    rule="Destructive DDL Statement",
                    detail="Statement drops or alters database objects/schemas.",
                    suggestion="Verify backups, confirm environment permissions, and avoid running DDL ad hoc.",
                    points=45,
                )
            )

        if re.search(r"\bDELETE\s+FROM\b", upper) and not re.search(r"\bWHERE\b", upper):
            issues.append(
                QueryIssue(
                    severity="HIGH",
                    rule="Unfiltered DELETE",
                    detail="DELETE statement has no WHERE clause and can wipe every row in the table.",
                    suggestion="Add a specific WHERE predicate and test with a matching SELECT query first.",
                    points=45,
                )
            )

        if re.search(r"\bUPDATE\b.+\bSET\b", upper) and not re.search(r"\bWHERE\b", upper):
            issues.append(
                QueryIssue(
                    severity="HIGH",
                    rule="Unfiltered UPDATE",
                    detail="UPDATE statement has no WHERE clause and can overwrite all rows.",
                    suggestion="Restrict affected records using a WHERE condition before executing.",
                    points=40,
                )
            )

        if re.search(r"\bSELECT\s+\*\b", upper):
            issues.append(
                QueryIssue(
                    severity="MEDIUM",
                    rule="Wildcard SELECT *",
                    detail="Selecting all columns transfers extra data and can break queries if schema columns change.",
                    suggestion="Specify only the required column names explicitly.",
                    points=15,
                )
            )

        if re.search(r"\bLIKE\s+'%", upper):
            issues.append(
                QueryIssue(
                    severity="MEDIUM",
                    rule="Leading Wildcard LIKE '%...'",
                    detail="A leading wildcard prevents standard B-tree index prefix lookups and forces full scans.",
                    suggestion="Use prefix matching ('term%') where possible or consider full-text search.",
                    points=15,
                )
            )

        if re.search(r"\b(CROSS\s+JOIN|NATURAL\s+JOIN)\b", upper):
            issues.append(
                QueryIssue(
                    severity="HIGH",
                    rule="Cartesian / Implicit Join",
                    detail="CROSS JOIN or NATURAL JOIN can multiply row counts unexpectedly or match unintended columns.",
                    suggestion="Use an explicit INNER/LEFT JOIN with a clear ON condition.",
                    points=30,
                )
            )

        if re.search(r"\bSELECT\b", upper) and not re.search(r"\b(LIMIT|GROUP\s+BY)\b", upper):
            issues.append(
                QueryIssue(
                    severity="LOW",
                    rule="Missing LIMIT Clause",
                    detail="Unbounded SELECT without LIMIT or aggregation can return large result sets.",
                    suggestion="Add a LIMIT clause (e.g., LIMIT 100) during exploratory queries.",
                    points=10,
                )
            )

    score = min(100, sum(item.points for item in issues))
    if score >= 45:
        level = "High"
    elif score >= 20:
        level = "Medium"
    else:
        level = "Low"

    return AnalysisReport(
        risk_score=score,
        risk_level=level,
        statement_types=statement_types,
        issues=issues,
        is_mutating=is_mutating,
    )