"""Standalone DuckDB reader and CSV exporter for crab-ill JSONL results."""

import sys
from typing import Optional

import duckdb


def import_jsonl_to_duckdb(jsonl_path: str, db_path: str) -> int:
    """Load a JSONL scan file into a persistent DuckDB table and return row count."""
    with duckdb.connect(db_path) as con:
        con.execute(
            """
            CREATE OR REPLACE TABLE scans AS
            SELECT * FROM read_json_auto(?)
            """,
            [jsonl_path],
        )
        row = con.execute("SELECT COUNT(*) FROM scans").fetchone()
        return int(row[0]) if row else 0


def export_summary_csv(jsonl_path: str, csv_path: str) -> None:
    """Export a flat, readable summary CSV directly from a JSONL file."""
    with duckdb.connect() as con:
        con.execute(
            """
            COPY (
                SELECT
                    domain,
                    source,
                    depth,
                    classification.category AS category,
                    classification.confidence AS confidence,
                    dnsx.active AS active,
                    array_to_string(dnsx.ips, ', ') AS ips,
                    rdap.registrar AS registrar,
                    rdap.created AS created,
                    whois.country AS country,
                    crtsh.cert_count AS cert_count,
                    scanned_at
                FROM read_json_auto(?)
            ) TO ? (HEADER, DELIMITER ',')
            """,
            [jsonl_path, csv_path],
        )


def find_shared_ips(jsonl_path: str, min_domains: int = 2) -> list[tuple]:
    """Return IPs shared by at least min_domains discovered domains."""
    with duckdb.connect() as con:
        return con.execute(
            """
            SELECT ip, COUNT(*) AS domain_count, list(domain) AS domains
            FROM read_json_auto(?), UNNEST(dnsx.ips) AS t(ip)
            GROUP BY ip
            HAVING COUNT(*) >= ?
            ORDER BY domain_count DESC
            """,
            [jsonl_path, min_domains],
        ).fetchall()


if __name__ == "__main__":
    # Usage: python duckdb_report.py output/results.jsonl [output/summary.csv]
    src = sys.argv[1] if len(sys.argv) > 1 else "output/results.jsonl"
    out_csv: Optional[str] = sys.argv[2] if len(sys.argv) > 2 else "output/summary.csv"

    export_summary_csv(src, out_csv)
    print(f"Exported summary CSV to {out_csv}")

    clusters = find_shared_ips(src)
    if clusters:
        print(f"Shared IP clusters ({len(clusters)}):")
        for ip, count, domains in clusters:
            print(f"  {ip}: {count} domain(s) -> {', '.join(domains)}")
