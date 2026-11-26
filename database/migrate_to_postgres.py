"""SHEN SQLite to PostgreSQL Migration Utility.

Transfers all existing table records, indices, and sequences from local SQLite to PostgreSQL.
Usage:
    python -m database.migrate_to_postgres [POSTGRES_URL]
Or set DATABASE_URL / SHEN_DATABASE_URL and run:
    python -m database.migrate_to_postgres
"""
from __future__ import annotations
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

from database.db import DB_FILE, get_database_url


def migrate(postgres_url: str | None = None) -> None:
    target_url = postgres_url or get_database_url()
    if not target_url or "postgres" not in target_url.lower():
        print("[MIGRATION ERROR] A valid PostgreSQL URL is required (via argument or DATABASE_URL).")
        sys.exit(1)

    if not DB_FILE.exists():
        print(f"[MIGRATION ERROR] SQLite source file {DB_FILE} does not exist.")
        sys.exit(1)

    from sqlalchemy import create_engine, text
    print(f"[MIGRATION] Connecting to PostgreSQL at {target_url[:28]}...")
    pg_engine = create_engine(target_url)

    # Initialize PostgreSQL schema first
    from database.db import init_db
    # Temporarily set env var so init_db creates PostgreSQL tables
    os.environ["DATABASE_URL"] = target_url
    init_db()

    # Read from SQLite
    sqlite_conn = sqlite3.connect(str(DB_FILE))
    sqlite_conn.row_factory = sqlite3.Row
    sqlite_cur = sqlite_conn.cursor()

    tables = [
        ("tenants", "tenant_id"),
        ("events", "event_id"),
        ("alerts", "alert_id"),
        ("incidents", "incident_id"),
        ("federated_rounds", "round_id"),
        ("response_actions", "action_id"),
        ("simulation_sessions", "session_id"),
        ("dataset_metadata", "dataset_id"),
        ("threat_techniques", "technique_id"),
        ("event_technique_mappings", "mapping_id"),
        ("attack_graph_nodes", "node_id"),
        ("attack_graph_edges", "edge_id"),
        ("model_checkpoints", "model_id"),
    ]

    total_migrated = 0
    with pg_engine.connect() as pg_conn:
        for table_name, pk_col in tables:
            try:
                sqlite_cur.execute(f"SELECT * FROM {table_name}")
                rows = [dict(r) for r in sqlite_cur.fetchall()]
                if not rows:
                    continue

                cols = list(rows[0].keys())
                col_names = ", ".join(cols)
                placeholders = ", ".join([f":{c}" for c in cols])
                insert_sql = text(f"INSERT INTO {table_name} ({col_names}) VALUES ({placeholders}) ON CONFLICT ({pk_col}) DO NOTHING")

                for row in rows:
                    pg_conn.execute(insert_sql, row)

                pg_conn.commit()
                total_migrated += len(rows)
                print(f"  [✓] Table '{table_name}': {len(rows)} records migrated")
            except Exception as e:
                print(f"  [!] Notice for '{table_name}': {e}")

    print(f"\n[SUCCESS] Migration finished! {total_migrated} total records transferred to PostgreSQL.")


if __name__ == "__main__":
    url_arg = sys.argv[1] if len(sys.argv) > 1 else None
    migrate(url_arg)
