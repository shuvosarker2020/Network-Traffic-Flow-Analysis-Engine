#!/usr/bin/env python3
"""
AegisFlow Historical & Sample Data Purge Utility
Clears all historical flow telemetry, report runs, spooled notifications,
and optionally resets pre-seeded sample devices/interfaces for clean production deployment.

Usage:
    python scripts/clear_historical_data.py
    python scripts/clear_historical_data.py --clear-sample-devices
"""

import os
import sys
import json
import glob
import shutil
import argparse
import yaml

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(BASE_DIR)
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)


def remove_file(path: str) -> bool:
    if os.path.exists(path):
        os.remove(path)
        print(f"  [DELETED] {path}")
        return True
    return False


def clear_directory_contents(dir_path: str) -> int:
    count = 0
    if not os.path.isdir(dir_path):
        return count
    for item in glob.glob(os.path.join(dir_path, "*")):
        if os.path.isfile(item):
            os.remove(item)
            count += 1
        elif os.path.isdir(item):
            shutil.rmtree(item)
            count += 1
    if count > 0:
        print(f"  [CLEANED] {dir_path}/ ({count} items removed)")
    return count


def clear_clickhouse(cfg: dict) -> None:
    try:
        import clickhouse_connect
        ch_cfg = cfg.get("storage", {}).get("clickhouse", {})
        client = clickhouse_connect.get_client(
            host=os.environ.get("CLICKHOUSE_HOST", ch_cfg.get("host", "localhost")),
            port=int(os.environ.get("CLICKHOUSE_PORT", ch_cfg.get("port", 8123))),
            username=ch_cfg.get("user", "default"),
            password=ch_cfg.get("password", ""),
            database=ch_cfg.get("database", "aegisflow"),
        )
        client.command("TRUNCATE TABLE IF EXISTS raw_flows")
        client.command("TRUNCATE TABLE IF EXISTS flows_5m_rollup")
        print("  [TRUNCATED] ClickHouse tables: raw_flows, flows_5m_rollup")
    except Exception as e:
        print(f"  [WARN] Could not truncate ClickHouse tables: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Purge all historical telemetry and sample data from AegisFlow."
    )
    parser.add_argument(
        "--clear-sample-devices",
        action="store_true",
        help="Also reset config/devices.json and config/interfaces.json to empty {} (auto-discovery only).",
    )
    parser.add_argument(
        "--clear-reports",
        action="store_true",
        help="Also reset saved report definitions in data/reports.json to empty {}.",
    )
    args = parser.parse_args()

    print("=" * 70)
    print("  AEGISFLOW HISTORICAL & SAMPLE DATA PURGE")
    print("=" * 70)
    print("[!] Make sure AegisFlow is STOPPED before running this script.")
    print("-" * 70)

    # Load config
    cfg = {}
    if os.path.exists("config/config.yaml"):
        with open("config/config.yaml", "r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}

    # 1. Remove DuckDB databases & WAL files
    duckdb_path = cfg.get("storage", {}).get("duckdb", {}).get("path", "data/aegisflow.duckdb")
    db_files = [
        duckdb_path,
        f"{duckdb_path}.wal",
        f"{duckdb_path}.tmp",
        "data/test_flows.duckdb",
        "data/test_flows.duckdb.wal",
    ]
    for fpath in db_files:
        remove_file(fpath)

    # 2. If ClickHouse is configured, truncate tables
    engine = os.environ.get("STORAGE_ENGINE", cfg.get("storage", {}).get("engine", "duckdb")).lower()
    if engine == "clickhouse":
        clear_clickhouse(cfg)

    # 3. Clear historical report run logs & spooled files
    remove_file("data/report_runs.json")
    clear_directory_contents("data/spooled_emails")
    clear_directory_contents("reports/spool")
    clear_directory_contents("reports/generated")

    # 4. Optionally reset saved reports
    if args.clear_reports:
        with open("data/reports.json", "w", encoding="utf-8") as f:
            json.dump({}, f, indent=2)
        print("  [RESET]   data/reports.json -> {}")

    # 5. Optionally reset sample devices & interfaces
    if args.clear_sample_devices:
        for cfg_file in ("config/devices.json", "config/interfaces.json"):
            with open(cfg_file, "w", encoding="utf-8") as f:
                json.dump({}, f, indent=2)
            print(f"  [RESET]   {cfg_file} -> {{}}")

    print("-" * 70)
    print("[OK] Purge complete. AegisFlow is clean and ready for live router telemetry.")
    print("=" * 70)


if __name__ == "__main__":
    main()
