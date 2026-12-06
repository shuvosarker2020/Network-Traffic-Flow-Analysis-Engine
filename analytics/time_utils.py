"""
UTC Timestamp Helpers for AegisFlow Columnar Queries
Ensures all SQL time predicates use naive UTC TIMESTAMP literals matching raw_flows.timestamp,
enabling DuckDB min/max row-group zonemap pruning and avoiding server timezone mismatches.
"""

from datetime import datetime, timedelta, timezone


def utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc_cutoff_sql(minutes: int = 0, days: int = 0) -> str:
    dt = utc_now_naive() - timedelta(minutes=minutes, days=days)
    return f"TIMESTAMP '{dt.strftime('%Y-%m-%d %H:%M:%S')}'"
