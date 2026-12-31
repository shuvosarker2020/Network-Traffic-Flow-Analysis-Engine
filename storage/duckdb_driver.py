"""
DuckDB Columnar OLAP Driver for AegisFlow
High-throughput vectorized analytical engine capable of processing millions of flows with zero server setup.
"""

import duckdb
import os
import socket
import time
import datetime
import threading
import logging
from contextlib import contextmanager
from typing import List, Dict, Any, Optional
from storage.engine import BaseStorageEngine


def _normalize_dst_prefix(ip_str: str) -> str:
    """Fast C-level prefix normalization: /24 for IPv4, canonical /48 for IPv6."""
    s = str(ip_str or "").strip()
    if ":" in s:
        try:
            raw = socket.inet_pton(socket.AF_INET6, s.split("/", 1)[0])
            return socket.inet_ntop(socket.AF_INET6, raw[:6] + b"\x00" * 10) + "/48"
        except OSError:
            return s
    if s.count(".") == 3:
        return s.rsplit(".", 1)[0] + ".0/24"
    return s


def _to_utc_naive(ts: Any) -> datetime.datetime:
    """Convert epoch/datetime values into naive UTC datetimes for DuckDB TIMESTAMP columns."""
    if isinstance(ts, (int, float)):
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).replace(tzinfo=None)
    if isinstance(ts, datetime.datetime):
        if ts.tzinfo is not None:
            return ts.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        return ts
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

logger = logging.getLogger("AegisFlow.Storage.DuckDB")


class _ReadWriteLock:
    """Strict mutex lock (RLock) serializing all DuckDB operations to prevent 'Resource In Use' errors."""
    def __init__(self):
        self._lock = threading.RLock()

    @contextmanager
    def read_lock(self):
        with self._lock:
            yield

    @contextmanager
    def write_lock(self):
        with self._lock:
            yield


class DuckDBStorageEngine(BaseStorageEngine):
    def __init__(self, db_path: str = "data/aegisflow.duckdb", threads: int = 4, read_only: bool = False):
        self.db_path = db_path
        self.read_only = read_only
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._rwlock = _ReadWriteLock()
        self.lock = self._rwlock._lock
        self._raw_flows_cols = None
        self._agg_1m_cols = None
        
        # Connect to DuckDB database (auto-recover if an abrupt kill left a mismatched WAL file)
        try:
            self.con = duckdb.connect(database=self.db_path, read_only=read_only)
        except Exception as e:
            wal_path = f"{self.db_path}.wal"
            if not read_only and "wal" in str(e).lower() and os.path.exists(wal_path):
                logger.warning(f"Removing mismatched DuckDB WAL file {wal_path}: {e}")
                os.remove(wal_path)
                self.con = duckdb.connect(database=self.db_path, read_only=read_only)
            else:
                raise
        self.con.execute(f"PRAGMA threads={threads};")
        self.con.execute("PRAGMA memory_limit='4GB';")
        try:
            self.con.execute("PRAGMA preserve_insertion_order=false;")
        except Exception:
            pass
        try:
            self.con.execute("PRAGMA max_temp_directory_size='16GB';")
        except Exception:
            pass
        if not read_only:
            self._init_schema()
        self._init_macros()

    _MACRO_DEFS = """
        CREATE OR REPLACE {scope}MACRO ipv6_expand(ip) AS (
            CASE WHEN strpos(ip, ':') = 0 THEN NULL
            WHEN strpos(ip, '::') = 0 THEN lower(ip)
            ELSE (
                WITH p AS (
                    SELECT
                        split_part(lower(ip), '::', 1) AS ls,
                        split_part(lower(ip), '::', 2) AS rs
                ), c AS (
                    SELECT
                        ls, rs,
                        CASE WHEN ls = '' THEN 0 ELSE len(ls) - len(replace(ls, ':', '')) + 1 END AS lc,
                        CASE WHEN rs = '' THEN 0 ELSE len(rs) - len(replace(rs, ':', '')) + 1 END AS rc
                    FROM p
                )
                SELECT trim(
                    (CASE WHEN ls = '' THEN '' ELSE ls || ':' END) ||
                    repeat('0:', GREATEST(0, 8 - lc - rc)) ||
                    rs,
                    ':'
                ) FROM c
            ) END
        );
        CREATE OR REPLACE {scope}MACRO ipv6_hex32(ip) AS (
            CASE WHEN strpos(ip, ':') = 0 THEN NULL
            ELSE (
                SELECT
                    lpad(split_part(e, ':', 1), 4, '0') ||
                    lpad(split_part(e, ':', 2), 4, '0') ||
                    lpad(split_part(e, ':', 3), 4, '0') ||
                    lpad(split_part(e, ':', 4), 4, '0') ||
                    lpad(split_part(e, ':', 5), 4, '0') ||
                    lpad(split_part(e, ':', 6), 4, '0') ||
                    lpad(split_part(e, ':', 7), 4, '0') ||
                    lpad(split_part(e, ':', 8), 4, '0')
                FROM (SELECT ipv6_expand(split_part(ip, '/', 1)) AS e)
            ) END
        );
        CREATE OR REPLACE {scope}MACRO ipv6_prefix48(ip) AS (
            CASE WHEN strpos(ip, ':') = 0 THEN NULL
            ELSE (
                SELECT
                    CASE
                        WHEN h1 = '0' AND h2 = '0' AND h3 = '0' THEN '::/48'
                        WHEN h2 = '0' AND h3 = '0' THEN h1 || '::/48'
                        WHEN h3 = '0' THEN h1 || ':' || h2 || '::/48'
                        ELSE h1 || ':' || h2 || ':' || h3 || '::/48'
                    END
                FROM (
                    SELECT
                        coalesce(nullif(ltrim(split_part(e, ':', 1), '0'), ''), '0') AS h1,
                        coalesce(nullif(ltrim(split_part(e, ':', 2), '0'), ''), '0') AS h2,
                        coalesce(nullif(ltrim(split_part(e, ':', 3), '0'), ''), '0') AS h3
                    FROM (SELECT ipv6_expand(split_part(ip, '/', 1)) AS e)
                )
            ) END
        );
        CREATE OR REPLACE {scope}MACRO ipv6_prefix32(ip) AS (
            CASE WHEN strpos(ip, ':') = 0 THEN NULL
            ELSE (
                SELECT
                    CASE
                        WHEN h1 = '0' AND h2 = '0' THEN '::/32'
                        WHEN h2 = '0' THEN h1 || '::/32'
                        ELSE h1 || ':' || h2 || '::/32'
                    END
                FROM (
                    SELECT
                        coalesce(nullif(ltrim(split_part(e, ':', 1), '0'), ''), '0') AS h1,
                        coalesce(nullif(ltrim(split_part(e, ':', 2), '0'), ''), '0') AS h2
                    FROM (SELECT ipv6_expand(split_part(ip, '/', 1)) AS e)
                )
            ) END
        );
        CREATE OR REPLACE {scope}MACRO ip_prefix_default(ip) AS (
            CASE
                WHEN strpos(ip, ':') > 0 THEN ipv6_prefix48(ip)
                WHEN strpos(ip, '.') > 0 THEN split_part(ip, '.', 1) || '.' || split_part(ip, '.', 2) || '.' || split_part(ip, '.', 3) || '.0/24'
                ELSE ip
            END
        );
        CREATE OR REPLACE {scope}MACRO ip_prefix_supernet(ip) AS (
            CASE
                WHEN strpos(ip, ':') > 0 THEN ipv6_prefix32(ip)
                WHEN strpos(ip, '.') > 0 THEN split_part(ip, '.', 1) || '.' || split_part(ip, '.', 2) || '.0.0/16'
                ELSE ip
            END
        );
        CREATE OR REPLACE {scope}MACRO ip_prefix_host(ip) AS (
            CASE
                WHEN strpos(ip, ':') > 0 THEN split_part(ip, '/', 1) || '/128'
                ELSE split_part(ip, '/', 1) || '/32'
            END
        );
    """

    def _init_macros(self):
        """Registers zero-lambda dual-stack IPv4/IPv6 SQL macros (persisted in main for RW, TEMP for RO)."""
        with self.lock:
            scope = "TEMP " if self.read_only else ""
            self.con.execute(self._MACRO_DEFS.format(scope=scope))

    def _init_schema(self):
        with self.lock:
            # 1. Raw Flows Columnar Table
            self.con.execute("""
            CREATE TABLE IF NOT EXISTS raw_flows (
                timestamp TIMESTAMP,
                device_id VARCHAR,
                device_name VARCHAR,
                vendor VARCHAR,
                site VARCHAR,
                in_ifindex INTEGER,
                in_if_name VARCHAR,
                out_ifindex INTEGER,
                out_if_name VARCHAR,
                src_ip VARCHAR,
                dst_ip VARCHAR,
                next_hop VARCHAR,
                src_port INTEGER,
                dst_port INTEGER,
                protocol INTEGER,
                tcp_flags INTEGER,
                tos INTEGER,
                dscp INTEGER,
                dscp_name VARCHAR,
                qos_class VARCHAR,
                src_as BIGINT,
                src_as_name VARCHAR,
                dst_as BIGINT,
                dst_as_name VARCHAR,
                dst_as_category VARCHAR,
                src_country VARCHAR,
                src_city VARCHAR,
                src_cloud VARCHAR,
                src_lat DOUBLE,
                src_lon DOUBLE,
                dst_country VARCHAR,
                dst_city VARCHAR,
                dst_cloud VARCHAR,
                dst_lat DOUBLE,
                dst_lon DOUBLE,
                application VARCHAR,
                app_category VARCHAR,
                flow_direction VARCHAR,
                upstream_provider VARCHAR,
                service_name VARCHAR,
                packets BIGINT,
                bytes BIGINT,
                duration_ms INTEGER,
                sampling_rate INTEGER
            );
            """)

            # 2. 5-Minute Rollup Table (for Capacity Planning & 95th Percentile)
            self.con.execute("""
            CREATE TABLE IF NOT EXISTS flows_5m_rollup (
                bucket_5m TIMESTAMP,
                device_id VARCHAR,
                in_ifindex INTEGER,
                out_ifindex INTEGER,
                src_as BIGINT,
                dst_as BIGINT,
                application VARCHAR,
                dscp_name VARCHAR,
                flow_direction VARCHAR,
                total_bytes BIGINT,
                total_packets BIGINT,
                flow_count BIGINT
            );
            """)

            # 3. Security & Anomaly Alerts Table
            self.con.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id VARCHAR PRIMARY KEY,
                timestamp TIMESTAMP,
                category VARCHAR,
                severity VARCHAR,
                title VARCHAR,
                description VARCHAR,
                target_ip VARCHAR,
                source_ip VARCHAR,
                metric_value DOUBLE,
                threshold DOUBLE,
                status VARCHAR,
                mitigation_status VARCHAR
            );
            """)

            # 4. Interface SNMP & Utilization History Table
            self.con.execute("""
            CREATE TABLE IF NOT EXISTS interface_snmp_history (
                timestamp TIMESTAMP,
                device_id VARCHAR,
                device_ip VARCHAR,
                if_index INTEGER,
                if_name VARCHAR,
                if_alias VARCHAR,
                speed_bps BIGINT,
                in_mbps DOUBLE,
                out_mbps DOUBLE,
                in_util_pct DOUBLE,
                out_util_pct DOUBLE
            );
            """)

            # Drop ART indexes on raw_flows so bulk inserts run at maximum columnar speed (DuckDB zonemaps prune timestamp natively)
            for old_idx in ("idx_flows_ts", "idx_flows_dev", "idx_flows_src_dst", "idx_flows_as"):
                try:
                    self.con.execute(f"DROP INDEX IF EXISTS {old_idx};")
                except Exception:
                    pass
            self.con.execute("CREATE INDEX IF NOT EXISTS idx_if_hist ON interface_snmp_history(device_id, if_index, timestamp);")

            # Schema migration for Upstream Provider & Service
            try:
                self.con.execute("ALTER TABLE raw_flows ADD COLUMN IF NOT EXISTS upstream_provider VARCHAR;")
                self.con.execute("ALTER TABLE raw_flows ADD COLUMN IF NOT EXISTS service_name VARCHAR;")
            except Exception:
                pass

            try:
                self._raw_flows_cols = [
                    r[1] for r in self.con.execute("PRAGMA table_info(raw_flows)").fetchall()
                ]
            except Exception:
                self._raw_flows_cols = None

            # 5. 1-Minute Pre-Aggregated Rollup Table (prevents multi-GB DuckDB query spills)
            self.con.execute("""
            CREATE TABLE IF NOT EXISTS flows_1m_agg (
                timestamp TIMESTAMP,
                device_id VARCHAR,
                device_name VARCHAR,
                vendor VARCHAR,
                site VARCHAR,
                in_ifindex INTEGER,
                in_if_name VARCHAR,
                out_ifindex INTEGER,
                out_if_name VARCHAR,
                src_as BIGINT,
                src_as_name VARCHAR,
                dst_as BIGINT,
                dst_as_name VARCHAR,
                dst_as_category VARCHAR,
                src_country VARCHAR,
                dst_country VARCHAR,
                dst_cloud VARCHAR,
                dst_prefix24 VARCHAR,
                application VARCHAR,
                app_category VARCHAR,
                flow_direction VARCHAR,
                upstream_provider VARCHAR,
                service_name VARCHAR,
                packets BIGINT,
                bytes BIGINT,
                flow_count BIGINT
            );
            """)
            try:
                self._agg_1m_cols = [
                    r[1] for r in self.con.execute("PRAGMA table_info(flows_1m_agg)").fetchall()
                ]
            except Exception:
                self._agg_1m_cols = None

            # 6. Lightweight 1-Minute Source-Prefix Rollup Table (enables 90-day Source Prefix Peak BW)
            self.con.execute("""
            CREATE TABLE IF NOT EXISTS src_prefix_1m_agg (
                timestamp TIMESTAMP,
                device_id VARCHAR,
                in_ifindex INTEGER,
                out_ifindex INTEGER,
                src_prefix24 VARCHAR,
                packets BIGINT,
                bytes BIGINT,
                flow_count BIGINT
            );
            """)

            # 7. 1-Hour Pre-Aggregated Rollup Tables (~60x smaller & faster for 7d/15d/30d/90d queries)
            self.con.execute("""
            CREATE TABLE IF NOT EXISTS flows_1h_agg (
                timestamp TIMESTAMP,
                device_id VARCHAR,
                device_name VARCHAR,
                vendor VARCHAR,
                site VARCHAR,
                in_ifindex INTEGER,
                in_if_name VARCHAR,
                out_ifindex INTEGER,
                out_if_name VARCHAR,
                src_as BIGINT,
                src_as_name VARCHAR,
                dst_as BIGINT,
                dst_as_name VARCHAR,
                dst_as_category VARCHAR,
                src_country VARCHAR,
                dst_country VARCHAR,
                dst_cloud VARCHAR,
                dst_prefix24 VARCHAR,
                application VARCHAR,
                app_category VARCHAR,
                flow_direction VARCHAR,
                upstream_provider VARCHAR,
                service_name VARCHAR,
                packets BIGINT,
                bytes BIGINT,
                flow_count BIGINT
            );
            """)

            self.con.execute("""
            CREATE TABLE IF NOT EXISTS src_prefix_1h_agg (
                timestamp TIMESTAMP,
                device_id VARCHAR,
                in_ifindex INTEGER,
                out_ifindex INTEGER,
                src_prefix24 VARCHAR,
                packets BIGINT,
                bytes BIGINT,
                flow_count BIGINT
            );
            """)

            # 8. Lightweight completed-hour watermark table (zero-scan hourly rollup tracking)
            self.con.execute("""
            CREATE TABLE IF NOT EXISTS rollup_completed_hours (
                hour_ts TIMESTAMP PRIMARY KEY,
                pruned BOOLEAN DEFAULT FALSE
            );
            """)
            try:
                self.con.execute("ALTER TABLE rollup_completed_hours ADD COLUMN IF NOT EXISTS pruned BOOLEAN DEFAULT FALSE;")
            except Exception:
                pass

    def insert_flows(self, records: List[Dict[str, Any]]) -> int:
        if not records:
            return 0

        # Build columnar arrays for ultra-fast vectorized bulk ingestion
        cols = [
            "timestamp", "device_id", "device_name", "vendor", "site",
            "in_ifindex", "in_if_name", "out_ifindex", "out_if_name",
            "src_ip", "dst_ip", "next_hop",
            "src_port", "dst_port", "protocol", "tcp_flags", "tos", "dscp", "dscp_name", "qos_class",
            "src_as", "src_as_name", "dst_as", "dst_as_name", "dst_as_category",
            "src_country", "src_city", "src_cloud", "src_lat", "src_lon",
            "dst_country", "dst_city", "dst_cloud", "dst_lat", "dst_lon",
            "application", "app_category", "flow_direction",
            "upstream_provider", "service_name",
            "packets", "bytes", "duration_ms", "sampling_rate"
        ]

        rows = []
        agg_map: Dict[tuple, list] = {}
        src_agg_map: Dict[tuple, list] = {}
        for r in records:
            ts = _to_utc_naive(r.get("timestamp"))
            dev_id = r.get("device_id", "unknown")
            dev_name = r.get("device_name", "")
            vendor = r.get("vendor", "Generic")
            site = r.get("site", "Default")
            in_ifindex = r.get("in_ifindex", 0)
            in_if_name = r.get("in_if_name", "")
            out_ifindex = r.get("out_ifindex", 0)
            out_if_name = r.get("out_if_name", "")
            dst_ip = r.get("dst_ip", "0.0.0.0")
            src_as = r.get("src_as", 0)
            src_as_name = r.get("src_as_name", "")
            dst_as = r.get("dst_as", 0)
            dst_as_name = r.get("dst_as_name", "")
            dst_as_category = r.get("dst_as_category", "")
            src_country = r.get("src_country", "UN")
            dst_country = r.get("dst_country", "UN")
            dst_cloud = r.get("dst_cloud", "Internet")
            application = r.get("application", "Unknown")
            app_category = r.get("app_category", "General")
            flow_direction = r.get("flow_direction", "External")
            upstream_provider = r.get("upstream_provider", "Default Transit")
            service_name = r.get("service_name", "IPT")
            packets = int(r.get("packets", 0))
            bytes_v = int(r.get("bytes", 0))

            rows.append([
                ts,
                dev_id,
                dev_name,
                vendor,
                site,
                in_ifindex,
                in_if_name,
                out_ifindex,
                out_if_name,
                r.get("src_ip", "0.0.0.0"),
                dst_ip,
                r.get("next_hop", "0.0.0.0"),
                r.get("src_port", 0),
                r.get("dst_port", 0),
                r.get("protocol", 0),
                r.get("tcp_flags", 0),
                r.get("tos", 0),
                r.get("dscp", 0),
                r.get("dscp_name", "CS0"),
                r.get("qos_class", "Normal"),
                src_as,
                src_as_name,
                dst_as,
                dst_as_name,
                dst_as_category,
                src_country,
                r.get("src_city", "Unknown"),
                r.get("src_cloud", "Internet"),
                float(r.get("src_lat", 0.0)),
                float(r.get("src_lon", 0.0)),
                dst_country,
                r.get("dst_city", "Unknown"),
                dst_cloud,
                float(r.get("dst_lat", 0.0)),
                float(r.get("dst_lon", 0.0)),
                application,
                app_category,
                flow_direction,
                upstream_provider,
                service_name,
                packets,
                bytes_v,
                int(r.get("duration_ms", 0)),
                int(r.get("sampling_rate", 1))
            ])

            bucket_1m = ts.replace(second=0, microsecond=0)
            dst_p24 = _normalize_dst_prefix(dst_ip)
            agg_key = (
                bucket_1m, dev_id, in_ifindex, out_ifindex,
                src_as, dst_as, dst_p24, application, flow_direction
            )
            entry = agg_map.get(agg_key)
            if entry is None:
                agg_map[agg_key] = [
                    bucket_1m, dev_id, dev_name, vendor, site,
                    in_ifindex, in_if_name, out_ifindex, out_if_name,
                    src_as, src_as_name, dst_as, dst_as_name, dst_as_category,
                    src_country, dst_country, dst_cloud, dst_p24,
                    application, app_category, flow_direction,
                    upstream_provider, service_name,
                    packets, bytes_v, 1
                ]
            else:
                entry[23] += packets
                entry[24] += bytes_v
                entry[25] += 1

            src_p24 = _normalize_dst_prefix(r.get("src_ip", "0.0.0.0"))
            src_agg_key = (bucket_1m, dev_id, in_ifindex, out_ifindex, src_p24)
            s_entry = src_agg_map.get(src_agg_key)
            if s_entry is None:
                src_agg_map[src_agg_key] = [
                    bucket_1m, dev_id, in_ifindex, out_ifindex, src_p24,
                    packets, bytes_v, 1
                ]
            else:
                s_entry[5] += packets
                s_entry[6] += bytes_v
                s_entry[7] += 1

        agg_rows = list(agg_map.values())
        src_agg_rows = list(src_agg_map.values())

        with self._rwlock.write_lock():
            inserted_raw = 0
            cur = self.con.cursor()
            try:
                try:
                    if self._raw_flows_cols and self._raw_flows_cols != cols and len(self._raw_flows_cols) == len(cols):
                        col_idx = {c: i for i, c in enumerate(cols)}
                        perm = [col_idx[c] for c in self._raw_flows_cols if c in col_idx]
                        if len(perm) == len(self._raw_flows_cols):
                            appender_rows = [[r[i] for i in perm] for r in rows]
                        else:
                            appender_rows = rows
                    else:
                        appender_rows = rows
                    appender = cur.appender("raw_flows")
                    appender.append_rows(appender_rows)
                    appender.flush()
                    del appender
                    inserted_raw = len(rows)
                except Exception as app_err:
                    logger.warning(f"DuckDB appender fallback to executemany: {app_err}")
                    try:
                        placeholders = ", ".join(["?"] * len(cols))
                        col_names = ", ".join(cols)
                        cur.executemany(f"INSERT INTO raw_flows ({col_names}) VALUES ({placeholders})", rows)
                        inserted_raw = len(rows)
                    except Exception as e:
                        logger.error(f"Error bulk inserting into DuckDB: {e}")
                        return 0

                if agg_rows:
                    try:
                        agg_app = cur.appender("flows_1m_agg")
                        agg_app.append_rows(agg_rows)
                        agg_app.flush()
                        del agg_app
                    except Exception as agg_err:
                        logger.warning(f"flows_1m_agg appender warning: {agg_err}")

                if src_agg_rows:
                    try:
                        src_app = cur.appender("src_prefix_1m_agg")
                        src_app.append_rows(src_agg_rows)
                        src_app.flush()
                        del src_app
                    except Exception as src_err:
                        logger.warning(f"src_prefix_1m_agg appender warning: {src_err}")

                return inserted_raw
            finally:
                try:
                    cur.close()
                except Exception:
                    pass

    def insert_interface_history(self, records: List[Dict[str, Any]]) -> int:
        if not records or self.read_only:
            return 0
        rows = []
        for r in records:
            ts = _to_utc_naive(r.get("last_poll_ts") or time.time())
            rows.append([
                ts,
                r.get("device_id", ""),
                r.get("device_ip", ""),
                int(r.get("if_index", 0)),
                r.get("name", ""),
                r.get("alias", ""),
                int(r.get("speed_bps", 0)),
                float(r.get("snmp_in_mbps", 0.0)),
                float(r.get("snmp_out_mbps", 0.0)),
                float(r.get("snmp_in_util_pct", 0.0)),
                float(r.get("snmp_out_util_pct", 0.0)),
            ])
        with self._rwlock.write_lock():
            cur = self.con.cursor()
            try:
                app = cur.appender("interface_snmp_history")
                app.append_rows(rows)
                app.flush()
                del app
                return len(rows)
            except Exception as e:
                logger.debug(f"Error inserting interface history: {e}")
                return 0
            finally:
                try:
                    cur.close()
                except Exception:
                    pass

    def query(self, sql: str, params: Optional[dict] = None) -> List[Dict[str, Any]]:
        with self._rwlock.read_lock():
            cur = None
            try:
                cur = self.con.cursor()
                if self.read_only and ("ipv6_" in sql or "ip_prefix_" in sql):
                    cur.execute(self._MACRO_DEFS.format(scope="TEMP "))
                if params:
                    cur.execute(sql, params)
                else:
                    cur.execute(sql)
                cols = [desc[0] for desc in cur.description]
                rows = cur.fetchall()
                return [dict(zip(cols, row)) for row in rows]
            except Exception as e:
                logger.error(f"Query execution error: {e} | SQL: {sql[:200]}")
                return []
            finally:
                if cur is not None:
                    try:
                        cur.close()
                    except Exception:
                        pass

    def insert_alert(self, alert: Dict[str, Any]):
        if self.read_only:
            return
        with self._rwlock.write_lock():
            cur = self.con.cursor()
            try:
                ts = _to_utc_naive(alert.get("timestamp"))
                cur.execute("""
                INSERT OR REPLACE INTO alerts 
                (alert_id, timestamp, category, severity, title, description, target_ip, source_ip, metric_value, threshold, status, mitigation_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    alert["alert_id"], ts, alert["category"], alert["severity"],
                    alert["title"], alert["description"], alert.get("target_ip", ""),
                    alert.get("source_ip", ""), alert.get("metric_value", 0.0),
                    alert.get("threshold", 0.0), alert.get("status", "ACTIVE"),
                    alert.get("mitigation_status", "PENDING")
                ))
            except Exception as e:
                logger.error(f"Failed to insert alert: {e}")
            finally:
                try:
                    cur.close()
                except Exception:
                    pass

    def _rollup_window_locked(self, cur, start_ts_str: str, end_ts_str: str) -> None:
        """Idempotently aggregates [start_ts_str, end_ts_str) from 1m tables into 1h tables (caller holds write_lock)."""
        has_dst = bool(cur.execute(
            f"SELECT 1 FROM flows_1m_agg WHERE timestamp >= TIMESTAMP '{start_ts_str}' AND timestamp < TIMESTAMP '{end_ts_str}' LIMIT 1;"
        ).fetchone())
        if has_dst:
            cur.execute(
                f"DELETE FROM flows_1h_agg WHERE timestamp >= TIMESTAMP '{start_ts_str}' AND timestamp < TIMESTAMP '{end_ts_str}';"
            )
            cur.execute(f"""
                INSERT INTO flows_1h_agg (
                    timestamp, device_id, device_name, vendor, site,
                    in_ifindex, in_if_name, out_ifindex, out_if_name,
                    src_as, src_as_name, dst_as, dst_as_name, dst_as_category,
                    src_country, dst_country, dst_cloud, dst_prefix24,
                    application, app_category, flow_direction,
                    upstream_provider, service_name,
                    packets, bytes, flow_count
                )
                SELECT
                    date_trunc('hour', timestamp) AS timestamp,
                    device_id,
                    MAX(device_name),
                    MAX(vendor),
                    MAX(site),
                    in_ifindex,
                    MAX(in_if_name),
                    out_ifindex,
                    MAX(out_if_name),
                    src_as,
                    MAX(src_as_name),
                    dst_as,
                    MAX(dst_as_name),
                    MAX(dst_as_category),
                    MAX(src_country),
                    MAX(dst_country),
                    MAX(dst_cloud),
                    dst_prefix24,
                    application,
                    MAX(app_category),
                    flow_direction,
                    MAX(upstream_provider),
                    MAX(service_name),
                    SUM(packets),
                    SUM(bytes),
                    SUM(flow_count)
                FROM flows_1m_agg
                WHERE timestamp >= TIMESTAMP '{start_ts_str}' AND timestamp < TIMESTAMP '{end_ts_str}'
                GROUP BY
                    date_trunc('hour', timestamp),
                    device_id, in_ifindex, out_ifindex,
                    src_as, dst_as, dst_prefix24, application, flow_direction;
            """)

        has_src = bool(cur.execute(
            f"SELECT 1 FROM src_prefix_1m_agg WHERE timestamp >= TIMESTAMP '{start_ts_str}' AND timestamp < TIMESTAMP '{end_ts_str}' LIMIT 1;"
        ).fetchone())
        if has_src:
            cur.execute(
                f"DELETE FROM src_prefix_1h_agg WHERE timestamp >= TIMESTAMP '{start_ts_str}' AND timestamp < TIMESTAMP '{end_ts_str}';"
            )
            cur.execute(f"""
                INSERT INTO src_prefix_1h_agg (
                    timestamp, device_id, in_ifindex, out_ifindex, src_prefix24,
                    packets, bytes, flow_count
                )
                SELECT
                    date_trunc('hour', timestamp) AS timestamp,
                    device_id,
                    in_ifindex,
                    out_ifindex,
                    src_prefix24,
                    SUM(packets),
                    SUM(bytes),
                    SUM(flow_count)
                FROM src_prefix_1m_agg
                WHERE timestamp >= TIMESTAMP '{start_ts_str}' AND timestamp < TIMESTAMP '{end_ts_str}'
                GROUP BY
                    date_trunc('hour', timestamp),
                    device_id, in_ifindex, out_ifindex, src_prefix24;
            """)

    def _get_unrolled_hours_locked(self, cur, cutoff_hour: datetime.datetime) -> List[datetime.datetime]:
        """
        Zero-scan discovery of un-rolled UTC hours (newest first) using O(1) zonemap MIN/MAX bounds
        and the compact rollup_completed_hours tracking table (never scans 163 GB with DISTINCT!).
        """
        bounds = []
        for tbl in ("flows_1m_agg", "src_prefix_1m_agg"):
            try:
                r = cur.execute(f"SELECT MIN(timestamp), MAX(timestamp) FROM {tbl};").fetchone()
                if r and r[0] is not None and r[1] is not None:
                    mn = r[0].replace(tzinfo=None) if hasattr(r[0], "tzinfo") and r[0].tzinfo is not None else r[0]
                    mx = r[1].replace(tzinfo=None) if hasattr(r[1], "tzinfo") and r[1].tzinfo is not None else r[1]
                    if isinstance(mn, str):
                        mn = datetime.datetime.fromisoformat(mn.replace("Z", "").replace(" ", "T"))
                    if isinstance(mx, str):
                        mx = datetime.datetime.fromisoformat(mx.replace("Z", "").replace(" ", "T"))
                    bounds.append((mn, mx))
            except Exception:
                pass
        if not bounds:
            return []

        min_hr = min(b[0] for b in bounds).replace(minute=0, second=0, microsecond=0)
        max_hr = max(b[1] for b in bounds).replace(minute=0, second=0, microsecond=0)
        end_hr = min(max_hr, cutoff_hour.replace(minute=0, second=0, microsecond=0))
        if end_hr < min_hr:
            return []

        completed = set()
        try:
            comp_rows = cur.execute("SELECT hour_ts FROM rollup_completed_hours;").fetchall()
            for r in comp_rows:
                if r and r[0] is not None:
                    dt_v = r[0]
                    if isinstance(dt_v, str):
                        dt_v = datetime.datetime.fromisoformat(dt_v.replace("Z", "").replace(" ", "T"))
                    elif hasattr(dt_v, "tzinfo") and dt_v.tzinfo is not None:
                        dt_v = dt_v.replace(tzinfo=None)
                    completed.add(dt_v.replace(minute=0, second=0, microsecond=0))
        except Exception:
            pass

        # Migration fallback: if tracking table is empty, seed awareness from existing flows_1h_agg hours
        if not completed:
            try:
                h_rows = cur.execute("SELECT DISTINCT date_trunc('hour', timestamp) FROM flows_1h_agg;").fetchall()
                for r in h_rows:
                    if r and r[0] is not None:
                        dt_v = r[0]
                        if isinstance(dt_v, str):
                            dt_v = datetime.datetime.fromisoformat(dt_v.replace("Z", "").replace(" ", "T"))
                        elif hasattr(dt_v, "tzinfo") and dt_v.tzinfo is not None:
                            dt_v = dt_v.replace(tzinfo=None)
                        completed.add(dt_v.replace(minute=0, second=0, microsecond=0))
            except Exception:
                pass

        missing: List[datetime.datetime] = []
        cursor_hr = end_hr
        # Safety cap: at most ~370 days (8880 hours) inspected
        steps = 0
        while cursor_hr >= min_hr and steps < 8880:
            if cursor_hr not in completed:
                missing.append(cursor_hr)
            cursor_hr -= datetime.timedelta(hours=1)
            steps += 1
        return missing

    def rollup_to_hourly(
        self,
        max_hours_per_call: int = 12,
        max_days_per_call: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        OOM-proof incremental hourly rollup: processes EXACTLY 1 UTC hour per lock slice
        so even 163 GB+ databases stay well below memory/temp limits and live ingestion never stalls.
        Step A: refreshes live recent hours (cur_hour, cur_hour-1, cur_hour-2) one hour at a time.
        Step B: backfills up to max_hours_per_call un-rolled historical hours (newest first).
        """
        if self.read_only:
            return {"status": "SKIPPED"}
        t0 = time.time()
        hours_backfilled = 0
        remaining_hours = 0
        if max_days_per_call is not None:
            max_hours = max(1, int(max_days_per_call) * 24)
        else:
            max_hours = max(1, int(max_hours_per_call))

        try:
            now_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            cur_hour = now_utc.replace(minute=0, second=0, microsecond=0)

            # Step A: Refresh live recent hours ONE HOUR AT A TIME
            for h_off in (0, 1, 2):
                hr = cur_hour - datetime.timedelta(hours=h_off)
                hr_end = hr + datetime.timedelta(hours=1)
                s_str = hr.strftime("%Y-%m-%d %H:%M:%S")
                e_str = hr_end.strftime("%Y-%m-%d %H:%M:%S")
                with self._rwlock.write_lock():
                    cur = self.con.cursor()
                    try:
                        self._rollup_window_locked(cur, s_str, e_str)
                        if h_off == 2:
                            cur.execute(
                                f"INSERT OR IGNORE INTO rollup_completed_hours (hour_ts) VALUES (TIMESTAMP '{s_str}');"
                            )
                    finally:
                        try:
                            cur.close()
                        except Exception:
                            pass

            # Step B: Zero-scan discovery of un-rolled UTC hours (newest first)
            cutoff_hour = cur_hour - datetime.timedelta(hours=2)
            with self._rwlock.read_lock():
                cur = self.con.cursor()
                try:
                    missing_hours = self._get_unrolled_hours_locked(cur, cutoff_hour=cutoff_hour)
                finally:
                    try:
                        cur.close()
                    except Exception:
                        pass

            target_hours = missing_hours[:max_hours]
            remaining_hours = max(0, len(missing_hours) - len(target_hours))

            for hr_dt in target_hours:
                hr_start = hr_dt.replace(minute=0, second=0, microsecond=0)
                hr_end = hr_start + datetime.timedelta(hours=1)
                s_str = hr_start.strftime("%Y-%m-%d %H:%M:%S")
                e_str = hr_end.strftime("%Y-%m-%d %H:%M:%S")
                with self._rwlock.write_lock():
                    cur = self.con.cursor()
                    try:
                        self._rollup_window_locked(cur, s_str, e_str)
                        cur.execute(
                            f"INSERT OR IGNORE INTO rollup_completed_hours (hour_ts) VALUES (TIMESTAMP '{s_str}');"
                        )
                        hours_backfilled += 1
                    finally:
                        try:
                            cur.close()
                        except Exception:
                            pass

            if hours_backfilled > 0:
                with self._rwlock.write_lock():
                    cur = self.con.cursor()
                    try:
                        cur.execute("CHECKPOINT;")
                    finally:
                        try:
                            cur.close()
                        except Exception:
                            pass

            return {
                "status": "OK",
                "hours_backfilled": hours_backfilled,
                "days_backfilled": round(hours_backfilled / 24.0, 2),
                "remaining_unrolled_hours": remaining_hours,
                "remaining_unrolled_days": round(remaining_hours / 24.0, 2),
                "elapsed_sec": round(time.time() - t0, 2),
            }
        except Exception as e:
            logger.error(f"Hourly rollup failed: {e}")
            return {
                "status": "ERROR",
                "error": str(e),
                "hours_backfilled": hours_backfilled,
                "days_backfilled": round(hours_backfilled / 24.0, 2),
                "remaining_unrolled_hours": -1,
                "remaining_unrolled_days": -1,
                "elapsed_sec": round(time.time() - t0, 2),
            }

    def get_retention_stats(self) -> Dict[str, Any]:
        """Returns live row counts, oldest/newest UTC timestamps, unrolled hours/days, and DB size MB."""
        def _fmt_ts(val: Any) -> Optional[str]:
            if val is None:
                return None
            if hasattr(val, "strftime"):
                return val.strftime("%Y-%m-%dT%H:%M:%SZ")
            return str(val)

        tables = ("raw_flows", "flows_1m_agg", "flows_1h_agg", "src_prefix_1m_agg", "src_prefix_1h_agg")
        stats: Dict[str, Any] = {}
        unrolled_hours = 0
        with self._rwlock.read_lock():
            cur = self.con.cursor()
            try:
                for tbl in tables:
                    try:
                        row = cur.execute(
                            f"SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM {tbl};"
                        ).fetchone()
                        cnt = int(row[0] or 0) if row else 0
                        min_ts = row[1] if row else None
                        max_ts = row[2] if row else None
                        span_days = 0.0
                        if min_ts is not None and max_ts is not None:
                            try:
                                span_days = round(max(0.0, (max_ts - min_ts).total_seconds()) / 86400.0, 2)
                            except Exception:
                                span_days = 0.0
                        stats[tbl] = {
                            "rows": cnt,
                            "oldest": _fmt_ts(min_ts),
                            "newest": _fmt_ts(max_ts),
                            "span_days": span_days,
                        }
                    except Exception as e:
                        stats[tbl] = {"rows": 0, "oldest": None, "newest": None, "span_days": 0.0, "error": str(e)}

                try:
                    now_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
                    cutoff_hour = now_utc.replace(minute=0, second=0, microsecond=0) - datetime.timedelta(hours=2)
                    unrolled_hours = len(self._get_unrolled_hours_locked(cur, cutoff_hour=cutoff_hour))
                except Exception:
                    unrolled_hours = 0
            finally:
                try:
                    cur.close()
                except Exception:
                    pass

        db_size_mb = 0.0
        try:
            if os.path.exists(self.db_path):
                db_size_mb = round(os.path.getsize(self.db_path) / (1024.0 * 1024.0), 2)
        except Exception:
            db_size_mb = 0.0

        return {
            "tables": stats,
            "unrolled_hours": unrolled_hours,
            "unrolled_days": round(unrolled_hours / 24.0, 1),
            "db_size_mb": db_size_mb,
        }

    def prune_old_flows(
        self,
        raw_retention_hours: int = 2,
        agg_1m_retention_days: int = 7,
        agg_retention_days: int = 90,
    ) -> Dict[str, Any]:
        """
        3-tier safe & OOM-proof retention pruning:
        - raw_flows trimmed beyond raw_retention_hours.
        - flows_1m_agg / src_prefix_1m_agg trimmed beyond agg_1m_retention_days ONLY for hours recorded
          in rollup_completed_hours (zero data loss!), in chunks of up to 48 oldest hours per call.
        - All rollup tables hard-trimmed beyond agg_retention_days.
        """
        if self.read_only:
            return {"status": "SKIPPED"}
        now_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        raw_cutoff = (now_utc - datetime.timedelta(hours=max(1, int(raw_retention_hours)))).strftime("%Y-%m-%d %H:%M:%S")
        agg_1m_cutoff = (now_utc - datetime.timedelta(days=max(1, int(agg_1m_retention_days)))).strftime("%Y-%m-%d %H:%M:%S")
        agg_cutoff = (now_utc - datetime.timedelta(days=max(1, int(agg_retention_days)))).strftime("%Y-%m-%d %H:%M:%S")
        with self._rwlock.write_lock():
            cur = self.con.cursor()
            try:
                pruned = False
                pruned_1m_hours = 0

                has_old_raw = bool(cur.execute(f"SELECT 1 FROM raw_flows WHERE timestamp < TIMESTAMP '{raw_cutoff}' LIMIT 1;").fetchone())
                if has_old_raw:
                    cur.execute(f"DELETE FROM raw_flows WHERE timestamp < TIMESTAMP '{raw_cutoff}';")
                    pruned = True

                # Safely prune 1m tables in chunks of up to 48 oldest un-pruned completed hours (prevents multi-GB DELETE OOM)
                comp_rows = cur.execute(f"""
                    SELECT hour_ts FROM rollup_completed_hours
                    WHERE hour_ts < TIMESTAMP '{agg_1m_cutoff}'
                      AND COALESCE(pruned, FALSE) = FALSE
                    ORDER BY hour_ts ASC
                    LIMIT 48;
                """).fetchall()
                eligible_hours = []
                for r in comp_rows:
                    if r and r[0] is not None:
                        h = r[0]
                        if isinstance(h, str):
                            h = datetime.datetime.fromisoformat(h.replace("Z", "").replace(" ", "T"))
                        elif hasattr(h, "tzinfo") and h.tzinfo is not None:
                            h = h.replace(tzinfo=None)
                        eligible_hours.append(h.replace(minute=0, second=0, microsecond=0))

                if eligible_hours:
                    h_min = min(eligible_hours).strftime("%Y-%m-%d %H:%M:%S")
                    h_max_end = (max(eligible_hours) + datetime.timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
                    hr_literals = ", ".join(f"TIMESTAMP '{h.strftime('%Y-%m-%d %H:%M:%S')}'" for h in eligible_hours)
                    for tbl in ("flows_1m_agg", "src_prefix_1m_agg"):
                        try:
                            has_rows = bool(cur.execute(f"""
                                SELECT 1 FROM {tbl}
                                WHERE timestamp >= TIMESTAMP '{h_min}' AND timestamp < TIMESTAMP '{h_max_end}'
                                  AND date_trunc('hour', timestamp) IN ({hr_literals})
                                LIMIT 1;
                            """).fetchone())
                            if has_rows:
                                cur.execute(f"""
                                    DELETE FROM {tbl}
                                    WHERE timestamp >= TIMESTAMP '{h_min}' AND timestamp < TIMESTAMP '{h_max_end}'
                                      AND date_trunc('hour', timestamp) IN ({hr_literals});
                                """)
                                pruned = True
                        except Exception:
                            pass
                    cur.execute(f"UPDATE rollup_completed_hours SET pruned = TRUE WHERE hour_ts IN ({hr_literals});")
                    pruned_1m_hours = len(eligible_hours)

                # Hard retention ceiling across all rollup tiers (agg_retention_days)
                for tbl in ("flows_1m_agg", "src_prefix_1m_agg", "flows_1h_agg", "src_prefix_1h_agg"):
                    try:
                        has_expired = bool(cur.execute(f"SELECT 1 FROM {tbl} WHERE timestamp < TIMESTAMP '{agg_cutoff}' LIMIT 1;").fetchone())
                        if has_expired:
                            cur.execute(f"DELETE FROM {tbl} WHERE timestamp < TIMESTAMP '{agg_cutoff}';")
                            pruned = True
                    except Exception:
                        pass
                try:
                    cur.execute(f"DELETE FROM rollup_completed_hours WHERE hour_ts < TIMESTAMP '{agg_cutoff}';")
                except Exception:
                    pass

                if pruned:
                    cur.execute("CHECKPOINT;")
                return {
                    "status": "OK",
                    "raw_cutoff": raw_cutoff,
                    "agg_1m_cutoff": agg_1m_cutoff,
                    "agg_cutoff": agg_cutoff,
                    "pruned_1m_hours_checked": pruned_1m_hours,
                    "pruned": pruned,
                }
            except Exception as e:
                logger.error(f"Retention prune failed: {e}")
                return {"status": "ERROR", "error": str(e)}
            finally:
                try:
                    cur.close()
                except Exception:
                    pass

    def clear_all(self):
        if self.read_only:
            return
        with self._rwlock.write_lock():
            cur = self.con.cursor()
            try:
                cur.execute("DELETE FROM raw_flows;")
                cur.execute("DELETE FROM flows_1m_agg;")
                try:
                    cur.execute("DELETE FROM src_prefix_1m_agg;")
                except Exception:
                    pass
                try:
                    cur.execute("DELETE FROM flows_1h_agg;")
                    cur.execute("DELETE FROM src_prefix_1h_agg;")
                    cur.execute("DELETE FROM rollup_completed_hours;")
                except Exception:
                    pass
                cur.execute("DELETE FROM flows_5m_rollup;")
                cur.execute("DELETE FROM alerts;")
                cur.execute("CHECKPOINT;")
            finally:
                try:
                    cur.close()
                except Exception:
                    pass

    def close(self):
        with self._rwlock.write_lock():
            try:
                self.con.close()
            except Exception:
                pass
