"""
DuckDB Columnar OLAP Driver for AegisFlow
High-throughput vectorized analytical engine capable of processing millions of flows with zero server setup.
"""

import duckdb
import os
import time
import datetime
import threading
import logging
from contextlib import contextmanager
from typing import List, Dict, Any, Optional
from storage.engine import BaseStorageEngine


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
    """Allows multiple concurrent DuckDB read cursors while keeping writes exclusive."""
    def __init__(self):
        self._cond = threading.Condition(threading.Lock())
        self._readers = 0
        self._writers_waiting = 0
        self._writing = False

    @contextmanager
    def read_lock(self):
        with self._cond:
            while self._writing or self._writers_waiting > 0:
                self._cond.wait()
            self._readers += 1
        try:
            yield
        finally:
            with self._cond:
                self._readers -= 1
                if self._readers == 0:
                    self._cond.notify_all()

    @contextmanager
    def write_lock(self):
        with self._cond:
            self._writers_waiting += 1
            try:
                while self._writing or self._readers > 0:
                    self._cond.wait()
                self._writing = True
            finally:
                self._writers_waiting -= 1
        try:
            yield
        finally:
            with self._cond:
                self._writing = False
                self._cond.notify_all()


class DuckDBStorageEngine(BaseStorageEngine):
    def __init__(self, db_path: str = "data/aegisflow.duckdb", threads: int = 4, read_only: bool = False):
        self.db_path = db_path
        self.read_only = read_only
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.lock = threading.Lock()
        self._rwlock = _ReadWriteLock()
        self._raw_flows_cols = None
        self._agg_1m_cols = None
        
        # Connect to DuckDB database
        self.con = duckdb.connect(database=self.db_path, read_only=read_only)
        self.con.execute(f"PRAGMA threads={threads};")
        self.con.execute("PRAGMA memory_limit='4GB';")
        try:
            self.con.execute("PRAGMA max_temp_directory_size='2GB';")
        except Exception:
            pass
        if not read_only:
            self._init_schema()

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
            dst_p24 = (dst_ip.rsplit(".", 1)[0] + ".0/24") if dst_ip.count(".") == 3 else dst_ip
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

        agg_rows = list(agg_map.values())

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

    def prune_old_flows(self, raw_retention_hours: int = 2, agg_retention_days: int = 90) -> Dict[str, Any]:
        """Trims aged raw_flows & rollup rows and checkpoints WAL only when rows were deleted."""
        if self.read_only:
            return {"status": "SKIPPED"}
        now_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        raw_cutoff = (now_utc - datetime.timedelta(hours=max(1, int(raw_retention_hours)))).strftime("%Y-%m-%d %H:%M:%S")
        agg_cutoff = (now_utc - datetime.timedelta(days=max(1, int(agg_retention_days)))).strftime("%Y-%m-%d %H:%M:%S")
        with self._rwlock.write_lock():
            cur = self.con.cursor()
            try:
                has_old_raw = bool(cur.execute(f"SELECT 1 FROM raw_flows WHERE timestamp < TIMESTAMP '{raw_cutoff}' LIMIT 1;").fetchone())
                has_old_agg = bool(cur.execute(f"SELECT 1 FROM flows_1m_agg WHERE timestamp < TIMESTAMP '{agg_cutoff}' LIMIT 1;").fetchone())
                if has_old_raw:
                    cur.execute(f"DELETE FROM raw_flows WHERE timestamp < TIMESTAMP '{raw_cutoff}';")
                if has_old_agg:
                    cur.execute(f"DELETE FROM flows_1m_agg WHERE timestamp < TIMESTAMP '{agg_cutoff}';")
                if has_old_raw or has_old_agg:
                    cur.execute("CHECKPOINT;")
                return {"status": "OK", "raw_cutoff": raw_cutoff, "agg_cutoff": agg_cutoff, "pruned": has_old_raw or has_old_agg}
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
