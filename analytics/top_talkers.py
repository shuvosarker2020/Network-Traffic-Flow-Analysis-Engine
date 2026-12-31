"""
Top Talkers, Conversations & Application Analytics for AegisFlow
"""

import time
from typing import List, Dict, Any, Optional
from storage.engine import BaseStorageEngine
from analytics.time_utils import utc_cutoff_sql
from auth.scope_sql import build_user_scope_sql, scope_requires_raw_flows

class TopTalkersAnalyzer:
    def __init__(self, storage: BaseStorageEngine):
        self.storage = storage
        self._span_cache: Dict[int, tuple] = {}

    def _select_table(self, minutes: int) -> str:
        cutoff = utc_cutoff_sql(minutes=minutes)
        if minutes > 2880:
            try:
                if self.storage.query(f"SELECT 1 AS ok FROM flows_1h_agg WHERE timestamp >= {cutoff} LIMIT 1;"):
                    return "flows_1h_agg"
            except Exception:
                pass
        try:
            if self.storage.query(f"SELECT 1 AS ok FROM flows_1m_agg WHERE timestamp >= {cutoff} LIMIT 1;"):
                return "flows_1m_agg"
        except Exception:
            pass
        if minutes <= 2880:
            try:
                if self.storage.query(f"SELECT 1 AS ok FROM flows_1h_agg WHERE timestamp >= {cutoff} LIMIT 1;"):
                    return "flows_1h_agg"
            except Exception:
                pass
        return "raw_flows"

    def _has_agg(self, minutes: int) -> bool:
        return self._select_table(minutes) != "raw_flows"

    def get_overview_kpis(self, minutes: int = 60, user_scope: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Calculates total bandwidth, packets, active flows, and device counts using actual active flow span."""
        max_sec = max(60, minutes * 60)
        cutoff = utc_cutoff_sql(minutes=minutes)
        src_table = "raw_flows" if scope_requires_raw_flows(user_scope) else self._select_table(minutes)
        use_agg = src_table != "raw_flows"
        cnt_expr = "COALESCE(SUM(flow_count), 0)" if use_agg else "COUNT(*)"
        uniq_src_expr = "APPROX_COUNT_DISTINCT(src_as)" if use_agg else "APPROX_COUNT_DISTINCT(src_ip)"
        uniq_dst_expr = "APPROX_COUNT_DISTINCT(dst_prefix24)" if use_agg else "APPROX_COUNT_DISTINCT(dst_ip)"
        ip_col = "dst_prefix24" if use_agg else "dst_ip"
        flow_unit = "flow_count" if use_agg else "1"
        scope_sql = build_user_scope_sql(user_scope, use_agg=use_agg)
        where_sql = f"timestamp >= {cutoff}" + (f" AND {scope_sql}" if scope_sql else "")
        sql = f"""
        SELECT 
            COALESCE(SUM(bytes), 0) AS total_bytes,
            COALESCE(SUM(packets), 0) AS total_packets,
            {cnt_expr} AS total_flows,
            COALESCE(SUM(CASE WHEN strpos({ip_col}, ':') > 0 THEN bytes ELSE 0 END), 0) AS ipv6_bytes,
            COALESCE(SUM(CASE WHEN strpos({ip_col}, ':') > 0 THEN {flow_unit} ELSE 0 END), 0) AS ipv6_flows,
            COUNT(DISTINCT device_id) AS active_devices,
            {uniq_src_expr} AS unique_sources,
            {uniq_dst_expr} AS unique_destinations,
            GREATEST(60.0, LEAST({max_sec}.0, COALESCE(EXTRACT(EPOCH FROM (MAX(timestamp) - MIN(timestamp))), {max_sec}.0))) AS span_sec
        FROM {src_table}
        WHERE {where_sql};
        """
        rows = self.storage.query(sql)
        res = rows[0] if rows else {}
        total_bytes = int(res.get("total_bytes") or 0)
        ipv6_bytes = int(res.get("ipv6_bytes") or 0)
        ipv4_bytes = max(0, total_bytes - ipv6_bytes)
        ipv6_flows = int(res.get("ipv6_flows") or 0)
        duration_sec = max(60.0, float(res.get("span_sec") or max_sec))
        avg_bps = (total_bytes * 8) / duration_sec
        ipv4_bps = (ipv4_bytes * 8) / duration_sec
        ipv6_bps = (ipv6_bytes * 8) / duration_sec
        ipv6_pct = round((ipv6_bytes / total_bytes) * 100.0, 2) if total_bytes > 0 else 0.0
        ipv4_pct = round(100.0 - ipv6_pct, 2) if total_bytes > 0 else 0.0
        avg_pps = res.get("total_packets", 0) / duration_sec

        return {
            "time_window_minutes": minutes,
            "total_bytes": total_bytes,
            "total_packets": res.get("total_packets", 0),
            "total_flows": res.get("total_flows", 0),
            "avg_mbps": round(avg_bps / 1_000_000, 2),
            "avg_gbps": round(avg_bps / 1_000_000_000, 3),
            "ipv4_mbps": round(ipv4_bps / 1_000_000, 2),
            "ipv6_mbps": round(ipv6_bps / 1_000_000, 2),
            "ipv4_pct": ipv4_pct,
            "ipv6_pct": ipv6_pct,
            "ipv6_flows": ipv6_flows,
            "avg_pps": int(avg_pps),
            "active_devices": res.get("active_devices", 0),
            "unique_sources": res.get("unique_sources", 0),
            "unique_destinations": res.get("unique_destinations", 0)
        }

    def _get_active_span(self, minutes: int, user_scope: Optional[Dict[str, Any]] = None) -> float:
        now = time.time()
        if not user_scope:
            cached = self._span_cache.get(minutes)
            if cached and (now - cached[0]) < 5.0:
                return cached[1]
        max_sec = max(60, minutes * 60)
        cutoff = utc_cutoff_sql(minutes=minutes)
        src_table = "raw_flows" if scope_requires_raw_flows(user_scope) else self._select_table(minutes)
        use_agg = src_table != "raw_flows"
        scope_sql = build_user_scope_sql(user_scope, use_agg=use_agg)
        where_sql = f"timestamp >= {cutoff}" + (f" AND {scope_sql}" if scope_sql else "")
        rows = self.storage.query(
            f"SELECT GREATEST(60.0, LEAST({max_sec}.0, COALESCE(EXTRACT(EPOCH FROM (MAX(timestamp) - MIN(timestamp))), {max_sec}.0))) AS span_sec FROM {src_table} WHERE {where_sql};"
        )
        span = max(60.0, float((rows[0].get("span_sec") if rows else None) or max_sec))
        if not user_scope:
            self._span_cache[minutes] = (now, span)
        return span

    def get_top_source_ips(self, limit: int = 10, minutes: int = 60, user_scope: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        span = self._get_active_span(minutes, user_scope=user_scope)
        cutoff = utc_cutoff_sql(minutes=minutes)
        scope_sql = build_user_scope_sql(user_scope, use_agg=False)
        where_sql = f"timestamp >= {cutoff}" + (f" AND {scope_sql}" if scope_sql else "")
        sql = f"""
        WITH top_raw AS (
            SELECT src_ip, src_country, src_as_name, src_cloud, bytes, packets
            FROM raw_flows
            WHERE {where_sql}
            ORDER BY bytes DESC
            LIMIT 100000
        )
        SELECT 
            src_ip, 
            src_country, 
            src_as_name, 
            src_cloud,
            SUM(bytes) AS bytes, 
            SUM(packets) AS packets,
            ROUND(SUM(bytes) * 8.0 / ({span} * 1000000.0), 2) AS mbps,
            COUNT(*) AS flow_count
        FROM top_raw
        GROUP BY src_ip, src_country, src_as_name, src_cloud
        ORDER BY bytes DESC
        LIMIT {limit};
        """
        return self.storage.query(sql)

    def get_top_destination_ips(self, limit: int = 10, minutes: int = 60, user_scope: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        span = self._get_active_span(minutes, user_scope=user_scope)
        cutoff = utc_cutoff_sql(minutes=minutes)
        scope_sql = build_user_scope_sql(user_scope, use_agg=False)
        where_sql = f"timestamp >= {cutoff}" + (f" AND {scope_sql}" if scope_sql else "")
        sql = f"""
        WITH top_raw AS (
            SELECT dst_ip, dst_country, dst_as_name, dst_cloud, bytes, packets
            FROM raw_flows
            WHERE {where_sql}
            ORDER BY bytes DESC
            LIMIT 100000
        )
        SELECT 
            dst_ip, 
            dst_country, 
            dst_as_name, 
            dst_cloud,
            SUM(bytes) AS bytes, 
            SUM(packets) AS packets,
            ROUND(SUM(bytes) * 8.0 / ({span} * 1000000.0), 2) AS mbps,
            COUNT(*) AS flow_count
        FROM top_raw
        GROUP BY dst_ip, dst_country, dst_as_name, dst_cloud
        ORDER BY bytes DESC
        LIMIT {limit};
        """
        return self.storage.query(sql)

    def get_top_conversations(self, limit: int = 15, minutes: int = 60, user_scope: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Source to Destination conversation matrix (bounded Top-N CTE for zero spill)."""
        span = self._get_active_span(minutes, user_scope=user_scope)
        cutoff = utc_cutoff_sql(minutes=minutes)
        scope_sql = build_user_scope_sql(user_scope, use_agg=False)
        where_sql = f"timestamp >= {cutoff}" + (f" AND {scope_sql}" if scope_sql else "")
        sql = f"""
        WITH top_raw AS (
            SELECT src_ip, src_country, dst_ip, dst_country, application, protocol, dst_port, flow_direction, bytes, packets
            FROM raw_flows
            WHERE {where_sql}
            ORDER BY bytes DESC
            LIMIT 100000
        )
        SELECT 
            src_ip,
            src_country,
            dst_ip,
            dst_country,
            application,
            protocol,
            dst_port,
            flow_direction,
            SUM(bytes) AS bytes,
            SUM(packets) AS packets,
            ROUND(SUM(bytes) * 8.0 / ({span} * 1000000.0), 2) AS mbps,
            COUNT(*) AS flow_count
        FROM top_raw
        GROUP BY src_ip, src_country, dst_ip, dst_country, application, protocol, dst_port, flow_direction
        ORDER BY bytes DESC
        LIMIT {limit};
        """
        return self.storage.query(sql)

    def get_top_applications(self, limit: int = 10, minutes: int = 60, user_scope: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        span = self._get_active_span(minutes, user_scope=user_scope)
        src_table = "raw_flows" if scope_requires_raw_flows(user_scope) else self._select_table(minutes)
        use_agg = src_table != "raw_flows"
        cnt_expr = "COALESCE(SUM(flow_count), 0)" if use_agg else "COUNT(*)"
        scope_sql = build_user_scope_sql(user_scope, use_agg=use_agg)
        where_sql = f"timestamp >= {utc_cutoff_sql(minutes=minutes)}" + (f" AND {scope_sql}" if scope_sql else "")
        sql = f"""
        SELECT 
            application,
            app_category,
            SUM(bytes) AS bytes,
            SUM(packets) AS packets,
            ROUND(SUM(bytes) * 8.0 / ({span} * 1000000.0), 2) AS mbps,
            {cnt_expr} AS flow_count
        FROM {src_table}
        WHERE {where_sql}
        GROUP BY application, app_category
        ORDER BY bytes DESC
        LIMIT {limit};
        """
        return self.storage.query(sql)

    def get_direction_breakdown(self, minutes: int = 60, user_scope: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        src_table = "raw_flows" if scope_requires_raw_flows(user_scope) else self._select_table(minutes)
        use_agg = src_table != "raw_flows"
        scope_sql = build_user_scope_sql(user_scope, use_agg=use_agg)
        where_sql = f"timestamp >= {utc_cutoff_sql(minutes=minutes)}" + (f" AND {scope_sql}" if scope_sql else "")
        sql = f"""
        SELECT 
            COALESCE(NULLIF(flow_direction, ''), 'External') AS name,
            SUM(bytes) AS value
        FROM {src_table}
        WHERE {where_sql}
        GROUP BY flow_direction
        ORDER BY value DESC;
        """
        return self.storage.query(sql)

    def get_throughput_timeseries(self, minutes: int = 60, interval_sec: int = 60, user_scope: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Time-series throughput for dashboard graphs."""
        src_table = "raw_flows" if scope_requires_raw_flows(user_scope) else self._select_table(minutes)
        use_agg = src_table != "raw_flows"
        if src_table == "flows_1h_agg":
            interval_sec = max(3600, interval_sec)
        cnt_expr = "COALESCE(SUM(flow_count), 0)" if use_agg else "COUNT(*)"
        scope_sql = build_user_scope_sql(user_scope, use_agg=use_agg)
        where_sql = f"timestamp >= {utc_cutoff_sql(minutes=minutes)}" + (f" AND {scope_sql}" if scope_sql else "")
        sql = f"""
        SELECT 
            time_bucket(INTERVAL '{interval_sec} SECOND', timestamp) AS time_point,
            SUM(bytes) * 8.0 / ({interval_sec} * 1000000.0) AS mbps,
            SUM(packets) * 1.0 / {interval_sec} AS pps,
            {cnt_expr} AS flow_rate
        FROM {src_table}
        WHERE {where_sql}
        GROUP BY time_point
        ORDER BY time_point ASC;
        """
        rows = self.storage.query(sql)
        # Convert timestamp to ISO format string
        for r in rows:
            if "time_point" in r and hasattr(r["time_point"], "strftime"):
                r["time_point"] = r["time_point"].strftime("%Y-%m-%dT%H:%M:%SZ")
        return rows
