"""
Interface-Level Utilization & Site-to-Site WAN Analytics for AegisFlow
"""

from typing import List, Dict, Any
from storage.engine import BaseStorageEngine
from enrichment.snmp_cache import snmp_cache
from analytics.time_utils import utc_cutoff_sql

class InterfaceAnalyzer:
    def __init__(self, storage: BaseStorageEngine):
        self.storage = storage

    def _has_agg(self, minutes: int) -> bool:
        try:
            rows = self.storage.query(f"SELECT 1 AS ok FROM flows_1m_agg WHERE timestamp >= {utc_cutoff_sql(minutes=minutes)} LIMIT 1;")
            return bool(rows)
        except Exception:
            return False

    def get_interface_utilization(
        self,
        limit: int = 50,
        minutes: int = 15,
        device_name: str = None,
        if_description: str = None,
        status_filter: str = None,
    ) -> List[Dict[str, Any]]:
        """
        Calculates interface-level (IN / OUT) utilization against provisioned bandwidth capacity,
        enriched with SNMP interface descriptions (ifAlias) and true SNMP 64-bit hardware counter rates.
        """
        src_table = "flows_1m_agg" if self._has_agg(minutes) else "raw_flows"
        where_parts = [f"timestamp >= {utc_cutoff_sql(minutes=minutes)}"]
        if device_name:
            safe_dev = device_name.replace("'", "''").lower()
            where_parts.append(f"LOWER(device_name) LIKE '%{safe_dev}%'")
        where_sql = " AND ".join(where_parts)

        sql_in = f"""
        SELECT 
            device_id,
            device_name,
            site,
            vendor,
            in_ifindex AS if_index,
            in_if_name AS if_name,
            SUM(bytes) AS total_bytes,
            GREATEST(60.0, EXTRACT(EPOCH FROM (MAX(timestamp) - MIN(timestamp)))) AS span_sec
        FROM {src_table}
        WHERE {where_sql} AND in_ifindex > 0
        GROUP BY device_id, device_name, site, vendor, in_ifindex, in_if_name
        ORDER BY total_bytes DESC
        LIMIT {max(limit * 3, 250)};
        """
        sql_out = f"""
        SELECT 
            device_id,
            out_ifindex AS if_index,
            SUM(bytes) AS total_bytes,
            GREATEST(60.0, EXTRACT(EPOCH FROM (MAX(timestamp) - MIN(timestamp)))) AS span_sec
        FROM {src_table}
        WHERE {where_sql} AND out_ifindex > 0
        GROUP BY device_id, out_ifindex;
        """
        rows = self.storage.query(sql_in)
        out_rows = self.storage.query(sql_out)
        out_map = {}
        for o in out_rows:
            span = max(60.0, float(o.get("span_sec") or 60.0))
            out_map[(o["device_id"], o["if_index"])] = (float(o.get("total_bytes") or 0) * 8.0) / (span * 1_000_000.0)

        results = []
        seen_keys = set()

        for r in rows:
            dev_id = r["device_id"]
            if_idx = int(r["if_index"] or 0)
            dev = snmp_cache.devices.get(dev_id, {})
            dev_ip = dev.get("ip", "0.0.0.0")
            if_meta = snmp_cache.get_interface(dev_ip, if_idx)
            resolved_dev_name = dev.get("hostname") or r["device_name"]
            if_alias = if_meta.get("alias", "")
            if_name = if_meta.get("name", r["if_name"])

            if device_name and device_name.lower() not in resolved_dev_name.lower() and device_name.lower() not in dev_ip.lower():
                continue
            if if_description:
                desc_q = if_description.lower()
                if desc_q not in if_alias.lower() and desc_q not in if_name.lower():
                    continue

            speed_bps = int(if_meta.get("speed_bps") or 100_000_000_000)
            span_sec = max(60.0, float(r.get("span_sec") or 60.0))
            flow_in_mbps = round((float(r.get("total_bytes") or 0) * 8.0) / (span_sec * 1_000_000.0), 2)
            flow_out_mbps = round(out_map.get((dev_id, if_idx), 0.0), 2)

            snmp_in_mbps = float(if_meta.get("snmp_in_mbps") or 0.0)
            snmp_out_mbps = float(if_meta.get("snmp_out_mbps") or 0.0)

            # Use true SNMP hardware counter rate when available; fall back to flow rate
            eff_in_mbps = round(snmp_in_mbps if snmp_in_mbps > 0 else flow_in_mbps, 2)
            eff_out_mbps = round(snmp_out_mbps if snmp_out_mbps > 0 else flow_out_mbps, 2)

            in_util = (eff_in_mbps * 1_000_000.0 / max(1, speed_bps)) * 100.0
            out_util = (eff_out_mbps * 1_000_000.0 / max(1, speed_bps)) * 100.0
            eff_util = round(min(100.0, max(in_util, out_util)), 2)
            status_str = "SATURATED" if eff_util >= 80.0 else ("WARNING" if eff_util >= 65.0 else "HEALTHY")

            if status_filter and status_str != status_filter.upper():
                continue

            seen_keys.add(f"{dev_ip}:{if_idx}")
            results.append({
                "device_id": dev_id,
                "device_name": resolved_dev_name,
                "device_ip": dev_ip,
                "site": dev.get("site") or r["site"],
                "vendor": dev.get("vendor") or r["vendor"],
                "if_index": if_idx,
                "if_name": if_name,
                "if_alias": if_alias,
                "if_type": if_meta.get("type", "General"),
                "oper_status": if_meta.get("status", "UP"),
                "speed_readable": if_meta.get("speed_readable", "100GE"),
                "speed_bps": speed_bps,
                "in_mbps": eff_in_mbps,
                "out_mbps": eff_out_mbps,
                "current_in_mbps": eff_in_mbps,
                "flow_in_mbps": flow_in_mbps,
                "flow_out_mbps": flow_out_mbps,
                "snmp_in_mbps": snmp_in_mbps,
                "snmp_out_mbps": snmp_out_mbps,
                "snmp_in_util_pct": round(min(100.0, in_util), 2),
                "snmp_out_util_pct": round(min(100.0, out_util), 2),
                "utilization_pct": eff_util,
                "status": status_str
            })

        # Also include SNMP-polled interfaces even if no flow records matched
        for key, if_meta in list(snmp_cache.interfaces.items()):
            if key in seen_keys:
                continue
            if if_meta.get("type") != "SNMP-Polled":
                continue
            dev_ip = if_meta.get("device_ip", "")
            dev = snmp_cache.device_by_ip.get(dev_ip, {})
            resolved_dev_name = dev.get("hostname") or dev_ip
            if_alias = if_meta.get("alias", "")
            if_name = if_meta.get("name", "")
            if device_name and device_name.lower() not in resolved_dev_name.lower() and device_name.lower() not in dev_ip.lower():
                continue
            if if_description:
                desc_q = if_description.lower()
                if desc_q not in if_alias.lower() and desc_q not in if_name.lower():
                    continue
            speed_bps = int(if_meta.get("speed_bps") or 10_000_000_000)
            snmp_in_mbps = float(if_meta.get("snmp_in_mbps") or 0.0)
            snmp_out_mbps = float(if_meta.get("snmp_out_mbps") or 0.0)
            in_util = (snmp_in_mbps * 1_000_000.0 / max(1, speed_bps)) * 100.0
            out_util = (snmp_out_mbps * 1_000_000.0 / max(1, speed_bps)) * 100.0
            eff_util = round(min(100.0, max(in_util, out_util)), 2)
            status_str = "SATURATED" if eff_util >= 80.0 else ("WARNING" if eff_util >= 65.0 else "HEALTHY")

            if status_filter and status_str != status_filter.upper():
                continue

            results.append({
                "device_id": dev.get("device_id", if_meta.get("device_id", "")),
                "device_name": resolved_dev_name,
                "device_ip": dev_ip,
                "site": dev.get("site", if_meta.get("site", "")),
                "vendor": dev.get("vendor", "SNMP"),
                "if_index": if_meta.get("if_index", 0),
                "if_name": if_name,
                "if_alias": if_alias,
                "if_type": "SNMP-Polled",
                "oper_status": if_meta.get("status", "UP"),
                "speed_readable": if_meta.get("speed_readable", "10GE"),
                "speed_bps": speed_bps,
                "in_mbps": round(snmp_in_mbps, 2),
                "out_mbps": round(snmp_out_mbps, 2),
                "current_in_mbps": round(snmp_in_mbps, 2),
                "flow_in_mbps": 0.0,
                "flow_out_mbps": 0.0,
                "snmp_in_mbps": snmp_in_mbps,
                "snmp_out_mbps": snmp_out_mbps,
                "snmp_in_util_pct": round(min(100.0, in_util), 2),
                "snmp_out_util_pct": round(min(100.0, out_util), 2),
                "utilization_pct": eff_util,
                "status": status_str
            })

        return sorted(results, key=lambda x: x["utilization_pct"], reverse=True)[:limit]

    def get_interface_history(
        self,
        device_id: str,
        if_index: int,
        minutes: int = 60,
        start_time: str = None,
        end_time: str = None,
    ) -> Dict[str, Any]:
        """
        Returns historical IN/OUT traffic utilization timeseries for a specific interface
        over a relative window or custom date range (combining SNMP history & flow telemetry).
        """
        from datetime import datetime, timedelta
        dev = snmp_cache.devices.get(device_id, {})
        dev_ip = dev.get("ip", "0.0.0.0")
        if_meta = snmp_cache.get_interface(dev_ip, if_index)
        speed_bps = int(if_meta.get("speed_bps") or 10_000_000_000)

        if start_time and end_time:
            s_str = start_time.replace("T", " ")[:19]
            e_str = end_time.replace("T", " ")[:19]
            time_filter = f"timestamp >= CAST('{s_str}' AS TIMESTAMP) AND timestamp <= CAST('{e_str}' AS TIMESTAMP)"
            try:
                dur = (datetime.fromisoformat(end_time.replace("Z", "")) - datetime.fromisoformat(start_time.replace("Z", ""))).total_seconds()
            except Exception:
                dur = minutes * 60
        else:
            dur = max(60, minutes * 60)
            time_filter = f"timestamp >= {utc_cutoff_sql(minutes=minutes)}"

        bucket_sec = 60 if dur <= 7200 else (300 if dur <= 86400 else (1800 if dur <= 604800 else 7200))

        # 1. Try SNMP history first
        snmp_sql = f"""
        SELECT
            time_bucket(INTERVAL '{bucket_sec} SECOND', timestamp) AS tp,
            ROUND(AVG(in_mbps), 2) AS in_mbps,
            ROUND(AVG(out_mbps), 2) AS out_mbps
        FROM interface_snmp_history
        WHERE device_id = '{device_id}' AND if_index = {int(if_index)} AND {time_filter}
        GROUP BY tp
        ORDER BY tp ASC;
        """
        snmp_rows = self.storage.query(snmp_sql)
        source = "SNMP"

        if not snmp_rows:
            source = "FLOW"
            flow_sql = f"""
            SELECT
                time_bucket(INTERVAL '{bucket_sec} SECOND', timestamp) AS tp,
                ROUND(SUM(CASE WHEN in_ifindex = {int(if_index)} THEN bytes ELSE 0 END) * 8.0 / ({bucket_sec} * 1000000.0), 2) AS in_mbps,
                ROUND(SUM(CASE WHEN out_ifindex = {int(if_index)} THEN bytes ELSE 0 END) * 8.0 / ({bucket_sec} * 1000000.0), 2) AS out_mbps
            FROM raw_flows
            WHERE device_id = '{device_id}' AND (in_ifindex = {int(if_index)} OR out_ifindex = {int(if_index)}) AND {time_filter}
            GROUP BY tp
            ORDER BY tp ASC;
            """
            snmp_rows = self.storage.query(flow_sql)

        points = []
        for r in snmp_rows:
            tp = r["tp"].strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(r["tp"], "strftime") else str(r["tp"])
            in_m = float(r.get("in_mbps") or 0.0)
            out_m = float(r.get("out_mbps") or 0.0)
            points.append({
                "time_point": tp,
                "in_mbps": in_m,
                "out_mbps": out_m,
                "in_util_pct": round(min(100.0, (in_m * 1_000_000.0 / max(1, speed_bps)) * 100.0), 2),
                "out_util_pct": round(min(100.0, (out_m * 1_000_000.0 / max(1, speed_bps)) * 100.0), 2),
            })

        peak_in = max((p["in_mbps"] for p in points), default=float(if_meta.get("snmp_in_mbps") or 0.0))
        peak_out = max((p["out_mbps"] for p in points), default=float(if_meta.get("snmp_out_mbps") or 0.0))
        avg_in = round(sum(p["in_mbps"] for p in points) / len(points), 2) if points else peak_in
        avg_out = round(sum(p["out_mbps"] for p in points) / len(points), 2) if points else peak_out

        return {
            "device_id": device_id,
            "device_name": dev.get("hostname") or device_id,
            "device_ip": dev_ip,
            "if_index": if_index,
            "if_name": if_meta.get("name", f"if-{if_index}"),
            "if_alias": if_meta.get("alias", ""),
            "speed_readable": if_meta.get("speed_readable", "100GE"),
            "speed_bps": speed_bps,
            "source": source,
            "summary": {
                "peak_in_mbps": round(peak_in, 2),
                "peak_out_mbps": round(peak_out, 2),
                "avg_in_mbps": avg_in,
                "avg_out_mbps": avg_out,
                "peak_util_pct": round(min(100.0, (max(peak_in, peak_out) * 1_000_000.0 / max(1, speed_bps)) * 100.0), 2),
            },
            "timeseries": points,
        }

    def get_site_to_site_traffic(self, minutes: int = 60) -> List[Dict[str, Any]]:
        """Traffic matrix between physical data centers, branches, and cloud locations."""
        use_agg = self._has_agg(minutes)
        src_table = "flows_1m_agg" if use_agg else "raw_flows"
        cnt_expr = "COALESCE(SUM(flow_count), 0)" if use_agg else "COUNT(*)"
        sql = f"""
        SELECT 
            site AS src_site,
            dst_cloud AS dst_site_or_cloud,
            SUM(bytes) AS bytes,
            ROUND(SUM(bytes) * 8.0 / ({minutes} * 60.0 * 1000000.0), 2) AS mbps,
            {cnt_expr} AS flow_count
        FROM {src_table}
        WHERE timestamp >= {utc_cutoff_sql(minutes=minutes)}
        GROUP BY site, dst_cloud
        ORDER BY bytes DESC
        LIMIT 25;
        """
        return self.storage.query(sql)

    def get_geographic_flow_map(self, minutes: int = 30) -> List[Dict[str, Any]]:
        """Returns geographic flow links between Source Lat/Lon and Dest Lat/Lon for world map visualization."""
        sql = f"""
        SELECT 
            src_country,
            src_city,
            src_lat,
            src_lon,
            dst_country,
            dst_city,
            dst_lat,
            dst_lon,
            SUM(bytes) AS bytes,
            COUNT(*) AS flow_count
        FROM raw_flows
        WHERE timestamp >= {utc_cutoff_sql(minutes=minutes)}
          AND src_lat != 0 AND dst_lat != 0
        GROUP BY src_country, src_city, src_lat, src_lon, dst_country, dst_city, dst_lat, dst_lon
        ORDER BY bytes DESC
        LIMIT 50;
        """
        return self.storage.query(sql)
