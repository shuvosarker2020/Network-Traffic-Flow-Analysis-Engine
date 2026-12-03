"""
Interface-Level Utilization & Site-to-Site WAN Analytics for AegisFlow
"""

from typing import List, Dict, Any
from storage.engine import BaseStorageEngine
from enrichment.snmp_cache import snmp_cache

class InterfaceAnalyzer:
    def __init__(self, storage: BaseStorageEngine):
        self.storage = storage

    def get_interface_utilization(
        self,
        limit: int = 50,
        minutes: int = 15,
        device_name: str = None,
        if_description: str = None,
    ) -> List[Dict[str, Any]]:
        """
        Calculates interface-level (IN / OUT) utilization against provisioned bandwidth capacity,
        enriched with SNMP interface descriptions (ifAlias) and SNMP counter rates.
        """
        duration_sec = max(1, minutes * 60)
        where_parts = [f"timestamp >= NOW() - INTERVAL '{minutes} MINUTE'"]
        if device_name:
            safe_dev = device_name.replace("'", "''").lower()
            where_parts.append(f"LOWER(device_name) LIKE '%{safe_dev}%'")
        where_sql = " AND ".join(where_parts)

        sql = f"""
        SELECT 
            device_id,
            device_name,
            site,
            vendor,
            in_ifindex,
            in_if_name,
            SUM(bytes) AS in_bytes,
            SUM(packets) AS in_packets
        FROM raw_flows
        WHERE {where_sql}
        GROUP BY device_id, device_name, site, vendor, in_ifindex, in_if_name
        ORDER BY in_bytes DESC
        LIMIT {max(limit * 3, 200)};
        """
        rows = self.storage.query(sql)
        results = []
        seen_keys = set()

        for r in rows:
            dev_id = r["device_id"]
            if_idx = r["in_ifindex"]
            dev = snmp_cache.devices.get(dev_id, {})
            dev_ip = dev.get("ip", "0.0.0.0")
            if_meta = snmp_cache.get_interface(dev_ip, if_idx)
            resolved_dev_name = dev.get("hostname") or r["device_name"]
            if_alias = if_meta.get("alias", "")
            if_name = if_meta.get("name", r["in_if_name"])

            if device_name and device_name.lower() not in resolved_dev_name.lower():
                continue
            if if_description:
                desc_q = if_description.lower()
                if desc_q not in if_alias.lower() and desc_q not in if_name.lower():
                    continue

            speed_bps = if_meta.get("speed_bps", 100_000_000_000)
            in_bytes = r.get("in_bytes", 0)
            in_bps = (in_bytes * 8) / duration_sec
            in_mbps = in_bps / 1_000_000
            utilization_pct = min(100.0, (in_bps / max(1, speed_bps)) * 100.0)

            snmp_in_mbps = if_meta.get("snmp_in_mbps", 0.0)
            snmp_out_mbps = if_meta.get("snmp_out_mbps", 0.0)
            snmp_in_pct = if_meta.get("snmp_in_util_pct", 0.0)
            snmp_out_pct = if_meta.get("snmp_out_util_pct", 0.0)
            eff_util = max(utilization_pct, snmp_in_pct, snmp_out_pct)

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
                "current_in_mbps": round(in_mbps, 2),
                "snmp_in_mbps": snmp_in_mbps,
                "snmp_out_mbps": snmp_out_mbps,
                "snmp_in_util_pct": snmp_in_pct,
                "snmp_out_util_pct": snmp_out_pct,
                "utilization_pct": round(eff_util, 2),
                "status": "SATURATED" if eff_util >= 80.0 else ("WARNING" if eff_util >= 65.0 else "HEALTHY")
            })

        # Also include SNMP-polled interfaces that have SNMP traffic/descriptions even without flow records
        for key, if_meta in snmp_cache.interfaces.items():
            if key in seen_keys:
                continue
            if if_meta.get("type") != "SNMP-Polled":
                continue
            dev_ip = if_meta.get("device_ip", "")
            dev = snmp_cache.device_by_ip.get(dev_ip, {})
            resolved_dev_name = dev.get("hostname") or dev_ip
            if_alias = if_meta.get("alias", "")
            if_name = if_meta.get("name", "")
            if device_name and device_name.lower() not in resolved_dev_name.lower():
                continue
            if if_description:
                desc_q = if_description.lower()
                if desc_q not in if_alias.lower() and desc_q not in if_name.lower():
                    continue
            snmp_in_pct = if_meta.get("snmp_in_util_pct", 0.0)
            snmp_out_pct = if_meta.get("snmp_out_util_pct", 0.0)
            eff_util = max(snmp_in_pct, snmp_out_pct)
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
                "speed_bps": if_meta.get("speed_bps", 10_000_000_000),
                "current_in_mbps": if_meta.get("snmp_in_mbps", 0.0),
                "snmp_in_mbps": if_meta.get("snmp_in_mbps", 0.0),
                "snmp_out_mbps": if_meta.get("snmp_out_mbps", 0.0),
                "snmp_in_util_pct": snmp_in_pct,
                "snmp_out_util_pct": snmp_out_pct,
                "utilization_pct": round(eff_util, 2),
                "status": "SATURATED" if eff_util >= 80.0 else ("WARNING" if eff_util >= 65.0 else "HEALTHY")
            })

        return sorted(results, key=lambda x: x["utilization_pct"], reverse=True)[:limit]

    def get_site_to_site_traffic(self, minutes: int = 60) -> List[Dict[str, Any]]:
        """Traffic matrix between physical data centers, branches, and cloud locations."""
        sql = f"""
        SELECT 
            site AS src_site,
            dst_cloud AS dst_site_or_cloud,
            SUM(bytes) AS bytes,
            ROUND(SUM(bytes) * 8.0 / ({minutes} * 60.0 * 1000000.0), 2) AS mbps,
            COUNT(*) AS flow_count
        FROM raw_flows
        WHERE timestamp >= NOW() - INTERVAL '{minutes} MINUTE'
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
        WHERE timestamp >= NOW() - INTERVAL '{minutes} MINUTE'
          AND src_lat != 0 AND dst_lat != 0
        GROUP BY src_country, src_city, src_lat, src_lon, dst_country, dst_city, dst_lat, dst_lon
        ORDER BY bytes DESC
        LIMIT 50;
        """
        return self.storage.query(sql)
