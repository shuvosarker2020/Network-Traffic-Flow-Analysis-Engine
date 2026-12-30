"""
Real-Time DDoS Detection & Carrier-Grade BGP FlowSpec Signature Engine for AegisFlow.
Detects IPv4 + IPv6 Volumetric floods, TCP SYN floods, Generic UDP floods,
UDP Reflection/Amplification (DNS/NTP/SSDP/CLDAP/SNMP/Memcached/etc.), and ICMP/ICMPv6 floods.
"""

import time
import uuid
from typing import Any, Dict, List, Optional

from analytics.time_utils import utc_cutoff_sql
from mitigation.vendor_renderers import render_rule_all_vendors
from storage.engine import BaseStorageEngine

AMP_PORTS = (17, 19, 53, 123, 161, 389, 1900, 3702, 11211)


class DDoSDetector:
    def __init__(self, storage: BaseStorageEngine, config: dict):
        self.storage = storage
        self.config = config or {}
        self.reload_config(self.config)

    def reload_config(self, config: dict):
        """Refreshes DDoS thresholds dynamically after live Admin config updates."""
        self.config = config or {}
        self.cfg = self.config.get("security", {}).get("ddos", {})
        self.volumetric_thresh_mbps = float(self.cfg.get("volumetric_threshold_mbps", 500))
        self.syn_ratio_thresh = float(self.cfg.get("syn_flood_ratio_threshold", 0.80))
        self.udp_flood_pps_thresh = float(self.cfg.get("udp_flood_pps_threshold", 50000))
        self.dns_amp_thresh_pps = float(self.cfg.get("dns_amplification_threshold_pps", 20000))
        self.icmp_flood_thresh_pps = float(self.cfg.get("icmp_flood_pps_threshold", 15000))

    def scan_for_attacks(self, window_minutes: int = 5) -> List[Dict[str, Any]]:
        attacks: List[Dict[str, Any]] = []
        duration_sec = max(1, window_minutes * 60)
        cutoff = utc_cutoff_sql(minutes=window_minutes)

        # 1. Volumetric Target IP Spike (Dual-Stack IPv4 + IPv6)
        sql_volumetric = f"""
        SELECT
            dst_ip,
            COALESCE(ARG_MAX(dst_country, bytes), '') AS dst_country,
            COALESCE(ARG_MAX(dst_as_name, bytes), '') AS dst_as_name,
            COALESCE(ARG_MAX(device_name, bytes), '') AS device_name,
            COALESCE(ARG_MAX(protocol, bytes), 0) AS dom_proto,
            COALESCE(ARG_MAX(dst_port, bytes), 0) AS dom_dst_port,
            COALESCE(ARG_MAX(src_port, bytes), 0) AS dom_src_port,
            SUM(bytes) AS bytes,
            SUM(packets) AS packets,
            ROUND(SUM(bytes) * 1.0 / NULLIF(SUM(packets), 0), 0) AS avg_pkt_size,
            ROUND(SUM(bytes) * 8.0 / ({duration_sec} * 1000000), 2) AS mbps,
            ROUND(SUM(packets) * 1.0 / {duration_sec}, 0) AS pps
        FROM raw_flows
        WHERE timestamp >= {cutoff}
        GROUP BY dst_ip
        HAVING mbps > {self.volumetric_thresh_mbps}
        ORDER BY mbps DESC;
        """
        for t in self.storage.query(sql_volumetric):
            target_ip = str(t["dst_ip"])
            mbps = float(t["mbps"] or 0)
            pps = float(t["pps"] or 0)
            proto = int(t.get("dom_proto") or 0)
            dst_port = int(t.get("dom_dst_port") or 0)
            src_port = int(t.get("dom_src_port") or 0)
            avg_sz = float(t.get("avg_pkt_size") or 0)
            rec_match: Dict[str, Any] = {"destination_prefix": target_ip}
            if proto in (1, 6, 17, 47, 50, 58):
                rec_match["protocols"] = [proto]
            if proto in (6, 17) and 0 < dst_port <= 65535:
                rec_match["destination_ports"] = str(dst_port)
            attacks.append(
                self._create_attack_record(
                    attack_type="Volumetric DDoS Flood",
                    attack_vector="VOLUMETRIC",
                    severity="CRITICAL",
                    target_ip=target_ip,
                    metric_value=mbps,
                    threshold=self.volumetric_thresh_mbps,
                    unit="Mbps",
                    description=f"Inbound traffic toward {target_ip} exceeded threshold: {mbps:,.2f} Mbps ({int(pps):,} pps).",
                    recommended_match=rec_match,
                    recommended_action={"type": "rate-limit", "rate_limit_mbps": 100.0},
                    protocol=proto,
                    dst_port=dst_port,
                    src_port=src_port,
                    avg_pkt_size=avg_sz,
                    mbps=mbps,
                    pps=pps,
                    device_name=str(t.get("device_name") or ""),
                )
            )

        # 2. TCP SYN Flood Detection (IPv4 + IPv6)
        sql_syn = f"""
        SELECT
            dst_ip,
            COALESCE(ARG_MAX(device_name, packets), '') AS device_name,
            COALESCE(ARG_MAX(dst_port, packets), 0) AS dom_dst_port,
            SUM(CASE WHEN (tcp_flags & 2) != 0 AND (tcp_flags & 16) = 0 THEN packets ELSE 0 END) AS syn_packets,
            SUM(packets) AS total_packets,
            SUM(bytes) AS bytes,
            ROUND(SUM(bytes) * 8.0 / ({duration_sec} * 1000000), 2) AS mbps,
            ROUND(SUM(packets) * 1.0 / {duration_sec}, 0) AS pps,
            ROUND(SUM(bytes) * 1.0 / NULLIF(SUM(packets), 0), 0) AS avg_pkt_size
        FROM raw_flows
        WHERE timestamp >= {cutoff}
          AND protocol = 6
        GROUP BY dst_ip
        HAVING total_packets > 10000;
        """
        for r in self.storage.query(sql_syn):
            tot = float(r["total_packets"] or 0)
            syn = float(r["syn_packets"] or 0)
            ratio = (syn / tot) if tot > 0 else 0.0
            if ratio >= self.syn_ratio_thresh:
                target_ip = str(r["dst_ip"])
                dst_port = int(r.get("dom_dst_port") or 0)
                rec_match = {
                    "destination_prefix": target_ip,
                    "protocols": [6],
                    "tcp_flags": "syn & !ack",
                }
                if 0 < dst_port <= 65535:
                    rec_match["destination_ports"] = str(dst_port)
                attacks.append(
                    self._create_attack_record(
                        attack_type="TCP SYN Flood Attack",
                        attack_vector="TCP_SYN",
                        severity="CRITICAL",
                        target_ip=target_ip,
                        metric_value=round(ratio * 100, 1),
                        threshold=round(self.syn_ratio_thresh * 100, 1),
                        unit="%",
                        description=(
                            f"SYN Flood against {target_ip}"
                            + (f" port {dst_port}" if dst_port else "")
                            + f": {round(ratio * 100, 1)}% naked SYN without ACK ({int(syn):,} SYN pkts)."
                        ),
                        recommended_match=rec_match,
                        recommended_action={"type": "discard"},
                        protocol=6,
                        dst_port=dst_port,
                        avg_pkt_size=float(r.get("avg_pkt_size") or 0),
                        mbps=float(r.get("mbps") or 0),
                        pps=float(r.get("pps") or 0),
                        device_name=str(r.get("device_name") or ""),
                    )
                )

        # 3. UDP Reflection / Amplification Floods
        amp_ports_sql = ",".join(str(p) for p in AMP_PORTS)
        sql_udp_amp = f"""
        SELECT
            dst_ip,
            src_port,
            COALESCE(ARG_MAX(application, packets), 'UDP') AS application,
            COALESCE(ARG_MAX(device_name, packets), '') AS device_name,
            SUM(packets) AS packets,
            SUM(bytes) AS bytes,
            ROUND(SUM(bytes) * 1.0 / NULLIF(SUM(packets), 0), 0) AS avg_pkt_size,
            ROUND(SUM(bytes) * 8.0 / ({duration_sec} * 1000000), 2) AS mbps,
            ROUND(SUM(packets) * 1.0 / {duration_sec}, 0) AS pps
        FROM raw_flows
        WHERE timestamp >= {cutoff}
          AND protocol = 17
          AND src_port IN ({amp_ports_sql})
        GROUP BY dst_ip, src_port
        HAVING pps > {self.dns_amp_thresh_pps};
        """
        amp_targets = set()
        for r in self.storage.query(sql_udp_amp):
            target_ip = str(r["dst_ip"])
            src_port = int(r["src_port"] or 0)
            avg_sz = float(r.get("avg_pkt_size") or 0)
            pps = float(r.get("pps") or 0)
            mbps = float(r.get("mbps") or 0)
            amp_targets.add(target_ip)
            rec_match = {
                "destination_prefix": target_ip,
                "protocols": [17],
                "source_ports": str(src_port),
            }
            if avg_sz >= 512:
                rec_match["packet_lengths"] = ">=512"
            attacks.append(
                self._create_attack_record(
                    attack_type=f"UDP Reflection/Amplification ({r['application']})",
                    attack_vector="UDP_AMP",
                    severity="CRITICAL",
                    target_ip=target_ip,
                    metric_value=pps,
                    threshold=self.dns_amp_thresh_pps,
                    unit="PPS",
                    description=f"UDP reflection from src port {src_port} ({r['application']}) blasting {target_ip} at {int(pps):,} PPS ({mbps:,.1f} Mbps, avg {int(avg_sz)}B).",
                    recommended_match=rec_match,
                    recommended_action={"type": "discard"},
                    protocol=17,
                    src_port=src_port,
                    avg_pkt_size=avg_sz,
                    mbps=mbps,
                    pps=pps,
                    device_name=str(r.get("device_name") or ""),
                )
            )

        # 4. Generic High-PPS UDP Flood (non-amplification)
        sql_udp_flood = f"""
        SELECT
            dst_ip,
            COALESCE(ARG_MAX(device_name, packets), '') AS device_name,
            COALESCE(ARG_MAX(dst_port, packets), 0) AS dom_dst_port,
            SUM(packets) AS packets,
            SUM(bytes) AS bytes,
            ROUND(SUM(bytes) * 1.0 / NULLIF(SUM(packets), 0), 0) AS avg_pkt_size,
            ROUND(SUM(bytes) * 8.0 / ({duration_sec} * 1000000), 2) AS mbps,
            ROUND(SUM(packets) * 1.0 / {duration_sec}, 0) AS pps
        FROM raw_flows
        WHERE timestamp >= {cutoff}
          AND protocol = 17
        GROUP BY dst_ip
        HAVING pps > {self.udp_flood_pps_thresh};
        """
        for r in self.storage.query(sql_udp_flood):
            target_ip = str(r["dst_ip"])
            if target_ip in amp_targets:
                continue
            dst_port = int(r.get("dom_dst_port") or 0)
            pps = float(r.get("pps") or 0)
            mbps = float(r.get("mbps") or 0)
            rec_match = {"destination_prefix": target_ip, "protocols": [17]}
            if 0 < dst_port <= 65535:
                rec_match["destination_ports"] = str(dst_port)
            attacks.append(
                self._create_attack_record(
                    attack_type="UDP Flood Attack",
                    attack_vector="UDP_FLOOD",
                    severity="CRITICAL",
                    target_ip=target_ip,
                    metric_value=pps,
                    threshold=self.udp_flood_pps_thresh,
                    unit="PPS",
                    description=f"High-rate UDP flood targeting {target_ip} at {int(pps):,} PPS ({mbps:,.1f} Mbps).",
                    recommended_match=rec_match,
                    recommended_action={"type": "rate-limit", "rate_limit_mbps": 100.0},
                    protocol=17,
                    dst_port=dst_port,
                    avg_pkt_size=float(r.get("avg_pkt_size") or 0),
                    mbps=mbps,
                    pps=pps,
                    device_name=str(r.get("device_name") or ""),
                )
            )

        # 5. ICMP (IPv4) & ICMPv6 (IPv6) Flood
        sql_icmp = f"""
        SELECT
            dst_ip,
            protocol,
            COALESCE(ARG_MAX(device_name, packets), '') AS device_name,
            SUM(packets) AS packets,
            SUM(bytes) AS bytes,
            ROUND(SUM(bytes) * 1.0 / NULLIF(SUM(packets), 0), 0) AS avg_pkt_size,
            ROUND(SUM(bytes) * 8.0 / ({duration_sec} * 1000000), 2) AS mbps,
            ROUND(SUM(packets) * 1.0 / {duration_sec}, 0) AS pps
        FROM raw_flows
        WHERE timestamp >= {cutoff}
          AND protocol IN (1, 58)
        GROUP BY dst_ip, protocol
        HAVING pps > {self.icmp_flood_thresh_pps};
        """
        for r in self.storage.query(sql_icmp):
            target_ip = str(r["dst_ip"])
            proto = int(r["protocol"] or 1)
            is_v6 = proto == 58 or ":" in target_ip
            pps = float(r.get("pps") or 0)
            mbps = float(r.get("mbps") or 0)
            attacks.append(
                self._create_attack_record(
                    attack_type="ICMPv6 Flood Attack" if is_v6 else "ICMP Ping Flood Attack",
                    attack_vector="ICMPV6_FLOOD" if is_v6 else "ICMP_FLOOD",
                    severity="MAJOR",
                    target_ip=target_ip,
                    metric_value=pps,
                    threshold=self.icmp_flood_thresh_pps,
                    unit="PPS",
                    description=f"{'ICMPv6' if is_v6 else 'ICMP'} flood targeting {target_ip} at {int(pps):,} PPS ({mbps:,.1f} Mbps).",
                    recommended_match={"destination_prefix": target_ip, "protocols": [proto]},
                    recommended_action={"type": "discard"},
                    protocol=proto,
                    avg_pkt_size=float(r.get("avg_pkt_size") or 0),
                    mbps=mbps,
                    pps=pps,
                    device_name=str(r.get("device_name") or ""),
                )
            )

        # Record attacks in database
        for att in attacks:
            if hasattr(self.storage, "insert_alert"):
                self.storage.insert_alert(att)

        return attacks

    def _create_attack_record(
        self,
        attack_type: str,
        attack_vector: str,
        severity: str,
        target_ip: str,
        metric_value: float,
        threshold: float,
        unit: str,
        description: str,
        recommended_match: Optional[Dict[str, Any]] = None,
        recommended_action: Optional[Dict[str, Any]] = None,
        protocol: int = 0,
        dst_port: int = 0,
        src_port: int = 0,
        avg_pkt_size: float = 0.0,
        mbps: float = 0.0,
        pps: float = 0.0,
        device_name: str = "",
    ) -> Dict[str, Any]:
        alert_id = f"ddos-{uuid.uuid4().hex[:8]}"
        ip_version = 6 if ":" in target_ip else 4
        rec_match = recommended_match or {"destination_prefix": target_ip}
        rec_action = recommended_action or {"type": "discard"}

        try:
            vendor_rules = render_rule_all_vendors(
                {"rule_id": alert_id, "match": rec_match, "action": rec_action},
                local_asn=int((self.config.get("flowspec") or {}).get("local_asn", 65001)),
            )
            fs_preview = vendor_rules["exabgp"]["announce"]
        except Exception:
            vendor_rules = {}
            fs_preview = self.generate_bgp_flowspec(target_ip, attack_type)

        return {
            "alert_id": alert_id,
            "timestamp": int(time.time()),
            "category": "DDoS",
            "attack_type": attack_type,
            "attack_vector": attack_vector,
            "severity": severity,
            "title": f"{severity}: {attack_type} -> {target_ip}",
            "description": description,
            "target_ip": target_ip,
            "ip_version": ip_version,
            "protocol": protocol,
            "dst_port": dst_port,
            "src_port": src_port,
            "avg_pkt_size": avg_pkt_size,
            "mbps": mbps,
            "pps": pps,
            "device_name": device_name,
            "metric_value": metric_value,
            "threshold": threshold,
            "unit": unit,
            "status": "ACTIVE",
            "mitigation_status": "READY_FOR_DEPLOYMENT",
            "recommended_match": rec_match,
            "recommended_action": rec_action,
            "bgp_flowspec_rule": fs_preview,
            "vendor_rules": vendor_rules,
        }

    def generate_bgp_flowspec(self, target_ip: str, attack_type: str) -> str:
        """Generates RFC 8955 / RFC 8956 FlowSpec mitigation rule syntax fallback."""
        prefix_len = 128 if ":" in target_ip else 32
        if "SYN" in attack_type:
            return f"announce flow route {{ match {{ destination {target_ip}/{prefix_len}; protocol [ tcp ]; tcp-flags [ syn !ack ]; }} then {{ discard; }} }}"
        if "DNS" in attack_type or "UDP" in attack_type:
            return f"announce flow route {{ match {{ destination {target_ip}/{prefix_len}; protocol [ udp ]; source-port [ =53 =123 =1900 =11211 ]; }} then {{ discard; }} }}"
        if "ICMPv6" in attack_type:
            return f"announce flow route {{ match {{ destination {target_ip}/{prefix_len}; protocol [ icmpv6 ]; }} then {{ discard; }} }}"
        if "ICMP" in attack_type:
            return f"announce flow route {{ match {{ destination {target_ip}/{prefix_len}; protocol [ icmp ]; }} then {{ discard; }} }}"
        return f"announce flow route {{ match {{ destination {target_ip}/{prefix_len}; }} then {{ rate-limit 12500000; }} }}"
