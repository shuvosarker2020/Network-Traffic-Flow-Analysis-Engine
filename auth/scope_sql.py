"""
SQL & Python Predicate Builders for AegisFlow User View Limitations (RBAC Scopes).
Enforces device-wise, interface-wise, ASN-wise, prefix-wise (IPv4/IPv6), site-wise,
upstream-wise, IP-version, time-window, and tab restrictions strictly server-side.
"""

import ipaddress
from typing import Any, Dict, List, Optional

from auth.auth_manager import normalize_scope


def _sql_escape(val: str) -> str:
    return str(val).replace("'", "''")


def scope_requires_raw_flows(scope: Optional[Dict[str, Any]]) -> bool:
    """Returns True if any allowed prefix is narrower than the 1-min rollup (/24 v4 or /48 v6)."""
    if not scope:
        return False
    norm = normalize_scope(scope)
    for pfx in norm["allowed_prefixes"]:
        try:
            s = pfx.strip()
            net = ipaddress.ip_network(s, strict=False) if "/" in s else ipaddress.ip_network(
                f"{ipaddress.ip_address(s)}/{128 if ':' in s else 32}", strict=False
            )
            if (net.version == 4 and net.prefixlen > 24) or (net.version == 6 and net.prefixlen > 48):
                return True
        except Exception:
            continue
    return False


def _prefix_to_agg_sql(pfx: str) -> Optional[str]:
    try:
        s = pfx.strip()
        net = ipaddress.ip_network(s, strict=False) if "/" in s else ipaddress.ip_network(
            f"{ipaddress.ip_address(s)}/{128 if ':' in s else 32}", strict=False
        )
        start_i = int(net.network_address)
        end_i = int(net.broadcast_address)
        if net.version == 4:
            if net.prefixlen == 24:
                return f"dst_prefix24 = '{net.network_address}/24'"
            ip_expr = (
                "(TRY_CAST(split_part(split_part(dst_prefix24, '/', 1), '.', 1) AS BIGINT) * 16777216 + "
                "TRY_CAST(split_part(split_part(dst_prefix24, '/', 1), '.', 2) AS BIGINT) * 65536 + "
                "TRY_CAST(split_part(split_part(dst_prefix24, '/', 1), '.', 3) AS BIGINT) * 256 + "
                "TRY_CAST(split_part(split_part(dst_prefix24, '/', 1), '.', 4) AS BIGINT))"
            )
            return f"(strpos(dst_prefix24, ':') = 0 AND strpos(dst_prefix24, '.') > 0 AND {ip_expr} BETWEEN {start_i} AND {end_i})"
        if net.prefixlen == 48:
            return f"dst_prefix24 = '{net.network_address}/48'"
        return f"(strpos(dst_prefix24, ':') > 0 AND ipv6_hex32(split_part(dst_prefix24, '/', 1)) BETWEEN '{start_i:032x}' AND '{end_i:032x}')"
    except Exception:
        return None


def _prefix_to_raw_sql(pfx: str) -> Optional[str]:
    try:
        s = pfx.strip()
        net = ipaddress.ip_network(s, strict=False) if "/" in s else ipaddress.ip_network(
            f"{ipaddress.ip_address(s)}/{128 if ':' in s else 32}", strict=False
        )
        start_i = int(net.network_address)
        end_i = int(net.broadcast_address)
        if net.version == 4:
            parts = []
            for col in ("src_ip", "dst_ip"):
                ip_expr = (
                    f"(TRY_CAST(split_part({col}, '.', 1) AS BIGINT) * 16777216 + "
                    f"TRY_CAST(split_part({col}, '.', 2) AS BIGINT) * 65536 + "
                    f"TRY_CAST(split_part({col}, '.', 3) AS BIGINT) * 256 + "
                    f"TRY_CAST(split_part({col}, '.', 4) AS BIGINT))"
                )
                parts.append(f"(strpos({col}, ':') = 0 AND strpos({col}, '.') > 0 AND {ip_expr} BETWEEN {start_i} AND {end_i})")
            return f"({' OR '.join(parts)})"
        parts = [
            f"(strpos({col}, ':') > 0 AND ipv6_hex32(split_part({col}, '/', 1)) BETWEEN '{start_i:032x}' AND '{end_i:032x}')"
            for col in ("src_ip", "dst_ip")
        ]
        return f"({' OR '.join(parts)})"
    except Exception:
        return None


def build_user_scope_sql(scope: Optional[Dict[str, Any]], use_agg: bool = False) -> str:
    """
    Returns a DuckDB SQL predicate enforcing the user's configured view limitations.
    Returns '' if scope is None or has no flow-level restrictions.
    """
    if not scope:
        return ""
    norm = normalize_scope(scope)
    clauses: List[str] = []

    # 1. Device-wise restriction (matches device_id, hostname, or management IP)
    if norm["allowed_devices"]:
        from enrichment.snmp_cache import snmp_cache

        dev_ids = set()
        dev_names = set()
        for raw in norm["allowed_devices"]:
            low = raw.lower()
            dev_names.add(low)
            for did, dmeta in snmp_cache.devices.items():
                if (
                    low == str(did).lower()
                    or low == str(dmeta.get("hostname", "")).lower()
                    or low == str(dmeta.get("ip", "")).lower()
                ):
                    dev_ids.add(str(did))
                    if dmeta.get("hostname"):
                        dev_names.add(str(dmeta["hostname"]).lower())
            if raw.startswith("dev-"):
                dev_ids.add(raw)
        dev_parts = []
        if dev_ids:
            id_list = ", ".join(f"'{_sql_escape(d)}'" for d in sorted(dev_ids))
            dev_parts.append(f"device_id IN ({id_list})")
        if dev_names:
            name_list = ", ".join(f"'{_sql_escape(n)}'" for n in sorted(dev_names))
            dev_parts.append(f"LOWER(device_name) IN ({name_list})")
        clauses.append(f"({' OR '.join(dev_parts)})")

    # 2. Interface-wise restriction (matches device_id:if_index, if_name, or ifAlias)
    if norm["allowed_interfaces"]:
        from enrichment.snmp_cache import snmp_cache

        if_parts: List[str] = []
        for raw in norm["allowed_interfaces"]:
            low = raw.lower()
            if ":" in raw:
                left, right = raw.split(":", 1)
                if right.strip().isdigit():
                    idx_i = int(right.strip())
                    target_did = left.strip()
                    if target_did not in snmp_cache.devices:
                        for did, dmeta in snmp_cache.devices.items():
                            if left.strip().lower() in (
                                str(dmeta.get("hostname", "")).lower(),
                                str(dmeta.get("ip", "")).lower(),
                            ):
                                target_did = did
                                break
                    safe_did = _sql_escape(target_did)
                    if_parts.append(f"(device_id = '{safe_did}' AND (in_ifindex = {idx_i} OR out_ifindex = {idx_i}))")
                    continue

            safe_q = _sql_escape(low)
            if_parts.append(f"(LOWER(in_if_name) LIKE '%{safe_q}%' OR LOWER(out_if_name) LIKE '%{safe_q}%')")
            if low.startswith("ifindex-") and low[8:].isdigit():
                idx_i = int(low[8:])
                if_parts.append(f"(in_ifindex = {idx_i} OR out_ifindex = {idx_i})")
            else:
                matched = 0
                for meta in snmp_cache.interfaces.values():
                    if matched >= 120:
                        break
                    name = str(meta.get("name", "")).lower()
                    alias = str(meta.get("alias", "")).lower()
                    if low in name or (alias and low in alias):
                        did = meta.get("device_id") or snmp_cache.device_by_ip.get(meta.get("device_ip", ""), {}).get("device_id")
                        if_idx = meta.get("if_index")
                        if did and if_idx is not None:
                            safe_did = _sql_escape(str(did))
                            if_parts.append(f"(device_id = '{safe_did}' AND (in_ifindex = {int(if_idx)} OR out_ifindex = {int(if_idx)}))")
                            matched += 1
        if if_parts:
            clauses.append(f"({' OR '.join(dict.fromkeys(if_parts))})")

    # 3. ASN-wise restriction (matches Source OR Destination AS)
    if norm["allowed_asns"]:
        asn_csv = ", ".join(str(a) for a in norm["allowed_asns"])
        clauses.append(f"(src_as IN ({asn_csv}) OR dst_as IN ({asn_csv}))")

    # 4. Prefix-wise restriction (IPv4 & IPv6 CIDR)
    if norm["allowed_prefixes"]:
        pfx_parts = []
        for pfx in norm["allowed_prefixes"]:
            sql_p = _prefix_to_agg_sql(pfx) if use_agg else _prefix_to_raw_sql(pfx)
            if sql_p:
                pfx_parts.append(sql_p)
        if pfx_parts:
            clauses.append(f"({' OR '.join(pfx_parts)})")
        else:
            clauses.append("1=0")

    # 5. Site-wise restriction
    if norm["allowed_sites"]:
        site_csv = ", ".join(f"'{_sql_escape(s.lower())}'" for s in norm["allowed_sites"])
        clauses.append(f"LOWER(site) IN ({site_csv})")

    # 6. Upstream provider / service restriction
    if norm["allowed_upstreams"]:
        up_csv = ", ".join(f"'{_sql_escape(u.lower())}'" for u in norm["allowed_upstreams"])
        clauses.append(f"(LOWER(upstream_provider) IN ({up_csv}) OR LOWER(service_name) IN ({up_csv}))")

    # 7. IP version restriction
    if norm["allowed_ip_versions"] == "6":
        clauses.append("strpos(dst_prefix24, ':') > 0" if use_agg else "(strpos(src_ip, ':') > 0 OR strpos(dst_ip, ':') > 0)")
    elif norm["allowed_ip_versions"] == "4":
        clauses.append("strpos(dst_prefix24, ':') = 0" if use_agg else "(strpos(src_ip, ':') = 0 AND strpos(dst_ip, ':') = 0)")

    return f"({' AND '.join(clauses)})" if clauses else ""


def device_allowed_by_scope(dev: Dict[str, Any], scope: Optional[Dict[str, Any]]) -> bool:
    """Checks if a device metadata dict is visible under the user's scope."""
    if not scope:
        return True
    norm = normalize_scope(scope)
    if norm["allowed_devices"]:
        did = str(dev.get("device_id") or "").lower()
        host = str(dev.get("hostname") or dev.get("device_name") or "").lower()
        ip = str(dev.get("ip") or dev.get("device_ip") or "").lower()
        allowed = {x.lower() for x in norm["allowed_devices"]}
        if not ({did, host, ip} & allowed):
            return False
    if norm["allowed_sites"]:
        site = str(dev.get("site") or "").lower()
        if site not in {s.lower() for s in norm["allowed_sites"]}:
            return False
    return True


def interface_allowed_by_scope(row: Dict[str, Any], scope: Optional[Dict[str, Any]]) -> bool:
    """Checks if an interface record is visible under the user's scope."""
    if not scope:
        return True
    if not device_allowed_by_scope(row, scope):
        return False
    norm = normalize_scope(scope)
    if not norm["allowed_interfaces"]:
        return True
    did = str(row.get("device_id") or "").lower()
    host = str(row.get("device_name") or row.get("hostname") or "").lower()
    ip = str(row.get("device_ip") or row.get("ip") or "").lower()
    if_idx = str(row.get("if_index") if row.get("if_index") is not None else row.get("in_ifindex", ""))
    if_name = str(row.get("if_name") or row.get("name") or "").lower()
    if_alias = str(row.get("if_alias") or row.get("alias") or "").lower()

    for raw in norm["allowed_interfaces"]:
        low = raw.lower()
        if ":" in raw:
            left, right = raw.split(":", 1)
            if right.strip().isdigit() and right.strip() == if_idx:
                l_low = left.strip().lower()
                if l_low in (did, host, ip):
                    return True
            continue
        if low in if_name or (if_alias and low in if_alias) or (if_idx and low == f"ifindex-{if_idx}"):
            return True
    return False


def tab_allowed_for_user(user: Optional[Dict[str, Any]], tab_id: str) -> bool:
    if not user:
        return False
    if user.get("role") == "admin":
        return True
    if tab_id == "admin":
        return False
    allowed = normalize_scope(user.get("scope")).get("allowed_tabs") or []
    return (not allowed) or (tab_id in allowed)


def clamp_minutes_for_user(user: Optional[Dict[str, Any]], minutes: int) -> int:
    if not user or user.get("role") == "admin":
        return minutes
    max_m = int(normalize_scope(user.get("scope")).get("max_time_window_minutes") or 0)
    if max_m > 0:
        return min(int(minutes or max_m), max_m)
    return minutes
