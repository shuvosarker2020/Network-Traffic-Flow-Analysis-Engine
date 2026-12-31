"""
Multi-Value & Nested Boolean Logic Filter Compiler for AegisFlow.
Compiles comma/newline-separated multi-value filters (with `!` exclusions) and
nested AND / OR / NOT filter_groups into safe, dual-stack (IPv4 + IPv6) DuckDB SQL.
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple

from auth.scope_sql import scope_requires_raw_flows

PROTOCOL_NAMES: Dict[str, int] = {
    "icmp": 1,
    "igmp": 2,
    "tcp": 6,
    "udp": 17,
    "gre": 47,
    "esp": 50,
    "ah": 51,
    "icmpv6": 58,
    "sctp": 132,
}

RAW_ONLY_FIELDS = {
    "src_ip", "src_ips",
    "dst_ip", "dst_ips",
    "any_ip",
    "src_prefix", "src_prefixes",
    "dst_prefix", "dst_prefixes",
    "protocol", "protocols",
    "dscp", "dscps",
    "port", "ports",
    "src_port", "src_ports",
    "dst_port", "dst_ports",
}

ALLOWED_OPS = {"in", "not_in", "contains", "not_contains"}

_PARTIAL_V4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){0,3}\.?$")
_RANGE_RE = re.compile(r"^(\d+)\s*-\s*(\d+)$")


def sql_escape(val: str) -> str:
    return str(val).replace("'", "''")


def ip_to_int_sql(col_name: str) -> str:
    """Safe SQL expression in DuckDB converting an IPv4 string to a 32-bit integer (NULL-safe for IPv6 rows)."""
    return (
        f"(TRY_CAST(split_part({col_name}, '.', 1) AS BIGINT) * 16777216 + "
        f"TRY_CAST(split_part({col_name}, '.', 2) AS BIGINT) * 65536 + "
        f"TRY_CAST(split_part({col_name}, '.', 3) AS BIGINT) * 256 + "
        f"TRY_CAST(split_part({col_name}, '.', 4) AS BIGINT))"
    )


def cidr_to_sql_clause(col_name: str, cidr_str: str) -> Optional[str]:
    """Converts an IPv4 or IPv6 CIDR/address into a bit-exact, dual-stack-safe DuckDB SQL predicate."""
    try:
        s = str(cidr_str or "").strip()
        if not s:
            return None
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
        else:
            ip_obj = ipaddress.ip_address(s)
            net = ipaddress.ip_network(f"{ip_obj}/{128 if ip_obj.version == 6 else 32}", strict=False)
        start_i = int(net.network_address)
        end_i = int(net.broadcast_address)
        if net.version == 4:
            return (
                f"(strpos({col_name}, ':') = 0 AND strpos({col_name}, '.') > 0 "
                f"AND {ip_to_int_sql(col_name)} BETWEEN {start_i} AND {end_i})"
            )
        return (
            f"(strpos({col_name}, ':') > 0 "
            f"AND ipv6_hex32(split_part({col_name}, '/', 1)) BETWEEN '{start_i:032x}' AND '{end_i:032x}')"
        )
    except Exception:
        return None


def _ip_token_to_sql(col_name: str, token: str, is_contains: bool = False) -> Optional[str]:
    """Compiles a single IP / CIDR / partial-prefix token against a raw IP column."""
    s = str(token or "").strip()
    if not s:
        return None
    if not is_contains:
        c_sql = cidr_to_sql_clause(col_name, s)
        if c_sql:
            return c_sql
    # Partial IPv4 prefix like '10.0' or '10.0.1.' -> safe prefix LIKE
    safe = sql_escape(s)
    if _PARTIAL_V4_RE.match(s) and not is_contains:
        return f"(strpos({col_name}, ':') = 0 AND {col_name} LIKE '{safe}%')"
    if is_contains:
        return f"LOWER({col_name}) LIKE '%{safe.lower()}%'"
    return f"{col_name} LIKE '{safe}%'"


def split_multi_values(raw: Any) -> List[str]:
    """Accepts string (comma/semicolon/newline separated) or iterable; deduplicates preserving order."""
    if raw is None or raw == "" or raw is False:
        return []
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return [str(int(raw)) if isinstance(raw, int) or raw.is_integer() else str(raw)]
    if isinstance(raw, str):
        items = [x.strip() for x in re.split(r"[,;\r\n]+", raw) if x.strip()]
    elif isinstance(raw, (list, tuple, set)):
        items = []
        for elem in raw:
            if elem is None:
                continue
            if isinstance(elem, str):
                items.extend(x.strip() for x in re.split(r"[,;\r\n]+", elem) if x.strip())
            else:
                s = str(elem).strip()
                if s:
                    items.append(s)
    else:
        return []

    out: List[str] = []
    seen = set()
    for it in items:
        low = it.lower()
        if low not in seen:
            seen.add(low)
            out.append(it)
    return out


def partition_include_exclude(tokens: List[str]) -> Tuple[List[str], List[str]]:
    """Splits tokens prefixed with '!' (e.g. '!10.0.0.0/8') into (includes, excludes)."""
    includes: List[str] = []
    excludes: List[str] = []
    for tok in tokens:
        t = str(tok or "").strip()
        if not t:
            continue
        if t.startswith("!"):
            inner = t[1:].strip()
            if inner:
                excludes.append(inner)
        else:
            includes.append(t)
    return includes, excludes


def _compile_device_match(values: List[str], snmp_cache: Any = None, exact_id: bool = False) -> Optional[str]:
    parts: List[str] = []
    matched_ids: List[str] = []
    like_names: List[str] = []
    for v in values:
        v_str = str(v).strip()
        if not v_str:
            continue
        v_low = v_str.lower()
        if exact_id:
            matched_ids.append(f"'{sql_escape(v_str)}'")
        else:
            like_names.append(f"LOWER(device_name) LIKE '%{sql_escape(v_low)}%'")
            if snmp_cache and hasattr(snmp_cache, "devices"):
                for did, dmeta in snmp_cache.devices.items():
                    hn = str(dmeta.get("hostname") or "").lower()
                    ip = str(dmeta.get("ip") or "").lower()
                    if v_low == str(did).lower() or v_low in hn or v_low in ip:
                        matched_ids.append(f"'{sql_escape(did)}'")
    if matched_ids:
        uniq_ids = list(dict.fromkeys(matched_ids))[:100]
        parts.append(f"device_id IN ({', '.join(uniq_ids)})")
    if like_names:
        parts.extend(like_names[:50])
    if not parts:
        return None
    return "(" + " OR ".join(parts) + ")"


def _compile_interface_match(
    values: List[str],
    snmp_cache: Any = None,
    direction: str = "both",
) -> Optional[str]:
    """Compiles one or more interface names, ifAliases, 'ifIndex-N', or 'device_id:if_index' values."""
    pair_clauses: List[str] = []
    name_clauses: List[str] = []

    for v in values:
        v_str = str(v).strip()
        if not v_str:
            continue
        v_low = v_str.lower()
        safe = sql_escape(v_low)

        # Explicit device_id:if_index notation
        if ":" in v_str:
            dev_part, idx_part = v_str.rsplit(":", 1)
            if idx_part.strip().isdigit() and dev_part.strip():
                idx_i = int(idx_part.strip())
                dev_esc = sql_escape(dev_part.strip())
                if direction == "in":
                    pair_clauses.append(f"(device_id = '{dev_esc}' AND in_ifindex = {idx_i})")
                elif direction == "out":
                    pair_clauses.append(f"(device_id = '{dev_esc}' AND out_ifindex = {idx_i})")
                else:
                    pair_clauses.append(f"(device_id = '{dev_esc}' AND (in_ifindex = {idx_i} OR out_ifindex = {idx_i}))")
                continue

        # ifIndex-N shorthand
        if v_low.startswith("ifindex-") and v_low[8:].isdigit():
            idx_i = int(v_low[8:])
            if direction == "in":
                pair_clauses.append(f"in_ifindex = {idx_i}")
            elif direction == "out":
                pair_clauses.append(f"out_ifindex = {idx_i}")
            else:
                pair_clauses.append(f"(in_ifindex = {idx_i} OR out_ifindex = {idx_i})")

        # Resolve against SNMP cache names & aliases
        if snmp_cache and hasattr(snmp_cache, "interfaces"):
            for meta in snmp_cache.interfaces.values():
                m_name = str(meta.get("name") or "").lower()
                m_alias = str(meta.get("alias") or "").lower()
                if v_low in m_name or (m_alias and v_low in m_alias):
                    dev_id = meta.get("device_id") or snmp_cache.device_by_ip.get(meta.get("device_ip", ""), {}).get("device_id")
                    if_idx = meta.get("if_index")
                    if dev_id and if_idx is not None:
                        idx_i = int(if_idx)
                        dev_esc = sql_escape(str(dev_id))
                        if direction == "in":
                            pair_clauses.append(f"(device_id = '{dev_esc}' AND in_ifindex = {idx_i})")
                        elif direction == "out":
                            pair_clauses.append(f"(device_id = '{dev_esc}' AND out_ifindex = {idx_i})")
                        else:
                            pair_clauses.append(f"(device_id = '{dev_esc}' AND (in_ifindex = {idx_i} OR out_ifindex = {idx_i}))")

        if direction == "in":
            name_clauses.append(f"LOWER(in_if_name) LIKE '%{safe}%'")
        elif direction == "out":
            name_clauses.append(f"LOWER(out_if_name) LIKE '%{safe}%'")
        else:
            name_clauses.append(f"(LOWER(in_if_name) LIKE '%{safe}%' OR LOWER(out_if_name) LIKE '%{safe}%')")

    all_parts = list(dict.fromkeys(pair_clauses))[:150] + list(dict.fromkeys(name_clauses))[:60]
    if not all_parts:
        return None
    return "(" + " OR ".join(all_parts) + ")"


def _compile_as_match(values: List[str], side: str = "src") -> Optional[str]:
    parts: List[str] = []
    cols = [("src_as", "src_as_name")] if side == "src" else (
        [("dst_as", "dst_as_name")] if side == "dst" else [("src_as", "src_as_name"), ("dst_as", "dst_as_name")]
    )
    for v in values:
        s = str(v).strip()
        if not s:
            continue
        num_cand = s[2:].strip() if s.upper().startswith("AS") and s[2:].strip().isdigit() else s
        if num_cand.isdigit():
            n = int(num_cand)
            if len(cols) == 1:
                parts.append(f"{cols[0][0]} = {n}")
            else:
                parts.append(f"(src_as = {n} OR dst_as = {n})")
        else:
            esc = sql_escape(s.lower())
            if len(cols) == 1:
                parts.append(f"LOWER({cols[0][1]}) LIKE '%{esc}%'")
            else:
                parts.append(f"(LOWER(src_as_name) LIKE '%{esc}%' OR LOWER(dst_as_name) LIKE '%{esc}%')")
    if not parts:
        return None
    return "(" + " OR ".join(parts) + ")"


def _compile_port_match(values: List[str], side: str = "both") -> Optional[str]:
    cols = ["src_port"] if side == "src" else (["dst_port"] if side == "dst" else ["src_port", "dst_port"])
    parts: List[str] = []
    for v in values:
        s = str(v).strip()
        m_rng = _RANGE_RE.match(s)
        if m_rng:
            lo, hi = int(m_rng.group(1)), int(m_rng.group(2))
            if lo > hi:
                lo, hi = hi, lo
            parts.append("(" + " OR ".join(f"{c} BETWEEN {lo} AND {hi}" for c in cols) + ")")
        elif s.isdigit():
            p = int(s)
            parts.append("(" + " OR ".join(f"{c} = {p}" for c in cols) + ")")
    if not parts:
        return None
    return "(" + " OR ".join(parts) + ")"


def _compile_protocol_match(values: List[str]) -> Optional[str]:
    nums: List[int] = []
    for v in values:
        s = str(v).strip().lower()
        if s.isdigit():
            nums.append(int(s))
        elif s in PROTOCOL_NAMES:
            nums.append(PROTOCOL_NAMES[s])
    if not nums:
        return None
    uniq = list(dict.fromkeys(nums))
    if len(uniq) == 1:
        return f"protocol = {uniq[0]}"
    return f"protocol IN ({', '.join(str(n) for n in uniq)})"


def compile_condition(
    field: str,
    op: str,
    raw_values: Any,
    use_agg: bool = False,
    snmp_cache: Any = None,
) -> Optional[str]:
    """
    Compiles a single allow-listed filter condition with multi-value support.
    Returns a parenthesized SQL expression or None if no valid tokens remain.
    """
    fld = str(field or "").strip().lower()
    operator = str(op or "in").strip().lower()
    if operator not in ALLOWED_OPS:
        operator = "in"
    negate = operator in ("not_in", "not_contains")
    is_contains = operator in ("contains", "not_contains")

    values = split_multi_values(raw_values)
    if not values:
        return None

    expr: Optional[str] = None

    if fld in ("src_ip", "src_ips", "src_prefix", "src_prefixes"):
        if use_agg:
            return None
        parts = [c for c in (_ip_token_to_sql("src_ip", v, is_contains=is_contains) for v in values) if c]
        expr = ("(" + " OR ".join(parts) + ")") if parts else None

    elif fld in ("dst_ip", "dst_ips", "dst_prefix", "dst_prefixes"):
        if use_agg:
            return None
        parts = [c for c in (_ip_token_to_sql("dst_ip", v, is_contains=is_contains) for v in values) if c]
        expr = ("(" + " OR ".join(parts) + ")") if parts else None

    elif fld == "any_ip":
        if use_agg:
            return None
        parts: List[str] = []
        for v in values:
            s_c = _ip_token_to_sql("src_ip", v, is_contains=is_contains)
            d_c = _ip_token_to_sql("dst_ip", v, is_contains=is_contains)
            if s_c and d_c:
                parts.append(f"({s_c} OR {d_c})")
        expr = ("(" + " OR ".join(parts) + ")") if parts else None

    elif fld in ("device_id", "device_ids"):
        expr = _compile_device_match(values, snmp_cache=snmp_cache, exact_id=True)

    elif fld in ("device", "device_name", "device_names"):
        expr = _compile_device_match(values, snmp_cache=snmp_cache, exact_id=False)

    elif fld in ("interface", "interfaces", "if_description", "if_descriptions"):
        expr = _compile_interface_match(values, snmp_cache=snmp_cache, direction="both")

    elif fld in ("in_if_name", "in_if_names"):
        expr = _compile_interface_match(values, snmp_cache=snmp_cache, direction="both")

    elif fld in ("out_if_name", "out_if_names"):
        expr = _compile_interface_match(values, snmp_cache=snmp_cache, direction="out")

    elif fld in ("src_as", "src_asns"):
        expr = _compile_as_match(values, side="src")

    elif fld in ("dst_as", "dst_asns"):
        expr = _compile_as_match(values, side="dst")

    elif fld == "any_as":
        expr = _compile_as_match(values, side="both")

    elif fld in ("src_country", "dst_country"):
        if is_contains:
            parts = [f"LOWER({fld}) LIKE '%{sql_escape(v.lower())}%'" for v in values]
            expr = "(" + " OR ".join(parts) + ")"
        else:
            vals = [f"'{sql_escape(v.upper())}'" for v in values]
            expr = f"{fld} IN ({', '.join(vals)})"

    elif fld in ("protocol", "protocols"):
        if use_agg:
            return None
        expr = _compile_protocol_match(values)

    elif fld in ("port", "ports"):
        if use_agg:
            return None
        expr = _compile_port_match(values, side="both")

    elif fld in ("src_port", "src_ports"):
        if use_agg:
            return None
        expr = _compile_port_match(values, side="src")

    elif fld in ("dst_port", "dst_ports"):
        if use_agg:
            return None
        expr = _compile_port_match(values, side="dst")

    elif fld in ("dscp", "dscps"):
        if use_agg:
            return None
        nums = [int(v) for v in values if str(v).strip().isdigit()]
        if nums:
            expr = f"dscp IN ({', '.join(str(n) for n in dict.fromkeys(nums))})"

    elif fld == "application":
        if is_contains:
            parts = [f"LOWER(application) LIKE '%{sql_escape(v.lower())}%'" for v in values]
            expr = "(" + " OR ".join(parts) + ")"
        else:
            vals = [f"'{sql_escape(v)}'" for v in values]
            expr = f"application IN ({', '.join(vals)})"

    elif fld == "flow_direction":
        parts = [f"LOWER(flow_direction) LIKE '%{sql_escape(v.lower())}%'" for v in values]
        expr = "(" + " OR ".join(parts) + ")"

    elif fld == "upstream_provider":
        if is_contains:
            parts = [f"LOWER(upstream_provider) LIKE '%{sql_escape(v.lower())}%'" for v in values]
            expr = "(" + " OR ".join(parts) + ")"
        else:
            vals = [f"'{sql_escape(v)}'" for v in values]
            expr = f"upstream_provider IN ({', '.join(vals)})"

    elif fld == "service_name":
        vals = [f"'{sql_escape(v.upper())}'" for v in values]
        expr = f"service_name IN ({', '.join(vals)})"

    elif fld == "site":
        if is_contains:
            parts = [f"LOWER(site) LIKE '%{sql_escape(v.lower())}%'" for v in values]
            expr = "(" + " OR ".join(parts) + ")"
        else:
            vals = [f"'{sql_escape(v.lower())}'" for v in values]
            expr = f"LOWER(site) IN ({', '.join(vals)})"

    elif fld == "ip_version":
        v0 = str(values[0]).strip()
        if v0 == "6":
            expr = "strpos(dst_prefix24, ':') > 0" if use_agg else "(strpos(src_ip, ':') > 0 OR strpos(dst_ip, ':') > 0)"
        elif v0 == "4":
            expr = "strpos(dst_prefix24, ':') = 0" if use_agg else "(strpos(src_ip, ':') = 0 AND strpos(dst_ip, ':') = 0)"

    if not expr:
        return None
    return f"(NOT {expr})" if negate else expr


def compile_multi_field_clauses(
    field: str,
    raw_value: Any,
    use_agg: bool = False,
    snmp_cache: Any = None,
    default_op: str = "in",
) -> List[str]:
    """
    Parses a multi-value input supporting '!' exclusions:
      - Included tokens -> ORed together in one clause (op=default_op)
      - Excluded tokens ('!val') -> NOT (...) clause appended as AND
    """
    tokens = split_multi_values(raw_value)
    if not tokens:
        return []
    includes, excludes = partition_include_exclude(tokens)
    clauses: List[str] = []
    if includes:
        c = compile_condition(field, default_op, includes, use_agg=use_agg, snmp_cache=snmp_cache)
        if c:
            clauses.append(c)
    if excludes:
        neg_op = "not_contains" if default_op == "contains" else "not_in"
        c = compile_condition(field, neg_op, excludes, use_agg=use_agg, snmp_cache=snmp_cache)
        if c:
            clauses.append(c)
    return clauses


def compile_filter_groups(
    filter_groups: Any,
    root_logic: str = "AND",
    use_agg: bool = False,
    snmp_cache: Any = None,
) -> Optional[str]:
    """
    Compiles nested boolean filter groups:
      filter_groups = [
        {"logic": "OR", "negate": false, "conditions": [
            {"field": "src_ip", "op": "in", "values": "10.0.1.5, 10.0.1.6"},
            {"field": "dst_prefix", "op": "in", "values": "27.147.200.0/24"}
        ]},
        ...
      ]
    """
    if not isinstance(filter_groups, list) or not filter_groups:
        return None
    r_logic = "OR" if str(root_logic or "AND").strip().upper() == "OR" else "AND"
    group_sqls: List[str] = []

    for grp in filter_groups:
        if not isinstance(grp, dict):
            continue
        g_logic = "OR" if str(grp.get("logic") or "AND").strip().upper() == "OR" else "AND"
        g_negate = bool(grp.get("negate", False))
        conds = grp.get("conditions") or []
        if not isinstance(conds, list):
            continue
        c_sqls: List[str] = []
        for cond in conds:
            if not isinstance(cond, dict):
                continue
            vals = cond.get("values") if cond.get("values") is not None else cond.get("value")
            sql_c = compile_condition(
                cond.get("field", ""),
                cond.get("op", "in"),
                vals,
                use_agg=use_agg,
                snmp_cache=snmp_cache,
            )
            if sql_c:
                c_sqls.append(sql_c)
        if not c_sqls:
            continue
        joined = f" {g_logic} ".join(c_sqls)
        g_expr = f"({joined})" if len(c_sqls) > 1 else c_sqls[0]
        if g_negate:
            g_expr = f"(NOT {g_expr})"
        group_sqls.append(g_expr)

    if not group_sqls:
        return None
    if len(group_sqls) == 1:
        return group_sqls[0]
    return "(" + f" {r_logic} ".join(group_sqls) + ")"


def criteria_requires_raw_flows(criteria: Dict[str, Any]) -> bool:
    """True when any top-level filter, nested logic group condition, or RBAC scope requires raw_flows."""
    if not isinstance(criteria, dict):
        return False
    for k in RAW_ONLY_FIELDS:
        val = criteria.get(k)
        if val not in (None, "", []):
            if split_multi_values(val):
                return True
    groups = criteria.get("filter_groups")
    if isinstance(groups, list):
        for grp in groups:
            if not isinstance(grp, dict):
                continue
            for cond in grp.get("conditions") or []:
                if not isinstance(cond, dict):
                    continue
                fld = str(cond.get("field") or "").strip().lower()
                vals = cond.get("values") if cond.get("values") is not None else cond.get("value")
                if fld in RAW_ONLY_FIELDS and split_multi_values(vals):
                    return True
    if scope_requires_raw_flows(criteria.get("_user_scope")):
        return True
    return False


def all_dst_tokens_are_host(criteria: Dict[str, Any]) -> bool:
    """True only if destination IP/prefix tokens exist and EVERY included token is a single host (/32, /128, or bare IP)."""
    tokens = split_multi_values(criteria.get("dst_prefix")) + split_multi_values(criteria.get("dst_ips")) + split_multi_values(criteria.get("dst_prefixes")) + split_multi_values(criteria.get("dst_ip"))
    includes, _ = partition_include_exclude(tokens)
    if not includes:
        return False
    for tok in includes:
        try:
            if "/" in tok:
                net = ipaddress.ip_network(tok, strict=False)
                if (net.version == 4 and net.prefixlen < 32) or (net.version == 6 and net.prefixlen < 128):
                    return False
            else:
                ipaddress.ip_address(tok)
        except ValueError:
            return False
    return True


def describe_filter_groups(filter_groups: Any, root_logic: str = "AND") -> str:
    """Returns a concise human-readable boolean expression for active filter groups."""
    if not isinstance(filter_groups, list) or not filter_groups:
        return ""
    r_logic = "OR" if str(root_logic or "AND").strip().upper() == "OR" else "AND"
    parts: List[str] = []
    for grp in filter_groups:
        if not isinstance(grp, dict):
            continue
        g_logic = "OR" if str(grp.get("logic") or "AND").strip().upper() == "OR" else "AND"
        g_neg = bool(grp.get("negate", False))
        cond_strs: List[str] = []
        for c in grp.get("conditions") or []:
            if not isinstance(c, dict):
                continue
            vals = split_multi_values(c.get("values") if c.get("values") is not None else c.get("value"))
            if not vals:
                continue
            op_label = str(c.get("op") or "in").upper().replace("_", " ")
            cond_strs.append(f"{c.get('field')} {op_label} [{', '.join(vals)}]")
        if not cond_strs:
            continue
        g_str = "(" + f" {g_logic} ".join(cond_strs) + ")"
        if g_neg:
            g_str = f"NOT {g_str}"
        parts.append(g_str)
    return f" {r_logic} ".join(parts)
